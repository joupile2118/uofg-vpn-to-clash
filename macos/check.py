"""Read-only checks of routing, reachability and the IPv4 TCP/UDP exit on macOS."""
import concurrent.futures as futures
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import adapter
import health
import manage
import tunnel

APP = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
CORE = Path("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo")
SOCK = Path("/var/run/clash-verge-service/users") / str(os.getuid()) / "verge-mihomo.sock"
YAML = ROOT / "uofg-clash-macos.yaml"
NODE = "格大校园VPN"
GROUP = "格大代理"
CAMPUS = ipaddress.ip_network("130.209.0.0/16")
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"


def api(sock, path):
    p = subprocess.run(["/usr/bin/curl", "-q", "-fsS", "--max-time", "4", "--noproxy", "*",
                        "--unix-socket", str(sock), "http://localhost/" + path], capture_output=True)
    if p.returncode:
        raise OSError("Clash controller unavailable")
    return json.loads(p.stdout)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def isolated(profile=YAML, missing=False):
    # Separate ports, private Unix controller, independent cache and no second Clash TUN.
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="uofg-test-") as directory:
        base = Path(directory)
        for db in ("Country.mmdb", "ASN.mmdb", "geoip.dat", "geosite.dat"):
            if not (APP / db).is_file():
                raise OSError("Clash 地理数据未就绪")
            (base / db).symlink_to(APP / db)
        mixed, dns = free_port(), free_port()
        while dns == mixed:
            dns = free_port()
        ctrl = base / "control.sock"
        config = profile.read_text().replace("mixed-port: 7897", f"mixed-port: {mixed}")
        config = config.replace("127.0.0.1:5335", f"127.0.0.1:{dns}")
        if missing:
            config = config.replace("interface-name: utun88", "interface-name: utun60001")
        config += (f"\nexternal-controller-unix: {ctrl}\ninterface-name: {tunnel.route()}\n"
                   "tun:\n  enable: false\n")
        (base / "config.yaml").write_text(config)
        log = base / "core.log"
        with log.open("wb") as out:
            proc = subprocess.Popen([CORE, "-d", base], stdout=out, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise OSError("隔离内核未能启动")
                if ctrl.exists():
                    try:
                        cfg = api(ctrl, "configs")
                        if cfg["mixed-port"] == mixed and not cfg["tun"]["enable"] and not cfg["allow-lan"]:
                            break
                    except (OSError, ValueError):
                        pass
                time.sleep(.1)
            else:
                raise OSError("隔离内核未就绪")
            yield mixed, ctrl, log, dns
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _mask_ip(ip):
    text = str(ip)
    if isinstance(ip, ipaddress.IPv4Address) or (isinstance(text, str) and "." in text and ":" not in text):
        parts = text.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3]) + ".*"
    return text.rsplit(":", 1)[0] + ":*" if ":" in text else text


def _request_detail(port, url, timeout=15):
    try:
        proc = subprocess.run(["/usr/bin/curl", "-q", "-4", "-sS", "--noproxy", "",
                               "--proxy", f"http://127.0.0.1:{port}", "--proto", "=https",
                               "--connect-timeout", str(min(timeout, 10)), "--max-time", str(timeout),
                               "--max-filesize", "2000000", "--write-out", "\n%{http_code}", url],
                              capture_output=True, timeout=timeout + 3)
    except subprocess.TimeoutExpired:
        return 0, b"", f"timeout after {timeout}s"
    if proc.returncode:
        err = " ".join(proc.stderr.decode("utf-8", "replace").split())
        if err.startswith("curl: "):
            err = err[6:]
        err = err[:140]
        return 0, b"", f"curl({proc.returncode}): {err}" if err else f"curl({proc.returncode})"
    body, _, status = proc.stdout.rpartition(b"\n")
    return int(status or 0), body, ""


def request(port, url, timeout=15):
    code, body, _ = _request_detail(port, url, timeout=timeout)
    return code, body


def trace(port):
    code, body, err = _request_detail(port, TRACE)
    if code != 200:
        raise OSError(f"HTTPS trace failed ({err or f'HTTP {code}'})")
    try:
        fields = dict(row.split("=", 1) for row in body.decode().splitlines() if "=" in row)
        return ipaddress.ip_address(fields["ip"]), fields["loc"]
    except (KeyError, ValueError, UnicodeDecodeError):
        raise OSError("HTTPS trace response malformed")


def _dns_query_packet(host, txid):
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in host.rstrip(".").split("."))
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def probe_campus_dns(server="130.209.4.16", host="www.gla.ac.uk", timeout=4):
    txid = int.from_bytes(os.urandom(2), "big")
    try:
        query = _dns_query_packet(host, txid)
        ifindex = socket.if_nametoindex(adapter.DEVICE)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.setsockopt(socket.IPPROTO_IP, health.IP_BOUND_IF, ifindex)
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(512)
    except OSError as exc:
        return False, f"UDP 53 {server} 失败: {exc}"
    if len(data) < 12:
        return False, f"UDP 53 {server} 响应过短 ({len(data)} bytes)"
    resp_id, flags, _, ancount, _, _ = struct.unpack_from("!HHHHHH", data)
    rcode = flags & 0x0F
    if resp_id != txid:
        return False, f"UDP 53 {server} txid 不匹配"
    if rcode != 0:
        return False, f"UDP 53 {server} 返回 RCODE={rcode}"
    return True, f"UDP 53 {server} {host} 正常 (answers={ancount})"


def diagnose_utun():
    lines = []
    try:
        ifindex = socket.if_nametoindex(adapter.DEVICE)
    except OSError as exc:
        msg = f"无法获取 {adapter.DEVICE} 接口索引: {exc}"
        print(msg, flush=True)
        return [msg]
    for target in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                stream.settimeout(4)
                stream.setsockopt(socket.IPPROTO_IP, health.IP_BOUND_IF, ifindex)
                stream.connect((target, 443))
            line = f"直连 {adapter.DEVICE} TCP {target}:443 正常"
        except OSError as exc:
            line = f"直连 {adapter.DEVICE} TCP {target}:443 失败: {exc}"
        print(line, flush=True)
        lines.append(line)
    _, dns_detail = probe_campus_dns()
    line = f"直连 {adapter.DEVICE} DNS {dns_detail}"
    print(line, flush=True)
    lines.append(line)
    return lines


def readall(stream, size):
    result = b""
    while len(result) < size:
        data = stream.recv(size - len(result))
        if not data:
            raise OSError("Early EOF")
        result += data
    return result


@contextlib.contextmanager
def udp_relay(port):
    # The client talks only to the existing Mihomo mixed port, not a VPN relay process.
    with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.sendall(b"\x05\x01\x00")
        if readall(tcp, 2) != b"\x05\x00":
            raise OSError("SOCKS handshake failed")
        tcp.sendall(b"\x05\x03\x00\x01" + bytes(6))
        if readall(tcp, 4) != b"\x05\x00\x00\x01":
            raise OSError("UDP ASSOCIATE failed")
        host, remote = struct.unpack("!4sH", readall(tcp, 6))
        if socket.inet_ntoa(host) not in ("0.0.0.0", "127.0.0.1"):
            raise OSError("unexpected relay")
        udp.connect(("127.0.0.1", remote))
        yield udp


def mapped_ip(packet, transaction):
    if len(packet) < 10 or packet[:3] != bytes(3):
        return None
    offset = {1: 10, 3: 7 + packet[4], 4: 22}.get(packet[3], 0)
    if not offset or len(packet) < offset + 20:
        return None
    msg = packet[offset:]
    typ, size, magic, token = struct.unpack_from("!HHI12s", msg)
    if (typ != 0x101 or size + 20 != len(msg) or magic != 0x2112A442 or token != transaction
            or int.from_bytes(packet[offset-2:offset], "big") != 3478):
        return None
    i = 20
    while i + 4 <= len(msg):
        attr, length = struct.unpack_from("!HH", msg, i)
        i += 4
        if i + length > len(msg):
            return None
        if attr in (0x20, 1) and length == 8 and msg[i+1] == 1:
            value = int.from_bytes(msg[i+4:i+8], "big")
            return ipaddress.ip_address(value ^ (magic if attr == 0x20 else 0))
        i += (length + 3) & ~3
    return None


def stun(port):
    host = b"stun.cloudflare.com"
    nonce = os.urandom(12)
    msg = bytes([0, 0, 0, 3, len(host)]) + host + struct.pack("!HHHI12s", 3478, 1, 0, 0x2112A442, nonce)
    with udp_relay(port) as udp:
        for wait in (2, 4, 6):
            udp.settimeout(wait)
            udp.send(msg)
            try:
                address = mapped_ip(udp.recv(4096), nonce)
                if address:
                    return address
            except socket.timeout:
                continue
    raise OSError("No STUN response")


def check_port(port, log=None):
    checks = {
        "学校官网": (_request_detail, port, "https://www.gla.ac.uk/"),
        "苹果": (_request_detail, port, "https://captive.apple.com/hotspot-detect.html"),
        "国内": (_request_detail, port, "https://www.baidu.com/"),
        "境外 HTTPS": (trace, port),
        "UDP 3478": (stun, port),
    }
    ok = True
    tcp = udp = None
    with futures.ThreadPoolExecutor(max_workers=6) as pool:
        tasks = {pool.submit(*job): name for name, job in checks.items()}
        for task in futures.as_completed(tasks):
            label = tasks[task]
            try:
                value = task.result()
                if label == "境外 HTTPS":
                    tcp, country = value
                    passed = tcp in CAMPUS and country == "GB"
                    info = "英国格大地址段" if passed else f"非格大出口 (loc={country}, 网段={_mask_ip(tcp)})"
                elif label == "UDP 3478":
                    udp = value
                    passed = udp in CAMPUS
                    info = "格大地址段" if passed else f"其他地址段 ({_mask_ip(udp)})"
                else:
                    code, _, err = value
                    passed = 200 <= code < 400
                    info = f"HTTP {code}" if code else (err or "连接失败")
            except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
                passed, info = False, f"失败: {exc}"
            ok &= passed
            print("✓" if passed else "×", label, info, flush=True)
    if tcp and udp:
        print("TCP、UDP 出口地址相同。" if tcp == udp else "TCP、UDP 出口地址不同。")
    if not ok:
        print("--- 诊断信息 ---", flush=True)
        diagnose_utun()
        if log is not None and Path(log).is_file():
            seen = set()
            keywords = ("level=error", "level=warning", "interface not found", "using ", "dial ")
            relevant = []
            for raw in Path(log).read_text(encoding="utf-8", errors="replace").splitlines():
                if any(k in raw for k in keywords):
                    trimmed = raw[:160]
                    if trimmed not in seen:
                        seen.add(trimmed)
                        relevant.append(trimmed)
                        if len(relevant) >= 20:
                            break
            if relevant:
                print("--- 隔离内核日志摘要 ---", flush=True)
                for line in relevant:
                    print(line, flush=True)
    return ok


def main():
    os.umask(0o077)
    if manage.query():
        return 1
    try:
        try:
            cfg = api(SOCK, "configs")
            group = api(SOCK, "proxies")["proxies"].get(GROUP, {})
        except (ValueError, OSError, KeyError):
            cfg, group = {}, {}
        if group.get("now") == NODE and cfg["mode"] == "rule":
            print("正在检查 Clash 当前订阅。TUN", "已开" if cfg["tun"]["enable"] else "已关",
                  "端口", cfg["mixed-port"])
            return int(not check_port(cfg["mixed-port"]))
        print("当前 Clash 未选用格大规则。以下仅验证独立的格大配置，不切换订阅。")
        with isolated() as (port, _, log, _):
            return int(not check_port(port, log=log))
    except (OSError, subprocess.SubprocessError) as exc:
        print("无法启动检查，请确认 Clash Verge Rev 和地理数据已安装。", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
