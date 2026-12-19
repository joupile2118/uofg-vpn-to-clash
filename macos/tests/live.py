"""Run a bounded live check via the active TUN. Never change profiles or print IPs."""
import argparse
import concurrent.futures
import ipaddress
from pathlib import Path
import socket
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check
import manage

SITES = {
    "www.baidu.com": ("/", 200, "DIRECT"),
    "captive.apple.com": ("/hotspot-detect.html", 200, "DIRECT"),
    "login.microsoftonline.com": ("/common/v2.0/.well-known/openid-configuration", 200, "DIRECT"),
    "www.gla.ac.uk": ("/", 200, check.NODE),
    "www.cloudflare.com": ("/cdn-cgi/trace", 200, check.NODE),
    "www.google.com": ("/generate_204", 204, check.NODE),
    "www.youtube.com": ("/generate_204", 204, check.NODE),
}


def via_tun(host):
    path, expected, policy = SITES[host]
    result = subprocess.run(["/usr/bin/curl", "-q", "--noproxy", "*", "-4", "-s",
                             "--max-time", "15", "--connect-timeout", "8", "-w", "\n%{http_code}",
                             "https://" + host + path], capture_output=True, timeout=18)
    data, _, code = result.stdout.rpartition(b"\n")
    passed = result.returncode == 0 and code == str(expected).encode()
    if passed and host == "www.cloudflare.com":
        fields = dict(l.split("=", 1) for l in data.decode().splitlines() if "=" in l)
        passed &= fields["loc"] == "GB" and ipaddress.ip_address(fields["ip"]) in check.CAMPUS
    return passed, int(code or 0)


def transport(port):
    address, country = check.trace(port)
    udp = check.stun(port)
    same = address == udp
    return country == "GB" and address in check.CAMPUS and udp in check.CAMPUS, "same IP" if same else "different IPs"


def http3(binary):
    probe = subprocess.run([binary], capture_output=True, text=True, timeout=28)
    return probe.returncode == 0, probe.stdout.strip()


def one_round(with_h3):
    config = check.api(check.SOCK, "configs")
    proxies = check.api(check.SOCK, "proxies")["proxies"]
    if (not config["tun"]["enable"] or config["mode"] != "rule" or not manage.locked()
            or proxies.get(check.GROUP, {}).get("now") != check.NODE):
        raise SystemExit("Active Clash profile or session changed. Stopping.")
    seen = set()
    tests = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        for host in SITES:
            tests[host] = pool.submit(via_tun, host)
        tests["TCP+STUN"] = pool.submit(transport, config["mixed-port"])
        if with_h3:
            tests["QUIC"] = pool.submit(http3, manage.STATE / "http3check")
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and not all(f.done() for f in tests.values()):
            for record in check.api(check.SOCK, "connections")["connections"] or []:
                meta = record["metadata"]
                host = meta.get("host")
                if host not in SITES or meta.get("type", "").lower() != "tun":
                    continue
                target = SITES[host][2]
                if target in record["chains"]:
                    seen.add((host, target, meta["network"]))
                elif record["chains"]:
                    raise AssertionError("Unexpected route: " + host)
            time.sleep(.12)
        passed = 0
        for label, task in tests.items():
            try:
                ok, value = task.result()
            except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
                ok, value = False, type(exc).__name__
            print("PASS" if ok else "FAIL", label, value, flush=True)
            passed += int(ok)
        print("Observed TUN:", sorted(seen), flush=True)
    return passed, len(tests)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=1)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--http3", action="store_true")
    args = parser.parse_args()
    if not 10 <= args.interval <= 300:
        parser.error("interval must be between 10 and 300 seconds")
    if manage.query():
        raise SystemExit("The native VPN is not ready.")
    if args.http3 and not (manage.STATE / "http3check").is_file():
        raise SystemExit("Build macos/tests/http3.swift first.")
    print("Legacy listeners closed", all(closed(p) for p in (11080, 11081, 11082)))
    success = total = 0
    for i in range(args.rounds):
        start = time.monotonic()
        print(time.strftime("%H:%M:%S"), "round", i + 1, flush=True)
        passed, count = one_round(args.http3)
        success += passed
        total += count
        if i + 1 < args.rounds:
            time.sleep(max(0, start + args.interval - time.monotonic()))
    print("SUMMARY", success, "/", total, flush=True)
    sys.exit(int(success != total))


def closed(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) != 0


if __name__ == "__main__":
    main()
