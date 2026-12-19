"""Run exactly one user-owned session, without a login item, password store or proxy."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import adapter
import health
import tunnel

STATE = tunnel.LIBRARY.parent
LOCK = STATE / "session.lock"
STATUS = STATE / "status.json"
STOP = STATE / "stop"
RECONNECT = STATE / "reconnect"
CLASH_SOCK = Path("/var/run/clash-verge-service/users") / str(os.getuid()) / "verge-mihomo.sock"
CLASH_GROUP = "格大代理"
CLASH_NODE = "格大校园VPN"
ACTIVE = {"ready", "reconnected"}
MESSAGES = {
    "starting": "正在直连格大网关…",
    "group-selected": "已选中登录组，正在请求学校验证。",
    "browser": "请在默认浏览器中完成学校登录和多因素验证。",
    "authenticated": "学校认证通过，正在建立安全连接。",
    "admin": "请在 macOS 系统弹窗中授权创建格大专用网卡 utun88。",
    "ready": "已建立专用网卡 utun88。",
    "reconnected": "学校会话已重连。",
    "expired": "学校登录已过期，请重新启动格大 VPN。",
    "reconnecting": "网络暂时中断，OpenConnect 将在 300 秒内尝试恢复。",
    "address-changed": "重连时学校分配的地址或 MTU 已变更，请重新启动。",
    "uplink-error": "找不到直连网卡，请检查 Wi-Fi、有线网络或其他全局 VPN。",
    "certificate-error": "学校证书验证失败，已停止。请核对系统时间及网络。",
    "browser-origin-error": "登录域名与预期不同，已停止。",
    "browser-error": "系统浏览器未能打开，请检查默认浏览器。",
    "group-error": "网关没有提供该登录组。",
    "admin-error": "网卡授权未完成，请确认已安装命令行开发工具并允许 macOS 弹窗。",
    "admin-cancelled": "你取消了专用网卡授权。",
    "route-error": "路由隔离检查未通过，已关闭专用网卡。",
    "timeout": "等待登录超时，请重新启动。",
    "stopped": "格大 VPN 已停止。",
    "ended": "格大 VPN 已断开。若学校会话已过期，请重新启动。",
    "adapter-error": "无法取得专用网卡，请检查管理员授权及网卡占用情况。",
    "failure-1": "OpenConnect 初始化失败，请重新运行安装脚本。",
    "failure-2": "认证未完成，请检查网络、学校登录和 MFA，或稍后重试。",
    "failure-3": "学校未能建立 CSTP 隧道，请重新登录。",
    "failure-4": "网关没有下发可用的 IPv4 地址或 MTU。",
    "failure-5": "无法配置专用网卡 utun88。",
    "failure-6": "连接已终止，请检查网络并重新登录。",
}
HEALTH = {
    "testing": "正在检查学校网卡收发。",
    "ok": "学校网卡收发正常。",
    "down": "学校网卡暂时没有回包，正在复查。请先保留其他可用订阅。",
}


def message(code):
    if code.startswith("adapter-") and code not in MESSAGES:
        return f"专用网卡配置失败（{code}），已释放本次资源。"
    return MESSAGES.get(code, "尚未启动格大 VPN。")


def atomic(path, text):
    with tempfile.NamedTemporaryFile(mode="w", dir=STATE, delete=False) as fp:
        fp.write(text)
    os.replace(fp.name, path)


def status():
    try:
        data = json.loads(STATUS.read_text())
        return data if isinstance(data, dict) else {}
    except (ValueError, OSError):
        return {}


def locked():
    with LOCK.open("a") as fp:
        try:
            fcntl.flock(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return False
        except BlockingIOError:
            return True


def has_device():
    return adapter.DEVICE in {dev for _, dev in socket.if_nameindex()}


def _clash_get(path):
    proc = subprocess.run(
        ["/usr/bin/curl", "-q", "-fsS", "--max-time", "2", "--noproxy", "*",
         "--unix-socket", str(CLASH_SOCK), "http://localhost/" + path],
        capture_output=True,
        timeout=4,
    )
    if proc.returncode:
        raise OSError("Clash controller unavailable")
    return json.loads(proc.stdout)


def clash_state():
    """Read-only snapshot of Clash Verge state; never modifies user config."""
    try:
        cfg = _clash_get("configs")
        proxies = _clash_get("proxies")["proxies"]
        return {
            "mode": cfg.get("mode", ""),
            "tun": bool(cfg.get("tun", {}).get("enable")),
            "mixed_port": cfg.get("mixed-port", 7897),
            "uofg_active": proxies.get(CLASH_GROUP, {}).get("now") == CLASH_NODE,
        }
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None


def _open_clash_verge():
    try:
        subprocess.run(["/usr/bin/open", "-a", "Clash Verge"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


def _clash_ready(state):
    return bool(state and state["uofg_active"] and state["mode"] == "rule" and state["tun"])


def _missing_items(state):
    items = []
    if not state["uofg_active"]:
        items.append("在「订阅」中切换到「格大 VPN · Mac」（确认「格大代理」选「格大校园VPN」）")
    if state["mode"] != "rule":
        mode_name = state["mode"] or "未知"
        items.append(f"将代理模式从 {mode_name} 切换为「规则模式（rule）」")
    if not state["tun"]:
        items.append("开启「虚拟网卡（TUN）」")
    return items


def _guide_after_start(no_wait=False):
    state = clash_state()
    if state is None or no_wait:
        print("下一步：打开 Clash Verge → 选择「格大 VPN · Mac」→ 开启规则模式和虚拟网卡（TUN）。", flush=True)
        return 0
    if _clash_ready(state):
        print("✅ Clash Verge 已处于「格大 VPN · Mac」（规则模式 + TUN），正在自动检查连通性…", flush=True)
        return subprocess.run([sys.executable, "-IS", str(HERE / "check.py")]).returncode
    items = _missing_items(state)
    print("请在 Clash Verge 中完成以下切换：", flush=True)
    for idx, text in enumerate(items, 1):
        print(f"  {idx}. {text}", flush=True)
    _open_clash_verge()
    print("等待切换中（切完将自动验证；按 Ctrl+C 可跳过等待，后台隧道保持运行）…", flush=True)
    last = tuple(items)
    deadline = time.monotonic() + 120
    try:
        while time.monotonic() < deadline:
            time.sleep(1)
            state = clash_state()
            if state is None:
                continue
            if _clash_ready(state):
                print("✅ 检测到已切至「格大 VPN · Mac」（规则模式 + TUN），正在自动验证连通性…", flush=True)
                return subprocess.run([sys.executable, "-IS", str(HERE / "check.py")]).returncode
            current = tuple(_missing_items(state))
            if current != last:
                print("还差：", "；".join(current), flush=True)
                last = current
    except KeyboardInterrupt:
        print("已跳过等待，格大 VPN 仍在后台运行。", flush=True)
        return 0
    print("等待超时，格大 VPN 仍在后台运行；切好订阅后可运行检查脚本。", flush=True)
    return 0


def worker(args):
    # An inherited flock serialises simultaneous Finder starts, even during SSO.
    lock_fd, session = args.worker
    lock_fd = int(lock_fd)
    if lock_fd < 3 or not os.path.samestat(os.fstat(lock_fd), LOCK.stat()):
        return 1
    os.set_inheritable(lock_fd, False)
    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    row = {"id": session, "stage": "starting", "transport": "DTLS" if not args.no_dtls else "TLS",
           "group": args.group, "since": int(time.time()), "reconnects": 0, "recoveries": 0}
    monitor = threading.Event()
    guard = threading.Lock()
    wake = threading.Event()
    sampled = threading.Event()
    totals = (0, 0)
    generation = 0
    deadline = time.monotonic() + args.timeout
    cmd_fd = -1
    stop_reason = None
    online = False

    def save():
        row["changed"] = int(time.time())
        atomic(STATUS, json.dumps(row))

    def update(stage):
        nonlocal deadline, online, generation
        with guard:
            if stage in {"dtls", "tls"}:
                row["transport"] = stage.upper()
            elif stage == "write-error":
                row["write_errors"] = row.get("write_errors", 0) + 1
                return
            elif stage in MESSAGES or stage.startswith("adapter-"):
                row["stage"] = stage
                if stage in ACTIVE:
                    online = True
                    generation += 1
                    row["health"] = "testing"
                    row["reconnects"] += int(stage == "reconnected")
                    wake.set()
                else:
                    row.pop("health", None)
                if stage == "admin":
                    deadline = time.monotonic() + 165
                if stage in {"reconnecting", "reconnected"}:
                    row["transport"] = "TLS"
            else:
                return
            save()

    def set_control(fd):
        nonlocal cmd_fd
        with guard:
            cmd_fd = fd

    def cancel(*_):
        nonlocal stop_reason
        stop_reason = "stopped"

    def command(byte):
        # Called under guard. A regular command must never start another login.
        if cmd_fd >= 0 and not stop_reason and row["stage"] in ACTIVE:
            try:
                return os.write(cmd_fd, byte) == 1
            except OSError:
                pass
        return False

    def traffic(tx, rx):
        nonlocal totals
        totals = tx, rx
        sampled.set()

    def check_data():
        detector = health.Health()
        previous = -1
        while True:
            wake.wait(15)
            wake.clear()
            if monitor.is_set():
                return
            with guard:
                epoch = generation
                sampled.clear()
                if not command(b"s"):  # OC_CMD_STATS
                    continue
            if not sampled.wait(3):
                continue
            if epoch != previous:
                detector.reset()
                previous = epoch
            ok, recover = detector.observe(time.monotonic(), *totals)
            with guard:
                if (monitor.is_set() or epoch != generation or row["stage"] not in ACTIVE
                        or stop_reason or ok is None):
                    continue
                row["checked"] = int(time.time())
                row["health"] = "ok" if ok else "down"
                if recover and command(b"p"):  # OC_CMD_PAUSE, reconnect using TLS
                    row["recoveries"] += 1
                save()

    def watch():
        nonlocal stop_reason
        cancelled = None
        while not monitor.wait(.25):
            try:
                if STOP.read_text() == session:
                    cancel()
            except FileNotFoundError:
                pass
            try:
                if RECONNECT.read_text() == session:
                    RECONNECT.unlink(missing_ok=True)
                    with guard:
                        command(b"p")
            except FileNotFoundError:
                pass
            if not stop_reason and not online and time.monotonic() >= deadline:
                stop_reason = "timeout"
            if stop_reason:
                with guard:
                    if cancelled is None and cmd_fd >= 0:
                        try:
                            os.write(cmd_fd, b"x")  # OC_CMD_CANCEL
                        except OSError:
                            pass
                        cancelled = time.monotonic()
                if cancelled and time.monotonic() - cancelled > 8:
                    update(stop_reason)
                    os._exit(0 if stop_reason == "stopped" else 1)

    signal.signal(signal.SIGINT, cancel)
    signal.signal(signal.SIGTERM, cancel)
    update("starting")
    threading.Thread(target=watch, daemon=True).start()
    threading.Thread(target=check_data, daemon=True).start()
    try:
        code = tunnel.connect(update, set_control, args.group == "Off_Campus_Use",
                              args.no_dtls, traffic=traffic)
    except (OSError, AttributeError):
        code = 1
    finally:
        monitor.set()
        wake.set()
    if stop_reason:
        update(stop_reason)
    elif row["stage"] in {"address-changed", "expired", "certificate-error"}:
        pass
    elif online:
        update("ended")
    elif (not row["stage"].startswith("adapter-") and
          not row["stage"].endswith(("-error", "-cancelled", "-changed"))):
        update("failure-" + str(code))
    STOP.unlink(missing_ok=True)
    RECONNECT.unlink(missing_ok=True)
    return 0 if stop_reason == "stopped" else 1


def query():
    live = locked()
    r = status()
    if live:
        print(message(r.get("stage", "")))
        print("登录组", r.get("group", "未知"), "  外层传输", r.get("transport", "未知"))
        if r.get("health"):
            print(HEALTH.get(r["health"], ""), "  重连次数", r.get("reconnects", 0))
    else:
        print("格大 VPN 当前未运行。")
        if r.get("stage") not in (None, "ready", "reconnecting", "reconnected"):
            print(message(r["stage"]))
    if not live or not has_device():
        return 1
    try:
        print("默认出口", tunnel.route(), "  学校限定出口", tunnel.route("1.1.1.1", True))
        return 0 if (r.get("stage") in ACTIVE and r.get("health") == "ok" and
                     tunnel.route() != adapter.DEVICE and
                     tunnel.route("1.1.1.1", True) == adapter.DEVICE) else 1
    except (OSError, subprocess.SubprocessError):
        return 1


def start(args):
    if not tunnel.LIBRARY.is_file() or (HERE / "native.c").stat().st_mtime > tunnel.LIBRARY.stat().st_mtime:
        subprocess.run([HERE / "build.sh"], check=True)
    with LOCK.open("a") as fp:
        try:
            fcntl.flock(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("已有登录或隧道在运行，未重复登录。")
            rc = query()
            if rc == 0 and not args.no_wait and sys.stdin.isatty():
                return _guide_after_start(no_wait=False)
            return rc
        if has_device():
            raise SystemExit("utun88 已被其他程序使用，未改动该网卡。")
        if not tunnel.uplink():
            raise SystemExit(message("uplink-error"))
        if not 30 <= args.timeout <= 1800:
            raise SystemExit("登录时间范围为 30 到 1800 秒。")
        token = secrets.token_hex(12)
        cmd = [sys.executable, "-IS", str(Path(__file__).resolve()), "start", "--worker",
               str(fp.fileno()), token, "--group", args.group, "--timeout", str(args.timeout)]
        cmd.append("--no-dtls" if args.no_dtls else "--dtls")
        env = {k: v for k, v in os.environ.items() if k in
               {"HOME", "LANG", "TMPDIR", "USER", "LOGNAME", "__CF_USER_TEXT_ENCODING"}}
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
        child = subprocess.Popen(cmd, pass_fds=(fp.fileno(),), cwd=HERE.parent,
                                 start_new_session=True, env=env, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"格大 VPN · {args.group}   登录期间按 Ctrl+C 可取消。", flush=True)
    previous = ""
    try:
        while True:
            result = child.poll()
            r = status()
            stage = r.get("stage", "") if r.get("id") == token else ""
            if previous != stage:
                print(message(stage), flush=True)
                previous = stage
            if result is not None:
                if not stage:
                    print("启动失败，请检查运行组件。")
                return 1
            if stage in ACTIVE and has_device() and r.get("health") == "ok":
                print(f"✅ 格大隧道已就绪（{r.get('transport', 'TLS')} · utun88 收发正常）。", flush=True)
                return _guide_after_start(no_wait=args.no_wait or not sys.stdin.isatty())
            if stage in ACTIVE and r.get("health") == "down":
                print(HEALTH["down"], "后台将继续尝试恢复。")
                return 1
            time.sleep(.2)
    except KeyboardInterrupt:
        if child.poll() is None:
            atomic(STOP, token)
        return 130


def stop(force=False):
    if not locked():
        print("格大 VPN 已停止。")
        return 0
    session = status().get("id")
    if not session:
        raise SystemExit("正在启动，请稍后重试。")
    if not force and sys.stdin.isatty():
        state = clash_state()
        if state and state["uofg_active"]:
            print("⚠️ Clash Verge 当前仍在使用「格大 VPN · Mac」。直接断开会导致境外流量暂时中断。", flush=True)
            _open_clash_verge()
            print("请先在 Clash Verge 切回其他订阅（切换后将自动断开）；按回车立即强制断开，按 Ctrl+C 取消。", flush=True)
            try:
                while True:
                    ready, _, _ = select.select([sys.stdin], [], [], 0.5)
                    if ready:
                        sys.stdin.readline()
                        break
                    state = clash_state()
                    if state is None or not state["uofg_active"]:
                        print("✅ 检测到 Clash Verge 已切离格大订阅，正在安全断开格大 VPN…", flush=True)
                        break
            except KeyboardInterrupt:
                print("已取消断开，格大 VPN 保持运行。", flush=True)
                return 0
    atomic(STOP, session)
    for _ in range(60):
        if not locked() and not has_device():
            print("格大 VPN 和专用网卡已关闭，Clash 未改动。")
            return 0
        if status().get("id") != session:
            break
        time.sleep(.2)
    raise SystemExit("会话正在变化，请再运行一次检查。")


def reconnect():
    r = status()
    if not locked() or r.get("stage") not in ACTIVE or not r.get("id"):
        raise SystemExit("没有可重连的学校会话。")
    atomic(RECONNECT, r["id"])
    print("正在使用已有登录会话重建 TLS 连接…", flush=True)
    for _ in range(150):
        time.sleep(.2)
        now = status()
        if now.get("id") != r["id"] or not locked():
            break
        if now.get("reconnects", 0) > r.get("reconnects", 0) and now.get("health") == "ok":
            return query()
    print("尚未确认重连成功，请运行检查脚本。")
    return 1


def parse_args(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("start", "status", "stop", "reconnect"))
    parser.add_argument("--group", choices=("Campus_Use", "Off_Campus_Use"), default="Campus_Use")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--no-wait", action="store_true")
    parser.add_argument("--force", action="store_true")
    transport = parser.add_mutually_exclusive_group()
    transport.add_argument("--dtls", action="store_false", dest="no_dtls", default=False)
    transport.add_argument("--no-dtls", action="store_true", dest="no_dtls")
    parser.add_argument("--worker", nargs=2, help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main():
    os.umask(0o077)
    if sys.platform != "darwin" or os.geteuid() == 0:
        raise SystemExit("请用普通 macOS 用户运行，无需 sudo。")
    STATE.mkdir(mode=0o700, exist_ok=True)
    if STATE.is_symlink() or STATE.stat().st_uid != os.getuid() or STATE.stat().st_mode & 0o077:
        raise SystemExit("运行目录应仅归当前用户使用。")
    args = parse_args()
    if args.worker:
        return worker(args)
    if args.action == "status":
        return query()
    if args.action == "stop":
        return stop(force=args.force)
    if args.action == "reconnect":
        return reconnect()
    return start(args)


if __name__ == "__main__":
    sys.exit(main())
