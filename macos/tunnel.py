"""Native OpenConnect callbacks. Keep the session and the browser unprivileged."""
import ctypes as ct
import os
import re
import shlex
import socket
import time
import select
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
LIBRARY = HERE.parent / ".macos-runtime/native.dylib"
sys.path.insert(0, str(HERE))
import adapter

UPLINK = ct.CFUNCTYPE(ct.c_uint)
BROWSER = ct.CFUNCTYPE(ct.c_int, ct.c_char_p)
ADAPTER = ct.CFUNCTYPE(ct.c_int, ct.c_char_p, ct.c_int)
EVENT = ct.CFUNCTYPE(None, ct.c_char_p)
CONTROL = ct.CFUNCTYPE(None, ct.c_int)
TRAFFIC = ct.CFUNCTYPE(None, ct.c_uint64, ct.c_uint64)


class Callbacks(ct.Structure):
    _fields_ = [("uplink", UPLINK), ("browser", BROWSER), ("adapter", ADAPTER),
                ("event", EVENT), ("control", CONTROL), ("traffic", TRAFFIC)]


def route(target="default", scoped=False):
    options = ["-ifscope", adapter.DEVICE] if scoped else []
    out = subprocess.check_output(["/sbin/route", "-n", "get", *options, target],
                                  stderr=subprocess.DEVNULL, text=True, timeout=4)
    m = re.search(r"^\s*interface:\s*(\w+)", out, re.M)
    if not m:
        raise OSError("no route")
    return m.group(1)


def uplink():
    try:
        dev = route()
        if dev.startswith(("utun", "tun", "lo", "ipsec", "gif", "stf")):
            return 0
        return socket.if_nametoindex(dev)
    except (OSError, subprocess.SubprocessError):
        return 0


def valid_url(url):
    try:
        p = urlsplit(url)
        return (p.scheme == "https" and p.username is None and p.password is None
                and p.port in (443, None) and not re.search(r"[\x00-\x20\\]", url)
                and p.hostname in {"gucsasa1.cent.gla.ac.uk", "login.microsoftonline.com",
                                   "login.microsoft.com", "login.microsoftonline-p.com"})
    except (UnicodeError, ValueError):
        return False


def open_url(url):
    # Launch Services keeps the SAML URL out of subprocess command lines.
    cf = ct.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    ls = ct.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
    cf.CFURLCreateWithBytes.restype = ct.c_void_p
    cf.CFURLCreateWithBytes.argtypes = [ct.c_void_p, ct.c_char_p, ct.c_long,
                                        ct.c_uint32, ct.c_void_p]
    cf.CFRelease.argtypes = [ct.c_void_p]
    cf.CFRelease.restype = None
    ls.LSOpenCFURLRef.argtypes = [ct.c_void_p, ct.c_void_p]
    ls.LSOpenCFURLRef.restype = ct.c_int32
    obj = cf.CFURLCreateWithBytes(None, url, len(url), 0x08000100, None)
    if not obj:
        return -1
    try:
        return ls.LSOpenCFURLRef(obj, None)
    finally:
        cf.CFRelease(obj)


def privileged_adapter(ip, mtu, event, before_release=None):
    address, mtu = adapter.parameters(ip, mtu)
    previous = route()
    with tempfile.TemporaryDirectory(prefix="uofg-", dir="/private/tmp") as folder, \
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        path = folder + "/fd"
        listener.bind(path)
        listener.listen(1)
        # Pass a snapshot of the short helper. The privileged interpreter
        # imports only the system standard library (-I -S), never our project.
        code = (HERE / "adapter.py").read_text()
        cmd = shlex.join(["/usr/bin/python3", "-IS", "-c", code, path,
                          str(os.getpid()), address, mtu])
        script = ('on run argv\n'
                  'do shell script (item 1 of argv) with administrator privileges '
                  'with prompt "格大 VPN 需要创建 utun88 专用网卡和接口限定路由。"\n'
                  'end run')
        event("admin")
        fds = []
        with subprocess.Popen(["/usr/bin/osascript", "-e", script, cmd],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as job:
            try:
                end = time.monotonic() + 150
                while not select.select([listener], [], [], .2)[0]:
                    if job.poll() is not None:
                        event("admin-cancelled" if b"(-128)" in job.stderr.read() else "admin-error")
                        return -1
                    if time.monotonic() > end:
                        raise TimeoutError("authorization timeout")
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(15)
                    msg, fds, flags, _ = socket.recv_fds(peer, 64, 1)
                    if msg != b"ok" or len(fds) != 1 or flags & socket.MSG_CTRUNC:
                        event("adapter-" + (msg.decode() if re.fullmatch(rb"[a-z-]+-\d+", msg) else "error"))
                        for fd in fds:
                            os.close(fd)
                        return -1
                    os.set_inheritable(fds[0], False)
                    if before_release is not None:
                        before_release(fds[0])
                    peer.sendall(b"+")
                if job.wait(timeout=6):
                    raise OSError("adapter handoff failed")
            except BaseException:
                if job.poll() is None:
                    job.kill()
                for fd in fds:
                    os.close(fd)
                raise
        with socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL, fileno=fds[0]) as dev:
            if (dev.getsockopt(socket.SYSPROTO_CONTROL, 2, 64).rstrip(b"\0") != adapter.DEVICE.encode()
                    or route() != previous or route("1.1.1.1", True) != adapter.DEVICE
                    or route("1.1.1.1") == adapter.DEVICE):
                event("route-error")
                return -1
            os.set_inheritable(dev.fileno(), False)
            dev.setblocking(False)
            return dev.detach()


def connect(event, control, off_campus=False, no_dtls=False, probe=False,
            traffic=lambda tx, rx: None):
    lib = ct.CDLL(str(LIBRARY))
    lib.uofg_connect.argtypes = [ct.POINTER(Callbacks), ct.c_int, ct.c_int]
    lib.uofg_connect.restype = ct.c_int

    def browser(raw):
        try:
            if not raw or not valid_url(raw.decode()):
                event("browser-origin-error")
                return -1
            event("sso-available")
            if probe:
                return -1
            if open_url(raw):
                event("browser-error")
                return -1
            event("browser")
            return 0
        except Exception:
            event("browser-error")
            return -1

    def make_adapter(raw, mtu):
        try:
            if not probe:
                return privileged_adapter(raw.decode("ascii"), mtu, event)
        except (OSError, ValueError, subprocess.SubprocessError):
            event("adapter-error")
        return -1

    cb = Callbacks(UPLINK(uplink), BROWSER(browser), ADAPTER(make_adapter),
                   EVENT(lambda raw: event(raw.decode("ascii"))), CONTROL(control), TRAFFIC(traffic))
    return lib.uofg_connect(ct.byref(cb), off_campus, no_dtls)


if __name__ == "__main__":
    if sys.argv[1:] != ["--probe-sso"] or os.geteuid() == 0:
        raise SystemExit("Use --probe-sso to check the SSO handshake only.")
    import signal
    signal.alarm(45)
    events = []
    cmd = [-1]
    def set_control(fd):
        cmd[0] = fd
    def note(event):
        print(event, flush=True)
        events.append(event)
        if event == "sso-available" and cmd[0] >= 0:
            try:
                os.write(cmd[0], b"x")
            except OSError:
                pass
    print("Checking the pre-login exchange only. Browser disabled.", flush=True)
    rc = connect(note, set_control, probe=True)
    sys.exit(0 if "sso-available" in events and rc == 2 else 1)
