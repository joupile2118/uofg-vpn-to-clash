"""Short-lived root helper. No shared libraries from the project, VPN tokens or shell input."""
import fcntl
import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys

DEVICE = "utun88"


def parameters(address, mtu):
    addr = ipaddress.IPv4Address(address)
    if (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved
            or addr in ipaddress.IPv4Network("0.0.0.0/8")
            or addr in ipaddress.IPv4Network("198.18.0.0/15")):
        raise ValueError("invalid address")
    if not 576 <= int(mtu) <= 9000:
        raise ValueError("invalid MTU")
    return str(addr), str(int(mtu))


def commands(address, mtu):
    address, mtu = parameters(address, mtu)
    return [
        ["/sbin/ifconfig", DEVICE, "inet", address, address, "netmask", "255.255.255.255",
         "mtu", mtu, "up"],
        ["/sbin/route", "-n", "add", "-inet", "-ifscope", DEVICE, "default", "-interface", DEVICE],
    ]


def create():
    channel, parent, address, mtu = sys.argv[1:]
    if os.geteuid() or not re.fullmatch(r"/private/tmp/uofg-[a-z0-9_]+/fd", channel):
        raise SystemExit(1)
    steps = commands(address, mtu)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
        control.settimeout(5)
        control.connect(channel)
        # Darwin SOL_LOCAL / LOCAL_PEERPID: pass the FD only to the calling launcher.
        if control.getsockopt(0, 2) != int(parent):
            raise SystemExit(2)
        stage = b"device"
        try:
            with socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL) as tun:
                # A Python AF_SYSTEM tuple takes (numeric control ID, unit).
                # CTLIOCGINFO = _IOWR('N', 3, struct ctl_info) on Darwin.
                stage = b"control"
                info = fcntl.ioctl(tun, 0xc0644e03, struct.pack("=I96s", 0,
                                                            b"com.apple.net.utun_control"))
                stage = b"connect"
                tun.connect((struct.unpack_from("=I", info)[0], int(DEVICE[4:]) + 1))
                stage = b"name"
                name = tun.getsockopt(socket.SYSPROTO_CONTROL, 2, 64).rstrip(b"\0")
                if name != DEVICE.encode():
                    raise ValueError("unexpected device")
                for stage, cmd in zip((b"address", b"route"), steps):
                    subprocess.run(cmd, check=True, capture_output=True, timeout=5,
                                   env={"PATH": "/usr/bin:/bin:/sbin:/usr/sbin"})
                stage = b"transfer"
                socket.send_fds(control, [b"ok"], [tun.fileno()])
                # Do not close the source until the receiver has installed its FD.
                control.settimeout(8)
                if control.recv(1) != b"+":
                    raise ValueError("handoff failed")
                # The kernel removes the utun and its scoped routes on last close.
        except Exception as exc:
            err = getattr(exc, "errno", None) or getattr(exc, "returncode", 0)
            control.sendall(stage + b"-" + type(exc).__name__.lower().encode() + b"-" + str(err).encode())
            raise SystemExit(3)


if __name__ == "__main__":
    create()
