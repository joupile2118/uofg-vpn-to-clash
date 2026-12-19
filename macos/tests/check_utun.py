"""Opt-in smoke test on a Mac: create an ephemeral scoped utun, then release it."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import adapter
import tunnel


def devices():
    return {name for _, name in socket.if_nameindex()}


def dns():
    return subprocess.check_output(["/usr/sbin/scutil", "--dns"])


def routes():
    return [tunnel.route(t) for t in ("default", "1.1.1.1", "130.209.15.122", "223.5.5.5")]


def before_release(fd):
    import select
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(adapter.DEVICE))
        udp.sendto(b"uofg-handoff", ("192.0.2.10", 49001))
    for _ in range(8):
        if not select.select([fd], [], [], .25)[0]:
            continue
        packet = os.read(fd, 8192)
        if packet.endswith(b"uofg-handoff"):
            print("Pre-release OK", flush=True)
            return
        print("Pre-release family/size", int.from_bytes(packet[:4], "big"), len(packet), flush=True)
        if not packet:
            break


def main():
    if os.geteuid() == 0 or adapter.DEVICE in devices():
        raise SystemExit("Run as a user with utun88 free.")
    before, original = routes(), dns()
    print("before", before, flush=True)
    # TEST-NET-2 is reserved for documentation. No packets sent to it.
    fd = tunnel.privileged_adapter("198.51.100.71", 1360, lambda e: print(e, flush=True), before_release)
    if fd < 0:
        raise SystemExit("adapter failed")
    try:
        assert adapter.DEVICE in devices()
        assert routes() == before, "unexpected change to unscoped routes"
        assert tunnel.route("8.8.8.8", True) == adapter.DEVICE
        assert original == dns(), "unexpected change to DNS"
        print("Scoped route and system DNS verified; default routes unchanged.", flush=True)
        # Test the actual kernel packet header expected by OpenConnect on macOS.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.setsockopt(socket.IPPROTO_IP, 25, socket.if_nametoindex(adapter.DEVICE))
            probe.sendto(b"uofg-utun-loopback-test", ("192.0.2.10", 49001))
        import select
        # macOS may emit IPv6 neighbour discovery before the first IPv4 datagram.
        deadline = time.monotonic() + 3
        families = []
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], .1)[0]:
                continue
            packet = os.read(fd, 8192)
            families.append(int.from_bytes(packet[:4], "big"))
            if not packet:
                raise AssertionError("unexpected EOF after descriptor handoff")
            if packet.endswith(b"uofg-utun-loopback-test"):
                assert packet[:4] == socket.AF_INET.to_bytes(4, "big")
                break
        else:
            raise AssertionError(("test datagram missing, families", families[:12]))
        print("Packet families", families[:12])
        print("IP_BOUND_IF delivered IPv4 datagram with Darwin header to the received FD.", flush=True)
    finally:
        os.close(fd)
    for _ in range(40):
        if adapter.DEVICE not in devices():
            break
        time.sleep(.1)
    assert adapter.DEVICE not in devices() and before == routes() and original == dns()
    print("Clean shutdown verified.")


if __name__ == "__main__":
    main()
