"""Probe the VPN data plane without using the system DNS, proxy or default route."""
import socket

from adapter import DEVICE

IP_BOUND_IF = getattr(socket, "IP_BOUND_IF", 25)  # Darwin <netinet/in.h>


def reachable():
    # A completed TCP handshake proves that packets returned through the utun.
    # No query, hostname, account data or application payload is transmitted.
    for target in ("1.1.1.1", "8.8.8.8"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                stream.settimeout(4)
                stream.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(DEVICE))
                stream.connect((target, 443))
                return True
        except OSError:
            continue
    return False


class Health:
    """Use incoming packets when possible. Back off if the network stays down."""

    def __init__(self):
        self.last_rx = 0
        self.last_tx = 0
        self.next_check = 0
        self.next_recovery = 0
        self.failures = 0
        self.attempts = 0

    def reset(self):
        self.next_check = 0
        self.failures = 0

    def observe(self, now, tx, rx, probe=reachable):
        # Force an actual test at setup and after each reconnect, even when
        # there were packets on the old connection. An idle VPN needs fewer.
        fresh = not self.next_check
        received = rx > self.last_rx
        sent = tx > self.last_tx
        self.last_tx, self.last_rx = tx, rx
        if received and not fresh:
            ok = True
        elif not sent and now < self.next_check:
            return None, False
        else:
            ok = probe()
        if ok:
            self.failures = self.attempts = 0
            self.next_recovery = 0
            self.next_check = now + 120
            return True, False
        self.next_check = now + 10
        self.failures += 1
        if self.failures < 2 or now < self.next_recovery:
            return False, False
        self.next_recovery = now + min(300, 60 * (2 ** min(self.attempts, 3)))
        self.attempts += 1
        return False, True
