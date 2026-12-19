"""No VPN, administrator prompt, real subscription or network access required."""
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

MAC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MAC))
import adapter
import check
import health
import manage
import render
import tunnel


class ProfileTests(unittest.TestCase):
    def test_generated_file_is_current(self):
        self.assertEqual(render.render(), render.OUTPUT.read_text())

    def test_exact_rules_and_order(self):
        def rules(text):
            return [s.strip()[2:] for s in text.split("\nrules:\n")[1].splitlines()
                    if s.strip().startswith("- ")]
        source = rules((render.ROOT / "uofg-clash-profile.yaml").read_text())
        mac = rules(render.render())
        self.assertEqual([r for r in mac if r in source], source)
        self.assertEqual([r for r in mac if r not in source], [
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve", "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve"])
        self.assertLess(mac.index("DOMAIN,gucsasa1.cent.gla.ac.uk,DIRECT"),
                        mac.index("DOMAIN-SUFFIX,gla.ac.uk,格大代理"))
        self.assertEqual(mac[-1], "MATCH,格大代理")

    @unittest.skipUnless(Path("/usr/bin/ruby").is_file(), "system Ruby YAML parser unavailable")
    def test_mihomo_config(self):
        doc = json.loads(subprocess.check_output(
            ["/usr/bin/ruby", "-ryaml", "-rjson", "-e", "print JSON.generate(YAML.safe_load(STDIN.read))"],
            input=render.render().encode()))
        self.assertEqual(doc["proxies"], [{"name": check.NODE, "type": "direct",
                                            "interface-name": adapter.DEVICE, "ip-version": "ipv4", "udp": True}])
        self.assertEqual(doc["proxy-groups"], [
            {"name": check.GROUP, "type": "select", "proxies": [check.NODE, "DIRECT"]}])
        self.assertFalse(doc["allow-lan"] or doc["ipv6"] or doc["dns"]["ipv6"])
        self.assertEqual(doc["mode"], "rule")
        self.assertFalse({"proxy-providers", "external-controller", "listeners", "secret"} & doc.keys())
        dns = doc["dns"]
        self.assertTrue(dns["listen"].startswith("127.0.0.1:"))
        self.assertIn("130.209.4.16#" + check.NODE, dns["nameserver"])
        self.assertTrue(all(x.endswith(("#" + check.NODE, "#" + check.GROUP))
                            for x in dns["nameserver"] + dns["nameserver-policy"]["+.gla.ac.uk"]))
        for host in ("gucsasa1.cent.gla.ac.uk", "login.microsoftonline.com", "+.msauth.net",
                     "ntp.aliyun.com", "ntp.ntsc.ac.cn", "time.apple.com"):
            self.assertIn(host, dns["fake-ip-filter"])
            self.assertEqual(dns["nameserver-policy"][host], ["223.5.5.5", "119.29.29.29"])


class AdapterTests(unittest.TestCase):
    def test_only_scoped_route(self):
        nic, route = adapter.commands("10.1.1.10", 1300)
        self.assertEqual(nic, ["/sbin/ifconfig", "utun88", "inet", "10.1.1.10", "10.1.1.10",
                               "netmask", "255.255.255.255", "mtu", "1300", "up"])
        self.assertEqual(route, ["/sbin/route", "-n", "add", "-inet", "-ifscope", "utun88",
                                 "default", "-interface", "utun88"])

    def test_bad_addresses_and_mtu(self):
        for address in ("0.0.0.0", "127.1.2.3", "::1", "169.254.1.2", "198.18.1.2",
                        "224.0.0.1", "255.255.255.255", "10.0.0.1\nup", "name"):
            with self.subTest(addr=address), self.assertRaises(ValueError):
                adapter.commands(address, 1300)
        for mtu in (-1, 575, 9001, "1500 0"):
            with self.subTest(mtu=mtu), self.assertRaises(ValueError):
                adapter.commands("10.0.0.1", mtu)

    def test_gateway_never_uses_a_tun(self):
        with mock.patch.object(tunnel, "route") as get, mock.patch.object(socket, "if_nametoindex", return_value=7):
            for name in ("utun88", "utun1024", "lo0", "ipsec0", "tun2"):
                get.return_value = name
                self.assertEqual(tunnel.uplink(), 0)
            get.return_value = "en0"
            self.assertEqual(tunnel.uplink(), 7)
            get.side_effect = OSError()
            self.assertEqual(tunnel.uplink(), 0)

    def test_browser_only_allows_sso_origins(self):
        for url in ("https://gucsasa1.cent.gla.ac.uk/+CSCOE+/saml/sp/login?x=1",
                    "https://login.microsoftonline.com:443/common/saml2"):
            self.assertTrue(tunnel.valid_url(url))
        for url in ("http://gucsasa1.cent.gla.ac.uk", "https://gucsasa1.cent.gla.ac.uk.example.org/",
                    "https://login.microsoftonline.com@evil.example/",
                    "https://user@login.microsoftonline.com/", "https://@login.microsoftonline.com/",
                    "https://login.microsoftonline.com:8443", "https://invalid:bad",
                    "https://login.microsoftonline.com/\nx", "file:///tmp/"):
            self.assertFalse(tunnel.valid_url(url), url)


class HealthTests(unittest.TestCase):
    def test_start_and_reconnect_require_real_return_traffic(self):
        state = health.Health()
        probe = mock.Mock(side_effect=[True, False, True])
        self.assertEqual(state.observe(1, 1, 100, probe), (True, False))
        self.assertEqual(state.observe(20, 2, 110, probe), (True, False))
        self.assertEqual(state.observe(40, 2, 110, probe), (None, False))
        state.reset()
        self.assertEqual(state.observe(50, 3, 120, probe), (False, False))
        self.assertEqual(state.observe(65, 4, 120, probe), (True, False))
        self.assertEqual(probe.call_count, 3)

    def test_no_burst_of_reconnections(self):
        state = health.Health()
        failed = lambda: False
        for t, recover in ((1, False), (16, True), (31, False), (46, False), (76, True)):
            self.assertEqual(state.observe(t, t, 0, failed), (False, recover))
        self.assertEqual(state.observe(91, 91, 12, failed), (True, False))
        self.assertEqual(state.attempts, 0)

    def test_probe_cannot_escape_if_binding_fails(self):
        with mock.patch.object(socket, "socket") as create, mock.patch.object(socket, "if_nametoindex", return_value=1):
            stream = create.return_value.__enter__.return_value
            stream.setsockopt.side_effect = OSError()
            self.assertFalse(health.reachable())
            stream.connect.assert_not_called()

    def test_single_owner_and_atomic_private_status(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with mock.patch.multiple(manage, STATE=root, STATUS=root/"status", LOCK=root/"lock"):
                self.assertEqual(manage.status(), {})
                manage.atomic(manage.STATUS, "malformed")
                self.assertEqual(manage.status(), {})
                manage.atomic(manage.STATUS, '{"stage":"ready"}')
                self.assertEqual(manage.status(), {"stage": "ready"})
                self.assertEqual(manage.STATUS.stat().st_mode & 0o077, 0)
                self.assertFalse(manage.locked())
                with manage.LOCK.open("a") as f:
                    manage.fcntl.flock(f, manage.fcntl.LOCK_EX)
                    self.assertTrue(manage.locked())
                self.assertFalse(manage.locked())


class StunTests(unittest.TestCase):
    nonce = bytes(range(12))
    magic = 0x2112A442

    def packet(self, attr=0x20, port=3478):
        ip = int(ipaddress.ip_address("192.0.2.28")) ^ (self.magic if attr == 0x20 else 0)
        return (b"\x00\x00\x00\x01" + socket.inet_aton("192.0.2.1")
                + struct.pack("!HHHI12sHHHHI", port, 0x101, 12, self.magic, self.nonce, attr, 8, 1, 99, ip))

    def test_stun_mapping(self):
        for attr in (1, 0x20):
            self.assertEqual(str(check.mapped_ip(self.packet(attr), self.nonce)), "192.0.2.28")

    def test_drop_invalid_stun_data(self):
        p = self.packet()
        for i in range(len(p)):
            self.assertIsNone(check.mapped_ip(p[:i], self.nonce))
        for data in (p + b"1", self.packet(port=80), b"\x01" + p[1:], self.packet(attr=2)):
            self.assertIsNone(check.mapped_ip(data, self.nonce))
        self.assertIsNone(check.mapped_ip(p, os.urandom(12)))


class DiagnosticTests(unittest.TestCase):
    def test_request_detail_and_compat_wrapper(self):
        err_proc = subprocess.CompletedProcess([], 28, stdout=b"", stderr=b"curl: (28) Connection timed out\n")
        with mock.patch.object(subprocess, "run", return_value=err_proc):
            code, body, err = check._request_detail(7897, "https://example.com/")
            self.assertEqual((code, body), (0, b""))
            self.assertIn("curl(28)", err)
            self.assertIn("Connection timed out", err)
            self.assertEqual(check.request(7897, "https://example.com/"), (0, b""))

        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired(["curl"], 18)):
            code, body, err = check._request_detail(7897, "https://example.com/", timeout=15)
            self.assertEqual((code, body, err), (0, b"", "timeout after 15s"))

    def test_trace_surfaces_error_reason(self):
        with mock.patch.object(check, "_request_detail", return_value=(0, b"", "curl(35): TLS error")):
            with self.assertRaisesRegex(OSError, "curl\\(35\\): TLS error"):
                check.trace(7897)
        with mock.patch.object(check, "_request_detail", return_value=(502, b"", "")):
            with self.assertRaisesRegex(OSError, "HTTP 502"):
                check.trace(7897)

    def test_campus_dns_cannot_escape_if_binding_fails_and_mask_ip(self):
        with mock.patch.object(socket, "socket") as create, mock.patch.object(socket, "if_nametoindex", return_value=3):
            sock = create.return_value.__enter__.return_value
            sock.setsockopt.side_effect = OSError("bind failed")
            ok, detail = check.probe_campus_dns()
            self.assertFalse(ok)
            self.assertIn("bind failed", detail)
            sock.sendto.assert_not_called()
        self.assertEqual(check._mask_ip(ipaddress.ip_address("198.51.100.42")), "198.51.100.*")


class ManageTests(unittest.TestCase):
    def test_cli_defaults_to_dtls(self):
        self.assertFalse(manage.parse_args(["start"]).no_dtls)
        self.assertFalse(manage.parse_args(["start", "--dtls"]).no_dtls)
        self.assertTrue(manage.parse_args(["start", "--no-dtls"]).no_dtls)
        self.assertTrue(manage.parse_args(["start", "--no-wait"]).no_wait)
        self.assertTrue(manage.parse_args(["stop", "--force"]).force)

    def test_clash_state_parsing_and_failure(self):
        def fake_get(now):
            def _get(path):
                if path == "configs":
                    return {"mode": "rule", "tun": {"enable": True}, "mixed-port": 7897}
                return {"proxies": {manage.CLASH_GROUP: {"now": now}}}
            return _get

        with mock.patch.object(manage, "_clash_get", side_effect=fake_get(manage.CLASH_NODE)):
            self.assertEqual(manage.clash_state(), {
                "mode": "rule", "tun": True, "mixed_port": 7897, "uofg_active": True
            })
        with mock.patch.object(manage, "_clash_get", side_effect=fake_get("DIRECT")):
            self.assertFalse(manage.clash_state()["uofg_active"])
        with mock.patch.object(manage, "_clash_get", side_effect=OSError("unavailable")):
            self.assertIsNone(manage.clash_state())

    def test_stop_force_skips_clash_wait(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with mock.patch.multiple(manage, STATE=root, STATUS=root / "status", STOP=root / "stop"), \
                    mock.patch.object(manage, "locked", side_effect=[True, False]), \
                    mock.patch.object(manage, "has_device", return_value=False), \
                    mock.patch.object(manage, "status", return_value={"id": "abc123"}), \
                    mock.patch.object(manage, "clash_state", return_value={"uofg_active": True}) as cs, \
                    mock.patch.object(manage, "_open_clash_verge") as opener:
                self.assertEqual(manage.stop(force=True), 0)
                cs.assert_not_called()
                opener.assert_not_called()
                self.assertEqual((root / "stop").read_text(), "abc123")


if __name__ == "__main__":
    unittest.main()
