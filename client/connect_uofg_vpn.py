#!/usr/bin/env python3
"""University of Glasgow (UofG) Cisco AnyConnect SAML v2 SSO + MFA helper.

Supports two modes:
  1. --mode openwrt (default):
     Performs AnyConnect SAML v2 init via your OpenWrt router, opens Edge/Chrome
     for interactive UofG Microsoft SSO + MFA, exchanges `acSamlv2Token` for an
     AnyConnect `session-token`, starts `/etc/uofg-vpn/start.sh` on OpenWrt,
     and pokes Mihomo's fallback group to immediately switch traffic back to UofG VPN.

  2. --mode local:
     Runs AnyConnect SAML v2 init directly from your PC (no OpenWrt required),
     captures the `session-token`, and either:
       - prints it (`--token-only`) for piping into any `openconnect --cookie-on-stdin`, or
       - starts local `openconnect` with `ocproxy -D <port>` (`--ocproxy-port 1080`)
         so Clash Verge Rev / Mihomo Party can immediately use `socks5://127.0.0.1:1080`
         as a long-lived UofG VPN node without modifying system routes.
"""

import argparse
import http.cookiejar
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import traceback
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

from playwright.sync_api import sync_playwright

DEFAULT_VPN_URL = "https://gucsasa1.cent.gla.ac.uk/"
DEFAULT_VPN_GROUP = "Campus_Use"
DEFAULT_FALLBACK_GROUP = "格大优先-自动切机场"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

ANYCONNECT_HEADERS = {
    "User-Agent": "AnyConnect Linux_64 4.10.07061",
    "Accept": "*/*",
    "Accept-Encoding": "identity",
    "X-Transcend-Version": "1",
    "X-Aggregate-Auth": "1",
    "X-Support-HTTP-Auth": "true",
    "Content-Type": "application/x-www-form-urlencoded",
}


class TeeStream:
    def __init__(self, orig, logf):
        self.orig = orig
        self.logf = logf

    def write(self, data):
        self.orig.write(data)
        self.orig.flush()
        self.logf.write(data)
        self.logf.flush()

    def flush(self):
        self.orig.flush()
        self.logf.flush()


def detect_lan_bind_ip(router_ip):
    """Find local interface IP on the router subnet so SSH bypasses PC VPN/TUN adapters."""
    parts = router_ip.split(".")
    prefix = ".".join(parts[:3]) + "." if len(parts) == 4 else ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((router_ip, 22))
        ip = s.getsockname()[0]
        s.close()
        if not prefix or ip.startswith(prefix):
            return ip
    except Exception:
        pass
    if prefix:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if ip.startswith(prefix):
                    return ip
        except Exception:
            pass
    return None


def build_ssh_opts(router_ip, ssh_key=None, interactive_auth=False):
    null_dev = "NUL" if os.name == "nt" else "/dev/null"
    opts = [
        "-o", "StrictHostKeyChecking=no",
        "-o", f"UserKnownHostsFile={null_dev}",
        "-o", "ConnectTimeout=10",
    ]
    if not interactive_auth:
        opts.extend(["-o", "BatchMode=yes"])
    if ssh_key:
        opts.extend(["-i", ssh_key])
    bind_ip = detect_lan_bind_ip(router_ip)
    if bind_ip:
        opts.extend(["-o", f"BindAddress={bind_ip}"])
    return opts


def ssh_run(router_host, ssh_opts, cmd, stdin_data=None, timeout=30):
    ssh_bin = "ssh.exe" if os.name == "nt" else "ssh"
    return subprocess.run(
        [ssh_bin, *ssh_opts, router_host, cmd],
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def post_xml_via_router(router_host, ssh_opts, vpn_url, xml_body, reset_cookies=False):
    hdr_args = " ".join(f"-H '{k}: {v}'" for k, v in ANYCONNECT_HEADERS.items())
    cj_flag = "-c /tmp/uofg_cj" if reset_cookies else "-b /tmp/uofg_cj -c /tmp/uofg_cj"
    pre = "rm -f /tmp/uofg_cj && " if reset_cookies else ""
    curl_cmd = f"{pre}curl -sk --max-time 15 {cj_flag} {hdr_args} -X POST '{vpn_url}' --data-binary @-"
    r = ssh_run(router_host, ssh_opts, curl_cmd, stdin_data=xml_body, timeout=25)
    if r.returncode != 0:
        raise RuntimeError(f"Router curl failed ({r.returncode}): {r.stderr}")
    return r.stdout


def post_xml_local(opener, vpn_url, xml_body):
    req = urllib.request.Request(
        vpn_url,
        data=xml_body.encode("utf-8"),
        headers=ANYCONNECT_HEADERS,
        method="POST",
    )
    with opener.open(req, timeout=20) as resp:
        return resp.read().decode("utf-8", errors="replace")


def capture_sso_token(sso_url, profile_dir, cookie_name="acSamlv2Token", timeout_sec=300):
    os.makedirs(profile_dir, exist_ok=True)
    with sync_playwright() as p:
        ctx = None
        for channel in ("msedge", "chrome", None):
            try:
                kwargs = dict(
                    user_data_dir=profile_dir,
                    headless=False,
                    args=[
                        "--disable-blink-features=AutomationControlled",
                        "--window-size=1000,760",
                    ],
                )
                if channel:
                    kwargs["channel"] = channel
                ctx = p.chromium.launch_persistent_context(**kwargs)
                print(f"BROWSER_LAUNCHED (channel={channel or 'chromium'})", flush=True)
                break
            except Exception as e:
                print(f"Launch channel={channel or 'chromium'} failed: {e}", flush=True)
        if ctx is None:
            raise RuntimeError(
                "Failed to launch Edge/Chrome/Chromium via Playwright. "
                "Install Playwright browsers or ensure Edge/Chrome is installed."
            )

        try:
            ctx.clear_cookies(domain="gucsasa1.cent.gla.ac.uk")
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            try:
                page.goto(sso_url, wait_until="domcontentloaded", timeout=30000)
            except Exception as e:
                print(f"Initial page.goto warning: {e}", flush=True)
            try:
                page.bring_to_front()
            except Exception:
                pass
            print(f"Waiting for UofG SSO + MFA completion in browser (up to {timeout_sec}s)...", flush=True)

            last_url = None
            start = time.time()
            while time.time() - start < timeout_sec:
                try:
                    cur_url = page.url or ""
                except Exception:
                    cur_url = ""
                if cur_url and cur_url != last_url:
                    print(f"URL: {cur_url.split('?')[0]}", flush=True)
                    last_url = cur_url

                for c in ctx.cookies():
                    dom = (c.get("domain") or "").lower()
                    name = c.get("name") or ""
                    val = c.get("value") or ""
                    if "gla.ac.uk" in dom and val:
                        if name == cookie_name:
                            print(f"SSO_TOKEN_CAPTURED ({name}, len={len(val)})", flush=True)
                            return ("sso", val)
                        if name == "webvpn":
                            print(f"WEBVPN_COOKIE_CAPTURED (len={len(val)})", flush=True)
                            return ("webvpn", val)
                time.sleep(0.5)
            raise TimeoutError(f"Timed out waiting for UofG SSO login (last URL: {last_url}).")
        finally:
            try:
                ctx.close()
            except Exception:
                pass


def build_init_xml(vpn_url, vpn_group):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<config-auth client="vpn" type="init" aggregate-auth-version="2">'
        '<version who="vpn">4.10.07061</version>'
        '<device-id>linux-64</device-id>'
        f'<group-select>{xml_escape(vpn_group)}</group-select>'
        f'<group-access>{xml_escape(vpn_url)}</group-access>'
        '<capabilities><auth-method>single-sign-on-v2</auth-method></capabilities>'
        '</config-auth>'
    )


def build_auth_reply_xml(opaque_xml, sso_token):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<config-auth client="vpn" type="auth-reply" aggregate-auth-version="2">'
        '<version who="vpn">4.10.07061</version>'
        '<device-id>linux-64</device-id>'
        '<session-token/>'
        '<session-id/>'
        f'{opaque_xml}'
        f'<auth><sso-token>{xml_escape(sso_token)}</sso-token></auth>'
        '</config-auth>'
    )


def main():
    parser = argparse.ArgumentParser(description="UofG Cisco AnyConnect SAML v2 SSO helper for OpenWrt/Clash")
    parser.add_argument("--mode", choices=("openwrt", "local"), default="openwrt",
                        help="'openwrt' starts OpenConnect on router via SSH; 'local' obtains token locally.")
    parser.add_argument("--router-ip", default=os.environ.get("ROUTER_IP", "192.168.10.1"),
                        help="OpenWrt router IP (openwrt mode)")
    parser.add_argument("--ssh-user", default=os.environ.get("SSH_USER", "root"),
                        help="SSH username on OpenWrt (default: root)")
    parser.add_argument("--ssh-key", default=os.environ.get("SSH_KEY"),
                        help="Optional path to SSH private key")
    parser.add_argument("--interactive-ssh", action="store_true",
                        help="Allow SSH password prompt if SSH key is not configured")
    parser.add_argument("--mihomo-port", type=int, default=int(os.environ.get("MIHOMO_PORT", "9090")),
                        help="Mihomo API port on OpenWrt (default: 9090)")
    parser.add_argument("--secret", default=os.environ.get("MIHOMO_SECRET", ""),
                        help="Mihomo API Bearer secret (optional)")
    parser.add_argument("--fallback-group", default=DEFAULT_FALLBACK_GROUP,
                        help="Mihomo fallback group name to poke after VPN connects")
    parser.add_argument("--vpn-url", default=DEFAULT_VPN_URL, help="AnyConnect portal URL")
    parser.add_argument("--vpn-group", default=DEFAULT_VPN_GROUP, help="AnyConnect group name")
    parser.add_argument("--profile-dir", default=os.path.join(SCRIPT_DIR, "sso_profile"),
                        help="Persistent browser profile directory (remembers Microsoft MFA)")
    parser.add_argument("--timeout", type=int, default=300, help="SSO login timeout in seconds")
    parser.add_argument("--token-only", action="store_true",
                        help="(local mode) Only print the AnyConnect session-token to stdout")
    parser.add_argument("--ocproxy-port", type=int, default=0,
                        help="(local mode) Launch openconnect + ocproxy SOCKS5 on this localhost port (e.g. 1080)")
    args = parser.parse_args()

    router_host = f"{args.ssh_user}@{args.router_ip}"
    ssh_opts = build_ssh_opts(args.router_ip, args.ssh_key, args.interactive_ssh) if args.mode == "openwrt" else []

    opener = None
    if args.mode == "local":
        cj = http.cookiejar.CookieJar()
        ctx = ssl.create_default_context()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj),
            urllib.request.HTTPSHandler(context=ctx),
        )

    print(f"=== 1. Requesting AnyConnect SAML v2 init ({args.mode} mode) ===", flush=True)
    init_xml = build_init_xml(args.vpn_url, args.vpn_group)
    if args.mode == "openwrt":
        resp_xml = post_xml_via_router(router_host, ssh_opts, args.vpn_url, init_xml, reset_cookies=True)
    else:
        resp_xml = post_xml_local(opener, args.vpn_url, init_xml)

    root = ET.fromstring(resp_xml)
    sso_login_el = root.find(".//sso-v2-login")
    cookie_name_el = root.find(".//sso-v2-token-cookie-name")
    opaque_m = re.search(r"<opaque\b[^>]*>.*?</opaque>", resp_xml, re.DOTALL)
    if sso_login_el is None or not sso_login_el.text or opaque_m is None:
        raise RuntimeError(f"Unexpected init XML response:\n{resp_xml}")

    sso_url = sso_login_el.text.strip()
    cookie_name = cookie_name_el.text.strip() if cookie_name_el is not None and cookie_name_el.text else "acSamlv2Token"
    opaque_xml = opaque_m.group(0)
    print(f"SSO login URL obtained (cookie={cookie_name}).", flush=True)

    print("=== 2. Opening browser for UofG SSO + MFA ===", flush=True)
    tok_kind, tok_val = capture_sso_token(
        sso_url, profile_dir=args.profile_dir, cookie_name=cookie_name, timeout_sec=args.timeout
    )

    if tok_kind == "webvpn":
        session_token = tok_val
        print("SESSION_TOKEN_DIRECT_OK", flush=True)
    else:
        print("=== 3. Exchanging sso-token for AnyConnect session-token ===", flush=True)
        auth_reply_xml = build_auth_reply_xml(opaque_xml, tok_val)
        if args.mode == "openwrt":
            reply_xml = post_xml_via_router(router_host, ssh_opts, args.vpn_url, auth_reply_xml, reset_cookies=False)
        else:
            reply_xml = post_xml_local(opener, args.vpn_url, auth_reply_xml)

        reply_root = ET.fromstring(reply_xml)
        sess_el = reply_root.find(".//session-token")
        if sess_el is None or not sess_el.text:
            raise RuntimeError(f"Failed to obtain session-token:\n{reply_xml}")
        session_token = sess_el.text.strip()
        print("SESSION_TOKEN_OK", flush=True)

    if args.mode == "local":
        if args.ocproxy_port > 0:
            oc_bin = shutil.which("openconnect")
            ocp_bin = shutil.which("ocproxy")
            if not oc_bin or not ocp_bin:
                raise RuntimeError("Both 'openconnect' and 'ocproxy' must be installed in PATH for --ocproxy-port.")
            vpn_host = urllib.parse.urlparse(args.vpn_url).hostname
            print(f"=== 4. Starting local OpenConnect + ocproxy on socks5://127.0.0.1:{args.ocproxy_port} ===", flush=True)
            proc = subprocess.Popen(
                [
                    oc_bin,
                    "--protocol=anyconnect",
                    "--cookie-on-stdin",
                    "--script-tun",
                    "--script", f"{ocp_bin} -D {args.ocproxy_port}",
                    vpn_host,
                ],
                stdin=subprocess.PIPE,
                text=True,
            )
            proc.communicate(input=session_token + "\n")
            return
        if args.token_only:
            print(session_token, flush=True)
        else:
            vpn_host = urllib.parse.urlparse(args.vpn_url).hostname
            print("\nSession token acquired! Run OpenConnect with:")
            print(f"  printf '%s\\n' '<TOKEN>' | sudo openconnect --protocol=anyconnect --cookie-on-stdin {vpn_host}")
            print(f"Or expose as Clash SOCKS5 node (macOS/Linux with ocproxy):")
            print(f"  printf '%s\\n' '<TOKEN>' | openconnect --protocol=anyconnect --cookie-on-stdin --script-tun --script 'ocproxy -D 1080' {vpn_host}")
            print(f"\nSESSION_TOKEN={session_token}")
        return

    print(f"=== 4. Starting OpenConnect tunnel on OpenWrt ({args.router_ip}) ===", flush=True)
    start_res = ssh_run(router_host, ssh_opts, "/etc/uofg-vpn/start.sh", stdin_data=session_token + "\n", timeout=30)
    print(start_res.stdout, flush=True)
    if start_res.stderr:
        print("STDERR:", start_res.stderr, flush=True)
    if start_res.returncode != 0:
        raise RuntimeError(f"start.sh failed with code {start_res.returncode}")

    print("=== 5. Waiting 8s for tun-uofg, refreshing Mihomo fallback group, and verifying ===", flush=True)
    time.sleep(8)
    enc_group = urllib.parse.quote(args.fallback_group, safe="")
    auth_arg = f'-H "Authorization: Bearer {args.secret}"' if args.secret else ""
    verify_cmd = f"""
echo "---REFRESH_FALLBACK---"
curl -s {auth_arg} "http://127.0.0.1:{args.mihomo_port}/group/{enc_group}/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000" | head -c 200
echo ""
echo "---TUN---"
ip -4 addr show tun-uofg || true
echo "---TABLE_100---"
ip route show table 100 || true
ip rule | grep -E "100|uofg" || true
echo "---OVERSEAS_IPINFO---"
curl -s --max-time 15 https://ipinfo.io/json || true
echo ""
"""
    v = ssh_run(router_host, ssh_opts, verify_cmd, timeout=60)
    print(v.stdout, flush=True)
    if v.stderr:
        print("STDERR:", v.stderr, flush=True)
    print("VPN_VERIFIED", flush=True)


if __name__ == "__main__":
    log_path = os.path.join(SCRIPT_DIR, "uofg_vpn_last_run.log")
    if "--token-only" in sys.argv:
        main()
    else:
        with open(log_path, "w", encoding="utf-8", buffering=1) as lf:
            sys.stdout = TeeStream(sys.__stdout__, lf)
            sys.stderr = TeeStream(sys.__stderr__, lf)
            try:
                main()
            except Exception:
                traceback.print_exc()
                sys.exit(1)
            finally:
                sys.stdout = sys.__stdout__
                sys.stderr = sys.__stderr__
