#!/usr/bin/env python3
"""One-click native Windows launcher for UofG Campus VPN (Edge SSO + OpenConnect Wintun)."""

import argparse
import ctypes
import http.cookiejar
import os
import re
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CLIENT_DIR = os.path.join(BASE_DIR, "client")
OPENCONNECT_DIR = os.path.join(BASE_DIR, "openconnect")
OPENCONNECT_EXE = os.path.join(OPENCONNECT_DIR, "openconnect.exe")
WINTUN_DLL = os.path.join(OPENCONNECT_DIR, "wintun.dll")
VPNC_SCRIPT_NAME = "vpnc-script-uofg.js"
VPNC_SCRIPT_PATH = os.path.join(OPENCONNECT_DIR, VPNC_SCRIPT_NAME)
TOKEN_TMP_PATH = os.path.join(CLIENT_DIR, ".uofg_token.tmp")

if CLIENT_DIR not in sys.path:
    sys.path.insert(0, CLIENT_DIR)

from connect_uofg_vpn import (  # noqa: E402
    DEFAULT_VPN_GROUP,
    DEFAULT_VPN_URL,
    build_auth_reply_xml,
    build_init_xml,
    capture_sso_token,
    post_xml_local,
)


def is_admin():
    """Return True if the current process has Windows Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def verify_openconnect_files():
    """Ensure required native OpenConnect and Wintun files are present."""
    missing = [p for p in (OPENCONNECT_EXE, WINTUN_DLL, VPNC_SCRIPT_PATH) if not os.path.isfile(p)]
    if missing:
        raise FileNotFoundError(
            "缺少以下必要组件文件，请确认 openconnect 目录完整:\n  " + "\n  ".join(missing)
        )


def obtain_session_token(vpn_url, vpn_group, timeout_sec):
    """Run SAML v2 init, open Edge for UofG SSO + MFA, and exchange for session-token."""
    cj = http.cookiejar.CookieJar()
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj),
        urllib.request.HTTPSHandler(context=ctx),
    )

    print("=== 1. 请求格大 AnyConnect SAML v2 初始化 ===", flush=True)
    init_xml = build_init_xml(vpn_url, vpn_group)
    resp_xml = post_xml_local(opener, vpn_url, init_xml)

    root = ET.fromstring(resp_xml)
    sso_login_el = root.find(".//sso-v2-login")
    cookie_name_el = root.find(".//sso-v2-token-cookie-name")
    opaque_m = re.search(r"<opaque\b[^>]*>.*?</opaque>", resp_xml, re.DOTALL)
    if sso_login_el is None or not sso_login_el.text or opaque_m is None:
        raise RuntimeError(f"Unexpected init XML response:\n{resp_xml}")

    sso_url = sso_login_el.text.strip()
    cookie_name = (
        cookie_name_el.text.strip()
        if cookie_name_el is not None and cookie_name_el.text
        else "acSamlv2Token"
    )
    opaque_xml = opaque_m.group(0)

    print("=== 2. 正在打开本机 Microsoft Edge 进行格大 SSO + MFA 登录 ===", flush=True)
    profile_dir = os.path.join(CLIENT_DIR, "sso_profile")
    tok_kind, tok_val = capture_sso_token(
        sso_url,
        profile_dir=profile_dir,
        cookie_name=cookie_name,
        timeout_sec=timeout_sec,
    )

    if tok_kind == "webvpn":
        return tok_val

    print("=== 3. 正在换取 AnyConnect session-token ===", flush=True)
    auth_reply_xml = build_auth_reply_xml(opaque_xml, tok_val)
    reply_xml = post_xml_local(opener, vpn_url, auth_reply_xml)
    reply_root = ET.fromstring(reply_xml)
    sess_el = reply_root.find(".//session-token")
    if sess_el is None or not sess_el.text:
        raise RuntimeError(f"Failed to obtain session-token:\n{reply_xml}")
    return sess_el.text.strip()


def run_openconnect_tunnel(session_token, vpn_url, iface_name, no_dtls):
    """Launch native openconnect.exe with isolated Wintun script (must run as Admin)."""
    vpn_host = urllib.parse.urlparse(vpn_url).hostname
    oc_cmd = [
        OPENCONNECT_EXE,
        "--protocol=anyconnect",
        "--cookie-on-stdin",
        f"--interface={iface_name}",
        f"--script={VPNC_SCRIPT_NAME}",
    ]
    if no_dtls:
        oc_cmd.append("--no-dtls")
    oc_cmd.append(vpn_host)

    print(f"=== 4. 正在启动原生 OpenConnect + Wintun ({iface_name}) ===", flush=True)
    print(f"连接成功后，Clash Verge Rev 中的「格拉斯哥校园VPN」将通过网卡 {iface_name} 转发流量。", flush=True)
    print("请保持此窗口开启；按 Ctrl+C 可断开隧道并清理路由。", flush=True)

    proc = subprocess.Popen(
        oc_cmd,
        cwd=OPENCONNECT_DIR,
        stdin=subprocess.PIPE,
        text=True,
    )
    try:
        proc.communicate(input=session_token + "\n")
    except KeyboardInterrupt:
        print("\n正在断开格大 VPN 隧道...", flush=True)
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
        return

    if proc.returncode not in (0, None):
        raise RuntimeError(f"openconnect.exe exited with code {proc.returncode}")


def elevate_and_connect(session_token, args):
    """Save token briefly to temp file and spawn an elevated --connect-only window."""
    os.makedirs(CLIENT_DIR, exist_ok=True)
    with open(TOKEN_TMP_PATH, "w", encoding="utf-8") as tf:
        tf.write(session_token)

    child_args = [
        os.path.abspath(__file__),
        "--connect-only",
        "--token-file",
        TOKEN_TMP_PATH,
        "--interface",
        args.interface,
        "--vpn-url",
        args.vpn_url,
    ]
    if args.no_dtls:
        child_args.append("--no-dtls")

    cmdline = subprocess.list2cmdline(child_args)
    print("=== 4. 请求管理员权限（UAC）以创建 Wintun 虚拟网卡 ===", flush=True)
    print("请在弹出的权限确认窗口中点击「是」。", flush=True)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, cmdline, BASE_DIR, 1)
    if rc <= 32:
        try:
            if os.path.exists(TOKEN_TMP_PATH):
                os.remove(TOKEN_TMP_PATH)
        except OSError:
            pass
        raise RuntimeError(f"无法请求管理员权限（ShellExecuteW 返回 {rc}），请右键以管理员身份运行 start_uofg_vpn.bat。")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description="Launch UofG AnyConnect VPN via Windows Edge SSO + native OpenConnect Wintun."
    )
    parser.add_argument("--interface", default="UofG-VPN", help="Wintun interface name (default: UofG-VPN)")
    parser.add_argument("--vpn-url", default=DEFAULT_VPN_URL, help="AnyConnect portal URL")
    parser.add_argument("--vpn-group", default=DEFAULT_VPN_GROUP, help="AnyConnect group name")
    parser.add_argument(
        "--no-dtls",
        action="store_true",
        help="Disable DTLS (UDP 443) and fall back to pure TLS if ISP throttles UDP",
    )
    parser.add_argument("--timeout", type=int, default=300, help="SSO login timeout in seconds")
    parser.add_argument("--connect-only", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--token-file", default="", help=argparse.SUPPRESS)
    args = parser.parse_args()

    verify_openconnect_files()

    if args.connect_only:
        try:
            subprocess.run(["chcp", "65001"], shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            token_path = args.token_file or TOKEN_TMP_PATH
            try:
                with open(token_path, "r", encoding="utf-8") as tf:
                    session_token = tf.read().strip()
            finally:
                try:
                    if os.path.exists(token_path):
                        os.remove(token_path)
                except OSError:
                    pass
            if not session_token:
                raise RuntimeError("未读取到有效的 session-token。")
            run_openconnect_tunnel(session_token, args.vpn_url, args.interface, args.no_dtls)
        finally:
            print("")
            try:
                input("隧道已退出，按回车键关闭窗口...")
            except EOFError:
                pass
        return

    session_token = obtain_session_token(args.vpn_url, args.vpn_group, args.timeout)
    if is_admin():
        run_openconnect_tunnel(session_token, args.vpn_url, args.interface, args.no_dtls)
    else:
        elevate_and_connect(session_token, args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[运行失败] {exc}", file=sys.stderr)
        sys.exit(1)
