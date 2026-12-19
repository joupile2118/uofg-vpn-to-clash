"""Keep Windows and macOS rules in sync without parsing private Clash profiles."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "uofg-clash-macos.yaml"


def render():
    windows = (ROOT / "uofg-clash-profile.yaml").read_text()
    template = windows[windows.index("mixed-port:"):]
    changes = [
        ('# 原生 Windows OpenConnect + Wintun 虚拟网卡直出（零转发损耗，支持 TCP + UDP）',
         '# 只从学校独立的 utun88 发送。由 Clash Verge 自身的 TUN 接收应用流量。'),
        ('interface-name: "UofG-VPN"', 'interface-name: utun88\n    udp: true'),
        ('原生 Wintun 支持', '原生 utun 支持'),
        ('  nameserver:\n', '  nameserver:\n'
                            '    # 校内 DNS 与两条 DoH 并行，减少长距离连接首次解析的等待。\n'
                            '    - "130.209.4.16#格大校园VPN"\n'),
        ('    "time.apple.com":', '    "ntp.aliyun.com":\n      - 223.5.5.5\n      - 119.29.29.29\n'
                                 '    "ntp.ntsc.ac.cn":\n      - 223.5.5.5\n      - 119.29.29.29\n'
                                 '    "time.apple.com":'),
        ('  - GEOSITE,private,DIRECT', '  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve\n'
                                        '  - IP-CIDR6,::1/128,DIRECT,no-resolve\n'
                                        '  - IP-CIDR6,fc00::/7,DIRECT,no-resolve\n'
                                        '  - GEOSITE,private,DIRECT'),
    ]
    for before, after in changes:
        if template.count(before) != 1:
            raise ValueError("Windows template changed. Review macOS settings before rebuilding.")
        template = template.replace(before, after)
    return ("# 格拉斯哥大学 · Mac 原生分流，使用前请运行「启动格大 VPN.command」。\n"
            "# 此文件由 macos/render.py 根据 Windows 版生成，不含订阅凭据。\n" + template)


if __name__ == "__main__":
    OUTPUT.write_text(render())
