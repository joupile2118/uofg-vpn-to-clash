# uofg-vpn-to-clash (Windows Native Edition)

**University of Glasgow (UofG) Campus VPN → Clash Verge Rev / Mihomo 节点（纯 Windows 原生 OpenConnect + Wintun，无需 WSL2）**

> 本项目基于 [`cssn12333/uofg-vpn-clash-node`](https://github.com/cssn12333/uofg-vpn-clash-node)（MIT License）改造，针对 **Windows 单机 + Clash Verge Rev** 场景进行了原生简化与修复。原仓库的 OpenWrt 路由器与双机场配额轮换方案请前往原仓库查看。

---

## 核心特点

- **纯 Windows 原生运行**：不需要 WSL2、Hyper-V、Docker，也不需要重启系统；只需约 15 MB 的官方签名 `openconnect.exe` + `wintun.dll`。
- **完整 TCP + UDP 支持（零二次转发损耗）**：通过隔离路由脚本 [`openconnect/vpnc-script-uofg.js`](openconnect/vpnc-script-uofg.js) 创建独立网卡 `UofG-VPN`（跃点数 `9999`，不接管系统默认网关和 DNS），再由 Mihomo 通过 `type: direct` + `interface-name: "UofG-VPN"` 直出，彻底解决 `ocproxy` 不支持 SOCKS5 UDP ASSOCIATE 的问题。
- **复用系统自带 Microsoft Edge 完成 SSO + MFA**：调用 Playwright 启动本机 Edge 完成格大微软 Entra ID SAML v2 登录，无需额外下载 Chromium（节省约 150~200 MB），持久化 `client/sso_profile/` 自动记忆登录态。
- **权限分离更安全**：普通用户权限调起 Edge 登录，仅在拉起 `UofG-VPN` 虚拟网卡时弹出一次 UAC 提权；临时 token 文件读入后立即删除。
- **开箱即用分流规则（离线秒加载）**：
  - 最高优先级防回环直连：格大 VPN 网关（`gucsasa1.cent.gla.ac.uk` / `130.209.15.122/32`）+ 完整微软 SSO 认证域名（含 `microsoftonline.com`、`microsoftonline-p.com`、`msftidentity.com`、`msidentity.com`、`msauth.net`、`msftauth.net`）+ NTP
  - 局域网 / 私有 IP、`GEOSITE,private` → `DIRECT`
  - 格大校内网 `*.gla.ac.uk` → `格大代理`（走格大校内 DNS `130.209.4.16` + DoH 兜底）
  - 苹果流量（`GEOSITE,apple` + `17.0.0.0/8`）与国内流量（`GEOSITE,cn` + `GEOIP,CN`）→ `DIRECT`
  - 其余国外所有流量（`MATCH`）→ `格大代理`
  - 直接复用 Clash Verge Rev 本地自带 `geosite.dat` / `geoip.dat`，无需从 GitHub 远程拉取 `.mrs` 规则集。

---

## 目录结构

```text
.
├── setup.bat / setup.ps1          # 一键初始化 .venv 并下载解包 OpenConnect + Wintun
├── start_uofg_vpn.bat             # Windows 一键启动入口（纯 ASCII + CRLF 防编码报错）
├── start_uofg_vpn.py              # SSO 登录 + UAC 提权拉起原生 OpenConnect 隧道
├── uofg-clash-profile.yaml        # Clash Verge Rev (Mihomo) 本地配置文件
├── openconnect/
│   └── vpnc-script-uofg.js        # 隔离 Wintun 路由脚本（metric 9999，不改系统默认路由/DNS）
├── client/
│   ├── connect_uofg_vpn.py        # 复用自原仓库的 SAML v2 SSO/MFA 认证模块
│   └── requirements.txt           # Python 依赖（playwright）
├── .gitignore
└── LICENSE                        # MIT License
```

---

## 快速开始

### 前置条件

- Windows 10 / 11（64 位）
- **Microsoft Edge**（系统自带）
- **Python 3.10+**（推荐 3.12：`winget install Python.Python.3.12`）
- **Clash Verge Rev**（Mihomo 内核，建议开启 TUN 模式）

### 1. 初始化环境（只需一次）

双击运行 **`setup.bat`**（或在 PowerShell 中运行 `.\setup.ps1`），脚本会自动：
1. 创建 `.venv` 并安装 `playwright`（复用系统 Edge，不下载 Chromium）；
2. 从官方源下载 `openconnect-gui-1.6.2-win64.exe`（约 14.2 MB）并解包 `openconnect.exe`、`wintun.dll` 等运行库到 `openconnect/` 目录（不会覆盖 `vpnc-script-uofg.js`）。

### 2. 导入 Clash Verge Rev 配置

1. 打开 **Clash Verge Rev → 订阅**，新建一个 **本地（Local）** 配置，导入本项目中的 **`uofg-clash-profile.yaml`**。
2. 先在订阅页面切换到该配置（建议**先切订阅再启动隧道**，避免认证期间走旧代理）。

### 3. 一键启动格大 VPN

1. 双击 **`start_uofg_vpn.bat`**：
   - 自动弹出 **Microsoft Edge** 完成格大微软账号 SSO + MFA 登录；
   - 登录成功后弹出一次管理员权限（UAC）确认窗口，点击 **“是”**；
   - 在新弹出的管理员窗口中拉起 `UofG-VPN` 虚拟网卡，**保持该窗口开启**即可正常使用（第一步的 `cmd.exe` 启动窗口完成后可以关掉）。
2. 如需断开，切到正在运行 `openconnect.exe` 的管理员窗口按 **`Ctrl + C`**（或直接关闭窗口），再切回原订阅即可。

---

## 常用参数与排查

- **宽带对 UDP 443 限速不稳定**：在命令行运行 `start_uofg_vpn.bat --no-dtls`，禁用 DTLS 并退回纯 TLS 模式。
- **自定义网卡名 / 超时时间**：`start_uofg_vpn.bat --interface UofG-VPN --timeout 300`（如修改网卡名，需同步修改 `uofg-clash-profile.yaml` 中的 `interface-name`）。
- **验证分流是否生效**：
  - 国外流量：`curl https://ipinfo.io/json` 应显示 `country: "GB"` / `Glasgow`（`asavpn*.cent.gla.ac.uk`）。
  - 国内流量：`curl https://myip.ipip.net` 应显示本地国内宽带/热点 IP。
  - 苹果流量：`curl -w "%{remote_ip}\n" https://captive.apple.com/hotspot-detect.html` 应直连国内 Apple CDN。

---

## 安全提示

- `.gitignore` 已默认排除 `client/sso_profile/`（含浏览器 Cookie 和 MFA 登录态）、`client/.uofg_token.tmp`、`backup/`、`.venv/`、`downloads/` 以及第三方 `.exe`/`.dll`。
- **切勿**手动强行提交 `client/sso_profile/` 或你的个人 Clash 订阅备份文件到公开仓库。

---

## 致谢与协议

- 认证流程与原方案思路来自 [`cssn12333/uofg-vpn-clash-node`](https://github.com/cssn12333/uofg-vpn-clash-node)（MIT License）。
- 本项目使用 [MIT License](LICENSE) 开源。
