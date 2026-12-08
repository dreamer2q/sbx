# sbx — 固定出口的隔离浏览器沙盒

给需要长期登录的账号（例如 Google 账号）配一个**专属浏览器**：每个沙盒独占一个代理节点、出口 IP 固定，
代理断了就断网，**绝不回落直连**；桌面通过 SSO 后的网页面板访问，自动化程序可以经 CDP 接入。

两种沙盒并存，由同一个面板 / API / CLI 管理：

| | Linux 容器沙盒 | macOS 原生沙盒 |
|---|---|---|
| 浏览器 | linuxserver/chromium（KasmVNC 网页桌面） | 宿主机上的 Google Chrome（真实 Apple GPU 指纹） |
| 隔离 | Docker（OrbStack）；sing-box TUN + nftables kill switch | 每个沙盒一个独立 GID，pf 按 socket 组放行，仅能连自己的 sing-box |
| 画面 | KasmVNC | 独立虚拟屏（CGVirtualDisplay）+ 打过补丁的 macVNC + noVNC，分辨率随浏览器窗口变化 |
| 数量 | 不限（每个独占一个节点） | 最多 3 个（固定槽位） |
| 额外能力 | 有效期、Cookie 导入导出、每周自动更新镜像 | CDP 远程调试（默认开启，经网关鉴权） |

## 架构

```
浏览器 ──HTTPS──> SSO 反代（如 Zoraxy，注入 X-Sbx-Gate）──> sbx-gateway (Caddy :13000)
                                                         ├─ /            管理面板 sbx-manager (FastAPI)
                                                         ├─ /<name>/     Linux 沙盒桌面 (KasmVNC)
                                                         ├─ /<mac>/      macOS 沙盒桌面 (noVNC → macVNC)
                                                         └─ /api/cdp/<mac>/  CDP（forward_auth 到 manager）
sbx-manager ──ssh(受限密钥)──> OpenWrt：sbx_sync.rb 为每个沙盒建 Clash 用户 + 单节点分组
            ──docker──────> Linux 沙盒：<name>-gw (sing-box TUN + nft) / <name>-browser
            ──HTTP+token──> sbx-macd (root, 127.0.0.1:19900)：macOS 沙盒的 pf/launchd/虚拟屏
每个沙盒的流量：浏览器 → 本沙盒 sing-box → Clash 区域网关 (SOCKS5, 用户名=沙盒名) → 该沙盒专属节点
```

详见 [docs/architecture.md](docs/architecture.md) 与 [docs/security.md](docs/security.md)。

## 目录

```
manager/        面板 + API（FastAPI）、Caddy 网关、compose.yaml、.env.example
templates/      Linux 沙盒模板：compose.yaml、sing-box.json、killswitch.nft、start.sh
cli/sbxctl      命令行客户端（调用 manager API）
router/openclash/sbx_sync.rb   OpenWrt 上的 Clash 用户/分组同步脚本
maint/          定时维护：巡检（泄露检测）、备份、每周更新（launchd 模板）
macos/          macOS 原生沙盒：sbx-macd、sbx-runas、pf 守护、pf 规则模板、Chrome 策略、
                虚拟屏源码、macVNC 补丁、install.sh
scripts/        install-host.sh（宿主机安装/更新）、deploy.sh（推送到宿主机）、check-secrets.sh
```

## 依赖

- macOS 宿主机（Apple Silicon 测试过），OrbStack（或 Docker Desktop），Homebrew：`cmake libvncserver`
- OpenWrt + OpenClash，开启“区域网关”（每个用户名可路由到不同策略组的 SOCKS5 入口）
- 一个带 SSO 的反向代理，在认证后注入 `X-Sbx-Gate: <GATE_KEY>`
- macOS 沙盒另需：Google Chrome、sing-box 二进制（放到 `/usr/local/sbx/sing-box`）

## 安装

```bash
# 1. 宿主机（桌面用户）：配置 + 面板 + Linux 沙盒 + 定时维护
mkdir -p ~/browser-sandbox/manager && cp manager/.env.example ~/browser-sandbox/manager/.env  # 编辑它
#    secrets/：gw_pass（Clash 网关密码）、gate_key、openwrt_sbx(.pub)、openwrt_known_hosts、clash.json
scripts/install-host.sh

# 2. 路由器：把 router/openclash/sbx_sync.rb 放到 /etc/openclash/custom/，
#    authorized_keys 里给 openwrt_sbx.pub 加 command= 限制只能跑它

# 3. macOS 原生沙盒（可选）
sudo mkdir -p /usr/local/sbx/etc && sudo cp macos/sbx.conf.example /usr/local/sbx/etc/sbx.conf  # 编辑它
sudo macos/install.sh
macos/install.sh --build        # 编译虚拟屏、macVNC（补丁版）、准备 noVNC
#    签名并安装 macVNC，授予“屏幕录制”和“辅助功能”权限，见 macos/macvnc/README.md

# 之后从开发机更新：
scripts/deploy.sh <host> [--mac]
```

## 使用

面板「＋ 新建沙盒」选类型；或 CLI：

```bash
export SBX_API=http://<host>:13000 SBX_PUBLIC_URL=https://sbx.example.com
sbxctl nodes 美国                          # 可用节点
sbxctl new gsbx2 --node '美国|05' --note 'Google 账号 2'      # Linux
sbxctl new --mac --size 1440x900 [--no-cdp]                   # macOS，默认开 CDP
sbxctl ls | check NAME | restart NAME | rm NAME --yes | sync
```

CDP（macOS 沙盒）：`http://<host>:13000/api/cdp/<name>` + `Authorization: Bearer <API token>`，
Playwright `chromium.connectOverCDP(url, {headers})` / Puppeteer 均可。**CDP 等于完全控制该浏览器（含已登录账号）。**

## 状态

这是从一套自用部署整理出来的。macOS 部分的 `install.sh` 与从零安装流程尚未在全新机器上完整验证，欢迎反馈。

## 许可

MIT（见 [LICENSE](LICENSE)）。`macos/macvnc/macvnc-sbx.diff` 是对 GPL-2.0 项目 macVNC 的补丁，遵循 GPL-2.0。
