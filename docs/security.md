# 安全模型

目标：沙盒内浏览器的**所有**流量只能经它自己的专属节点出去；任何组件故障都应导致断网，而不是走直连或别的沙盒的出口。

## Linux 沙盒

- 浏览器容器 `network_mode: service:gw`，与 sing-box 共享网络命名空间
- sing-box TUN 接管全部流量，DNS 被劫持后经代理解析
- `killswitch.nft`：eth0 只允许发往私网（到 Clash 网关），其余全部丢弃；IPv6 关闭
- 默认 bridge 网络（不使用 Docker 内置 DNS 127.0.0.11，避免绕过隧道）
- 巡检（每日）发现真实泄露 → 立即停止该沙盒

## macOS 沙盒

- Chrome 以桌面用户身份运行（窗口才能出现在桌面），但主组为槽位专属的 `sbxg<k>`
- pf 锚点 `com.apple/sbx-browser`：`sbxg<k>` 只能连 `127.0.0.1:18100+k`（自己的 sing-box）；其余 TCP/UDP 全部丢弃
- sing-box 以 `sbxgw` 运行，只能连 Clash 区域网关
- `sbx-runas` 启动前检查 pf 已启用、规则覆盖该 GID，否则拒绝启动
- `sbx-pf-guard`（开机 + 每 30 秒）：修复主规则集 / pf 开关 / 锚点；仍无法保护的 GID → 杀掉该组全部进程（fail closed）
- Chrome 策略 `DefaultGeolocationSetting=2`：网站拿不到宿主机真实位置；WebRTC 只走代理，禁用 QUIC

## 访问控制

- 网关唯一对局域网开放的端口 13000；浏览器请求必须带 SSO 反代注入的 `X-Sbx-Gate`，局域网无法绕过 SSO
- `/api/*` 也可用 Bearer token（CLI / 自动化）
- `sbx-macd` 只监听 127.0.0.1，需 token
- 管理 OpenWrt 的 SSH 密钥应在 authorized_keys 中用 `command=` 限定只能执行 `sbx_sync.rb`

## 已知限制

- CDP 等于完全控制浏览器（含已登录账号），API token 必须妥善保管
- 屏幕锁定时 macOS 所有显示器（含虚拟屏）画面为黑，需关闭显示器睡眠
- macOS 宿主机本身的定位服务、系统级遥测不在沙盒范围内
