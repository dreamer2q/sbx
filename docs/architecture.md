# 架构

## 数据与配置

| 位置 | 内容 |
|---|---|
| `$SBX_ROOT/sandboxes.json` | Linux 沙盒登记表（唯一事实来源；Clash 用户据此同步） |
| `$SBX_ROOT/mac/sandboxes.json` | macOS 沙盒登记表（槽位、端口、节点、CDP 开关、分辨率） |
| `$SBX_ROOT/<name>/` | 一个 Linux 沙盒：由 `templates/` 渲染的 compose.yaml、sing-box.json 等 + 浏览器配置 |
| `$SBX_ROOT/mac/<profile>/` | 一个 macOS 沙盒的 Chrome `--user-data-dir` |
| `$SBX_ROOT/secrets/` | gw_pass、gate_key、openwrt_sbx、clash.json、各沙盒 sing-box API 密钥、macd_token |
| `$SBX_ROOT/manager/.env` | 站点配置（见 `manager/.env.example`） |
| `/usr/local/sbx/etc/sbx.conf` | macOS 宿主侧配置（桌面用户、Clash 网关地址） |

manager 容器把 `$SBX_ROOT` 以**相同绝对路径**挂载，因此在容器内运行的 `docker compose` 解析出的相对路径就是宿主机路径。

## 创建流程（两种沙盒一致）

1. 选节点：`auto:<关键字>` 选延迟最低、且未被任何分组使用的真实节点（直连/已占用节点不可选）
2. OpenWrt：`sbx_sync.rb sync` 先生成并校验候选配置，再热重载；新增 Clash 用户 `<name>` → 单节点分组 `沙盒-<name>`（节点消失时 REJECT，不回落）
3. 起代理，经代理查询出口 IP 与时区；出口 IP 与其它沙盒重复则失败
4. 起浏览器（时区 = 出口所在地）
5. Linux 沙盒再做 5 项泄露检测（出口 IP、DNS 地理位置、eth0 绕过、UDP、IPv6）

任何一步失败都回滚：删除宿主机组件、恢复登记表、重新同步 Clash。

## macOS 沙盒槽位

| 槽位 k | 组 | sing-box | clash_api | VNC | noVNC | CDP | 虚拟屏序列号 |
|---|---|---|---|---|---|---|---|
| 1..3 | sbxg<k> (720+k) | 18100+k | 19100+k | 5910+k | 6910+k | 9340+k | 23311+k |

所有数值由槽位推导，`sbx-macd` 不接受任意端口或组。每个沙盒的 launchd 单元：

- LaunchDaemons：`local.sbx-mac-<n>-proxy`（sing-box，用户 sbxgw）、`local.sbx-mac-<n>-chrome`（`sbx-runas` → Chrome）
- LaunchAgents（桌面用户 GUI 会话）：`-display`（sbx-vdisplay）、`-vnc`（macVNC）、`-novnc`（websockify）

分辨率自适应：noVNC `resize=remote` → macVNC 收到 SetDesktopSize → 经 unix socket 让 sbx-vdisplay `applySettings` → macVNC 退出、launchd 以新尺寸重启。

## CDP

- `/api/cdp/<n>/json{,/version,/list}` 由 manager 自己处理（鉴权后读取 Chrome 的发现接口，并把 ws 地址改写到网关）
- `/api/cdp/<n>/devtools/*`（WebSocket）由 Caddy 先 `forward_auth` 到 manager `/api/authz`，再反代到宿主机 `127.0.0.1:934k`。
  `forward_auth` 时需去掉 `Upgrade`/`Connection` 头，否则 uvicorn 会以 403 拒绝
- Chrome 的调试端口只监听 loopback，pf 只允许它回应本机连接
