# VPS Toolbox

## 快速开始

完整菜单支持 Debian / Ubuntu（systemd，amd64 或 arm64）。Alpine + OpenRC 仅开放 sing-box。

**在线运行**

```bash
curl -fsSL -o vt.sh https://raw.githubusercontent.com/white-u/vps_script/main/vt.sh
bash vt.sh
```

缺少下载工具时，从当前 APT 源安装 `curl` 和 `ca-certificates`。

**本地运行**

上传 `vt.sh` 和所需组件脚本到同一目录，运行 `bash vt.sh --offline`。内网 Realm 还需对应架构的安装包，TB 还需配套的 `traffic_balance.py`。sing-box 和公网 Realm 的首次安装需要在线获取核心。

主菜单按 `0` 退出，子菜单按 `0` 返回。可用 `bash vt.sh --install` 安装 `vt` 命令。

## 功能与文档

| 功能 | 入口 | 说明 |
| --- | --- | --- |
| 工具箱 | [vt.sh](vt.sh) · `vt` | 系统初始化、代理服务、端口转发、流量管理、网络诊断和入口维护。 |
| Snell | [snell.sh](snell.sh) · `snell` | 基于 systemd 管理多个 Snell 实例。[使用手册](SNELL_DOC.md) |
| sing-box | [sb.sh](sb.sh) · `sb` | 管理 Reality 和 Shadowsocks-2022 节点，支持核心更新和回滚。[使用手册](SB_DOC.md) |
| 端口流量管理 | [pm.sh](pm.sh) · `pm` | 端口流量统计、共享配额、封禁、突发限速、IP 告警和用户到期提醒。[使用手册](PM_DOC.md) |
| TCP/UDP 转发 | [fw.sh](fw.sh) · `fw` | 使用 Realm 管理转发规则，提供连通性检测。[使用手册](FW_DOC.md) |
| 内网 TCP/UDP 转发 | [fw-intranet.sh](fw-intranet.sh) · `fw-intranet` | 从本地 Realm 包安装，使用独立的服务和配置。 |
| 每日流量调节 | [tb.sh](tb.sh) · `tb` | 根据 vnStat 当天统计按比例限额补充入站下载。[安装与配置](TRAFFIC_BALANCE_DOC.md) |
| 系统初始化 | [init.sh](init.sh) · [init-intranet.sh](init-intranet.sh) | 安装基础工具，配置时区、地址优先级、BBR 和 SSH。[系统初始化](#系统初始化) |
| 网络诊断 | [network_audit.sh](network_audit.sh) | 延迟、丢包、去程路由、回程命令及双向吞吐。[用法](#网络诊断) |
| 云端中控 | [worker.js](worker.js) | 接收多台 VPS 的 PM 上报，通过 Telegram Bot 按授权查询。[Cloudflare 部署指南](部署教程.md) |

[维护导航](AGENTS.md)

## 系统初始化

系统初始化支持使用 systemd 的 Debian / Ubuntu（amd64 或 arm64），需要 root 和 Bash 4 或以上版本。入口是 `vt` 主菜单的「1. 系统初始化」。

| 子菜单 | 启动与校时 |
| --- | --- |
| 1. 公网版初始化 | 从同目录运行或在线获取 [init.sh](init.sh)。根据公网出口 IP 推断时区，查询失败时保留原时区。复用现有校时服务，缺少时安装 `systemd-timesyncd`。检查并按需安装 NextTrace。 |
| 2. 内网版初始化 | GitHub 不可达时，将 [init-intranet.sh](init-intranet.sh) 与 `vt.sh` 放在同一目录，用 `bash vt.sh --offline` 启动。可手动设置时区，回车保留当前时区。沿用现有校时配置并显示状态。 |

也可直接运行 `bash init.sh` 或 `bash init-intranet.sh`。已上传所需脚本时，启动无需 `curl`。公网版进入初始化后会通过 APT 补齐 `curl`，内网版可在没有 `curl` 的情况下完成初始化。

两版均使用当前 APT 源更新软件包并补齐缺少的基础工具。地址排序可选 IPv4、IPv6 或 `keep`，回车默认 IPv4。脚本会在修改前备份 `/etc/gai.conf`。主机名可按需修改。BBR 设置写入 `/etc/sysctl.d/99-vps-init-bbr.conf`，脚本会检查内核实际运行参数。

### SSH 设置

- 输入新端口进入 SSH 配置，回车跳过。已有 root 公钥时，先显示算法、缩短的指纹和备注，再提示「是否继续添加 SSH 公钥？」。首次添加时提示「是否添加 SSH 公钥？」。回车默认跳过添加，已有公钥可以继续使用。
- 检测到现有公钥或成功导入公钥后，会提示「是否关闭 SSH 密码登录？」。回车默认保留现有认证设置。关闭密码前请确认持有对应私钥。
- 脚本会检查 SSH 的生效配置、服务状态和本机监听，应用失败时恢复配置。备份位于 `/etc/ssh/init-backup.*`。如配置了云安全组或系统防火墙，请确保新端口可达。
- SSH 端口可位于主配置或标准 `sshd_config.d` 中的单个配置片段。多端口、非标准或嵌套 Include、`Match LocalPort`、动态公钥命令和 SSH socket 激活模式需要按现有配置手动处理。

## 网络诊断

从 `vt` 选择 **5. 网络诊断 → 1. 链路检测**，输入落地机 IP 或域名。也可运行 `bash network_audit.sh`。

延迟和丢包使用 `ping`，去程优先使用已安装的 NextTrace，缺少时使用 `traceroute`。以 root 运行时，可按提示从当前 APT 源安装 `iputils-ping` 和 `traceroute`。

本地模式可运行 `bash network_audit.sh --offline`，去程使用 `traceroute`，回程地址手动输入。测吞吐时，中转机需安装 `iperf3`，落地机需运行 `iperf3 -s`。

## 工具箱维护

在 `vt` 的 **9. 工具箱维护**中可查看当前版本、已安装版本和组件状态。在线更新需要联网，本地更新可上传新版 `vt.sh` 后运行 `bash vt.sh --install`。安装、更新和卸载需要 root。

「卸载 vt」只移除 `vt` 命令。各组件从自己的菜单卸载。
