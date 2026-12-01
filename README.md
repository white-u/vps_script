# VPS Toolbox

面向 Linux VPS 的管理脚本集，涵盖代理服务、端口转发、流量配额、系统初始化和网络检测。

## 快速开始

在 Debian / Ubuntu 上，如果缺少 Bash、`curl` 或 CA 证书，先以 root 通过系统软件源安装：

```bash
apt-get update && apt-get install -y bash curl ca-certificates
```

在线下载启动：

```bash
curl -fsSL -o vt.sh https://raw.githubusercontent.com/white-u/vps_script/main/vt.sh && bash vt.sh
```

如果已上传 `vt.sh`，用 Bash 4 或以上版本即可打开菜单。选中主菜单的分类后，再选择具体操作。主菜单按 `0` 退出，子菜单按 `0` 返回。菜单浏览无需 root，安装和管理操作需要 root。可在「工具箱维护」中安装 `vt` 命令，也可用 root 运行 `bash vt.sh --install`。

在线下载时，`vt` 会检查 `curl` 和 CA 证书，缺少时提示对应的安装命令。

菜单在支持颜色的交互终端中使用彩色文字。输出重定向、简单终端或设置了 `NO_COLOR` 时显示纯文本。

GitHub 不可达时，把需要的脚本上传到 `vt.sh` 同目录，运行 `bash vt.sh --offline`。内网转发首次安装还需要对应架构的 Realm 安装包。流量管理上传 `pm.sh`，每日流量调节上传 `tb.sh` 和与之配套的 `traffic_balance.py`。系统依赖使用现有 APT 源。sing-box 和公网转发的首次安装仍需在线获取发布文件。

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
| 网络检测 | [network_audit.sh](network_audit.sh) | 测量延迟、丢包和双向吞吐，分析去程并生成回程检测命令。[网络检测](#网络检测) |
| 云端中控 | [worker.js](worker.js) | 接收多台 VPS 的 PM 上报，通过 Telegram Bot 按授权查询。[Cloudflare 部署指南](部署教程.md) |

各组件也可通过表中的入口独立运行。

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

## 网络检测

在中转机的 Bash 中运行，然后输入落地机 IP 或域名。路由检测需要 NextTrace 或 `traceroute`。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/white-u/vps_script/main/network_audit.sh)
```

脚本显示延迟、丢包和去程路由，并输出回程检测命令。测吞吐时，中转机需安装 `iperf3`，落地机需运行 `iperf3 -s`。

## 平台与卸载

- Debian / Ubuntu 的完整管理菜单面向 systemd 系统，支持 amd64 和 arm64。各组件的最低系统版本要求见对应手册。
- Alpine + OpenRC 的 `vt` 菜单只开放 sing-box。需要从网络下载安装时，可先以 root 运行 `apk add --no-cache bash curl ca-certificates`。
- 「卸载 vt」只移除 `vt` 命令。各组件在自己的菜单中卸载。
- 卸载前请备份需要保留的配置、节点密钥和流量记录。
