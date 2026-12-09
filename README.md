# VPS Toolbox

## 快速开始

完整菜单支持 Debian / Ubuntu（systemd，amd64 或 arm64）。Alpine + OpenRC 仅开放 sing-box。

**公网版**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/white-u/vps_script/main/vt.sh)
```

用 root 运行时会自动安装 `vt` 命令，已安装的版本较旧时会一并更新，以后直接运行 `vt`。运行后没有任何输出，说明下载失败，请检查服务器能否访问 GitHub。

Debian / Ubuntu 缺少下载工具时，运行 `apt-get install -y curl ca-certificates`。

**内网版**

将 `vt-intranet.sh`、`vt.sh` 和所需组件文件上传到同一目录，运行 `bash vt-intranet.sh`。菜单提供系统初始化、代理服务、Realm 转发和工具箱维护。Debian / Ubuntu 使用当前 APT 源补齐依赖。

| 功能 | 随包文件 |
| --- | --- |
| 系统初始化 | `init-intranet.sh` |
| sing-box | `sb.sh` 和对应架构的[官方压缩包](SB_DOC.md#内网安装与更新) |
| Snell | `snell.sh` 和对应架构的[官方 ZIP](SNELL_DOC.md#内网安装) |
| Realm 转发 | `fw-intranet.sh` 和对应架构的[官方压缩包](FW_DOC.md#内网安装) |

完整本地菜单用 `bash vt.sh --offline` 打开，包含 PM、TB 和网络诊断。主菜单按 `0` 退出，子菜单按 `0` 返回。

## 功能与文档

| 功能 | 入口 | 文档 |
| --- | --- | --- |
| 工具箱 | `vt` / `vt-intranet` | [入口维护](#工具箱维护) |
| 系统初始化 | `init.sh` / `init-intranet.sh` | [初始化与 SSH 设置](#系统初始化) |
| sing-box | `sb` | [代理节点与本地包](SB_DOC.md) |
| Snell | `snell` | [实例与本地包](SNELL_DOC.md) |
| Realm 转发 | `fw` / `fw-intranet` | [转发规则与本地包](FW_DOC.md) |
| 端口流量管理 | `pm` | [端口监控与配额](PM_DOC.md) |
| 每日流量调节 | `tb` | [入站流量调节](TRAFFIC_BALANCE_DOC.md) |
| 网络诊断 | `network_audit.sh` | [延迟、路由与吞吐](#网络诊断) |
| 云端中控 | `worker.js` | [Cloudflare 与 Telegram 部署](部署教程.md) |
| 备份 | `bk` / `bk-server` | [按应用挑选内容的加密备份](BK_DOC.md) |

[维护导航](AGENTS.md)

## 系统初始化

系统初始化支持使用 systemd 的 Debian / Ubuntu（amd64 或 arm64），需要 root 和 Bash 4 或以上版本。两版主菜单均从「1. 系统初始化」进入。

| 版本 | 启动与校时 |
| --- | --- |
| 公网版 | 从同目录运行或在线获取 [init.sh](init.sh)。根据公网出口 IP 推断时区，查询失败时保留原时区。复用现有校时服务，缺少时安装 `systemd-timesyncd`。检查并按需安装 NextTrace。 |
| 内网版 | 将 [init-intranet.sh](init-intranet.sh) 放入上传目录，用 `bash vt-intranet.sh` 启动。可手动设置时区，回车保留当前时区。沿用现有校时配置并显示状态。 |

也可直接运行 `bash init.sh` 或 `bash init-intranet.sh`。两版都用当前 APT 源更新软件包。地址排序支持 IPv4、IPv6 和 `keep`，回车默认 IPv4。可按需修改主机名，BBR 配置写入 `/etc/sysctl.d/99-vps-init-bbr.conf`。

### SSH 设置

- 输入新端口进入 SSH 配置，回车跳过。已有 root 公钥时会显示简短指纹和备注，可继续添加。
- 有可用公钥时可关闭密码登录，回车保留现有认证设置。关闭密码前请确认持有对应私钥。应用失败时会恢复配置，备份位于 `/etc/ssh/init-backup.*`。
- SSH 端口可位于主配置或标准 `sshd_config.d` 中的单个配置片段。多端口、非标准或嵌套 Include、`Match LocalPort`、动态公钥命令和 SSH socket 激活模式需要按现有配置手动处理。

## 网络诊断

从 `vt` 选择 **5. 网络诊断 → 1. 链路检测**，输入落地机 IP 或域名。也可运行 `bash network_audit.sh`。

延迟和丢包使用 `ping`，去程优先使用已安装的 NextTrace，缺少时使用 `traceroute`。以 root 运行时，可按提示从当前 APT 源安装 `iputils-ping` 和 `traceroute`。

本地模式可运行 `bash network_audit.sh --offline`，去程使用 `traceroute`，回程地址手动输入。测吞吐时，中转机需安装 `iperf3`，落地机需运行 `iperf3 -s`。

## 工具箱维护

安装或本地更新入口需要 root。

| 版本 | 安装或本地更新 | 启动命令 |
| --- | --- | --- |
| 公网版 | 一键命令自动安装，或 `bash vt.sh --install` | `vt` |
| 内网版 | `bash vt-intranet.sh --install` | `vt-intranet --bundle /path/to/bundle` |

**9. 工具箱维护**提供组件状态、本地安装和入口卸载。公网版也可在线更新。各组件的卸载入口在对应组件菜单。
