# Realm 端口转发

Realm 支持 TCP 和 UDP 转发。两版使用独立的服务和配置，添加首条规则后启动服务。工具箱支持 Debian / Ubuntu（systemd，amd64 或 arm64）。

## 公网安装

从 **vt → 端口转发 → 公网 Realm 转发** 进入。首次安装从 GitHub 下载核心。也可以用 root 运行下列命令。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/white-u/vps_script/main/fw.sh)
```

## 内网安装

从 [Realm v2.9.6 官方发行页](https://github.com/zhboner/realm/releases/tag/v2.9.6) 下载对应架构的压缩包，保留原名。

| 架构 | 压缩包 |
| --- | --- |
| amd64 | `realm-x86_64-unknown-linux-gnu-glibc2.28.tar.gz` |
| arm64 | `realm-aarch64-unknown-linux-gnu-glibc2.28.tar.gz` |

把压缩包和 `fw-intranet.sh` 放进内网工具箱的上传目录，从 **vt-intranet → Realm 转发** 进入。也可直接运行 `bash fw-intranet.sh`。已安装时用 `fw-intranet install` 从本地包重装或更新核心。

## 使用

选择 **2. 添加转发规则**，填写本机监听端口、目标地址、目标端口和可选备注。公网版目标填 IPv4，内网版可填 IPv4 或 IPv6。目标端口留空时使用本机监听端口。**4. 服务状态与日志**显示当前服务信息。

添加或删除规则会短暂中断已有连接。两版的规则分别保存在 `/etc/realm/` 和 `/etc/realm-intranet/`。

```bash
fw install                  # 安装或更新 Realm
fw add 44111 192.0.2.1 443 HK
fw update                   # 更新管理脚本
fw-intranet add 44112 2001:db8::1 443
fw-intranet list
fw-intranet status
```

将示例地址替换为实际目标。两版命令均支持 `list`、`del <监听端口>`、`status` 和 `uninstall`。
