# Snell 多实例管理

`snell` 管理 Snell v6 多端口实例，支持独立 PSK、导出 Surge 客户端配置，以及查看各实例的服务状态和日志。适用于使用 systemd 和 glibc 的 amd64、arm64 Linux，包括 Debian、Ubuntu 和 RHEL 系发行版。

## 公网安装

从 **vt → 代理服务 → Snell** 进入，首次安装从 Surge 下载核心。也可以用 root 运行下列命令。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/white-u/vps_script/main/snell.sh)
```

## 内网安装

把 `snell.sh` 和官方 ZIP 上传到内网工具箱的目录，从 **vt-intranet → 代理服务 → Snell** 进入，按提示填写 ZIP 路径。也可直接运行 `bash snell.sh --offline`。 [Surge 官方发布页](https://kb.nssurge.com/surge-knowledge-base/release-notes/snell)

| 架构 | ZIP |
| --- | --- |
| amd64 | `snell-server-v6.0.0-linux-amd64.zip` |
| arm64 | `snell-server-v6.0.0-linux-aarch64.zip` |

首次安装需要填写首个实例的端口和可选备注。实例启动后完成安装。

## 使用

1. **添加实例**填写端口和可选备注。脚本生成 PSK，确认覆盖原实例时会更换 PSK。
2. **管理实例**按序号选中实例后，可编辑端口和备注或删除实例。备注输入 `-` 清空，回车保留原值，只改备注无需重启。更改端口保留原 PSK、开机启动设置和启停状态，客户端需要更新端口。
3. **查看与分享**直接输入首页的实例序号，获取完整备注和 Surge 客户端配置。本地模式显示 `YOUR_IP`，复制后替换成客户端可访问的服务器地址。
4. **状态与日志**查看实例状态和近期日志。
5. **组件维护**用于安装或更新核心、更新管理脚本和卸载。管理脚本在线更新需要 GitHub。

Snell v6 监听 TCP。脚本只在实例配置中设置监听端口，防火墙规则和云安全组由服务器侧管理。

```bash
snell install     # 首次安装并启动实例，或更新 v6 核心
snell add         # 添加实例
snell list        # 查看客户端配置
snell status      # 查看状态和日志
snell delete      # 删除实例
snell update      # 更新管理脚本
snell uninstall   # 卸载全部
```

更新核心会短暂中断运行中的实例。切换实例模式时，请让服务端与客户端使用相同设置。备份 `/etc/snell/` 时保留隐藏的 `.<端口>.remark` 文件，以便恢复备注。
