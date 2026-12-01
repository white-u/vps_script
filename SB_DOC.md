# sing-box 多协议管理

`sb` 管理 VLESS Vision REALITY（TCP）和 Shadowsocks 2022（TCP/UDP），支持节点分享、核心更新、状态及日志查看。

## 安装

支持 Debian / Ubuntu（systemd）和 Alpine 3.21（OpenRC）。两版都从 **代理服务 → sing-box** 进入。

### 公网安装

首次进入会从 GitHub 下载核心。Alpine 可运行 `apk add --no-cache bash curl ca-certificates` 后启动。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/white-u/vps_script/main/sb.sh)
```

### 内网安装与更新

从 [sing-box 官方 v1.14.7 发行页](https://github.com/SagerNet/sing-box/releases/tag/v1.14.7) 下载对应压缩包，保留原文件名。

| 系统 | amd64 | arm64 |
| --- | --- | --- |
| Debian / Ubuntu | `sing-box-1.14.7-linux-amd64.tar.gz` | `sing-box-1.14.7-linux-arm64.tar.gz` |
| Alpine | `sing-box-1.14.7-linux-amd64-musl.tar.gz` | `sing-box-1.14.7-linux-arm64-musl.tar.gz` |

将压缩包、`sb.sh`、`vt-intranet.sh` 和 `vt.sh` 放到同一目录，运行 `bash vt-intranet.sh`。已安装核心时，从 **组件维护 → 从本地安装或更新核心** 更换本地包。也可直接运行 `bash sb.sh --offline`。Alpine 可通过当前 APK 源安装 `bash` 和 `openrc`。

本地核心安装要求官方包的 SHA-256 匹配，且支持重装或升级。内网管理脚本随上传目录中的 `sb.sh` 更新。

## 使用

运行 `sb` 打开交互菜单。

1. **添加节点**可选择 Reality 或 SS2022，并填写端口和可选备注。Reality 需要 `curl`、CA 证书和服务器可达的 TLS 1.3 / HTTP/2 目标域名。内网版直接填写目标域名。
2. **管理节点**按序号选中节点后，可编辑端口与备注或删除节点。编辑时回车保留原值，备注输入 `-` 可清空。备注最多 240 字符。只改备注无需重启。改端口会校验配置并重启服务，应用失败会恢复旧配置。客户端需填写新端口或重新导入分享链接。
3. **查看与分享**按首页序号查看节点详情、链接和二维码（需 `qrencode`）。内网版链接中的 `YOUR_IP` 需替换为客户端可访问的服务器地址。
4. **状态与日志**显示服务运行状态、配置检查和最近日志。
5. **组件维护**提供核心安装或更新和卸载。公网版还可在线更新管理脚本。卸载需输入 `yes`。

Reality 监听 TCP，默认 SS2022 监听 TCP 和 UDP。脚本只在节点配置中设置监听端口，防火墙规则和云安全组由服务器侧管理。

备份节点时，请一并保存 `/usr/local/etc/sing-box/config.json` 和 `/usr/local/etc/sing-box/nodes_meta.json`，后者保存节点备注和 Reality 分享所需的公钥。
