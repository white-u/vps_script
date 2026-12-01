# sing-box 多协议管理

`sb` 管理 VLESS Vision REALITY（TCP）和 Shadowsocks 2022（TCP/UDP），支持节点分享、核心更新、状态及日志查看。

## 安装

支持 Debian/Ubuntu 等 systemd 系统，以及 Alpine 3.21（OpenRC）。Alpine 如缺少 Bash、curl 或证书，以 root 运行 `apk add --no-cache bash curl ca-certificates`。可以直接运行脚本，或从 `vt → 代理服务 → sing-box` 进入。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/white-u/vps_script/main/sb.sh)
```

首次进入会尝试在线安装缺少的核心，需要访问 GitHub 发布页。脚本通过当前系统软件源补齐依赖，并在服务成功启动后完成安装。

已有核心且 GitHub 不可达时，把新版 `sb.sh` 和 `vt.sh` 上传到同一目录，再运行 `bash vt.sh --offline`。从该目录进入 sing-box 时会运行上传的管理脚本。

## 使用

运行 `sb` 打开交互菜单。

1. **添加节点**可选择 Reality 或 SS2022，然后填写端口和可选备注。Reality 还需要选取或填写支持 TLS 1.3 和 HTTP/2 的目标域名。
2. **管理节点**按序号选中节点后，可编辑端口与备注或删除节点。编辑时回车保留原值，备注输入 `-` 可清空。备注最多 240 字符。只改备注无需重启。改端口会校验配置并重启服务，应用失败会恢复旧配置。客户端需填写新端口或重新导入分享链接。
3. **查看与分享**直接输入首页显示的节点序号，查看完整备注、节点标签、监听协议、分享链接和二维码（需 `qrencode`）。
4. **状态与日志**显示服务运行状态、配置检查和最近日志。
5. **组件维护**提供核心安装或更新、管理脚本更新和卸载。卸载需输入 `yes`。

Reality 监听 TCP，默认 SS2022 监听 TCP 和 UDP。脚本只在节点配置中设置监听端口，防火墙规则和云安全组由服务器侧管理。

备份节点时，请一并保存 `/usr/local/etc/sing-box/config.json` 和 `/usr/local/etc/sing-box/nodes_meta.json`，后者保存节点备注和 Reality 分享所需的公钥。
