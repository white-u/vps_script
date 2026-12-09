# VPS Toolbox 维护导航

用户用法见 [README.md](README.md)。公网版入口是 [vt.sh](vt.sh)，[vt-intranet.sh](vt-intranet.sh) 通过 `intranet_main` 启动内网版。两版共用 `main_menu`、`show_menu`、`show_submenu` 和 `dispatch`。

| 模块 | 入口与实现 | 运行数据 |
| --- | --- | --- |
| 系统初始化 | [init.sh](init.sh)、[init-intranet.sh](init-intranet.sh) 的 `prepare_system_packages`、`activate_ssh_settings` | `/etc/ssh/`、`/etc/gai.conf`、`/etc/sysctl.d/99-vps-init-bbr.conf` |
| sing-box | [sb.sh](sb.sh) 的 `install_singbox`、`local_release_asset_digest`、`run_sb_transaction`、`edit_node`、`share_node_menu` | `/usr/local/etc/sing-box/config.json`、`nodes_meta.json` |
| Snell | [snell.sh](snell.sh) 的 `snell_main`、`install_core`、`move_snell_instance`、`share_snell_instance` | `/etc/snell/<端口>.conf`、`.<端口>.remark`、`snell@<端口>.service` |
| Realm | [fw.sh](fw.sh)、[fw-intranet.sh](fw-intranet.sh) 的 `install_realm`、`reload_realm` | `/etc/realm/`、`/etc/realm-intranet/`，分别使用独立的 systemd 服务 |
| PM | [pm.sh](pm.sh) 的 `show_main_menu`、`cron_task`、`reload_all_rules` | `/etc/port_monitor/`、root crontab、`inet port_monitor` |
| TB | [tb.sh](tb.sh) 的 `verify_payload`、[traffic_balance.py](traffic_balance.py) 的 `menu`、`control`、`daemon` | `/etc/traffic-balance/`、`traffic-balance.service` |
| 网络诊断 | [network_audit.sh](network_audit.sh) 的 `main`、`ping_measure`、`trace_route`、`throughput` | 单次运行 |
| 工具箱维护 | [vt.sh](vt.sh) 的 `show_status`、`install_self`、`update_self` 和 `uninstall_self` | `/usr/local/bin/vt`、`/usr/local/bin/vt-intranet` |
| 云端中控 | [worker.js](worker.js) 接收 PM 上报，并提供 Telegram Bot 查询 | [部署指南](部署教程.md) |
| 备份 | [vt.sh](vt.sh) 的 `open_backup`，[bk.py](bk.py) 的 `discover`、`build_plan`、`backup`、`restore_app`、`menu`，[bk-server.py](bk-server.py) 的 `cmd_add`、`cmd_check`、`menu` | `/etc/bk/`、`/etc/bk-server/`、总服务器存放目录，见 [BK_DOC.md](BK_DOC.md) |

- 两版菜单面向 systemd 下的 Debian / Ubuntu（amd64、arm64）。内网版提供初始化、代理、内网 Realm 和维护。Alpine + OpenRC 只开放 sing-box。
- 本地模式使用同目录脚本或已安装组件。系统依赖使用当前 APT 源。
- sing-box 内网包由 `LOCAL_SB_VERSION` 和官方架构包的 SHA-256 固定。升级发布包时同步更新摘要和安装说明。
- 代理脚本只配置服务监听。主菜单按 `0` 退出，子菜单按 `0` 返回。
