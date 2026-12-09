# bk 备份

每台机器按应用挑选要备份的内容，每天用 restic 加密后通过 SFTP 存到一台总服务器。总服务器检查回执，用 Telegram 通知结果。支持使用 systemd 的 Debian / Ubuntu，需要 Python 3。

从 `vt` 选择 **6. 备份**：**1. 本机备份** 没装时询问本机名称（默认取主机名）和总服务器地址:SSH端口，然后安装并接入；**2. 总服务器** 没装时先安装。装好后两项分别打开 `bk` 和 `bk-server` 的菜单。直接运行不带参数的 `bk` 或 `bk-server` 也会打开同样的菜单，下面的命令都可以在菜单里完成。

| 位置 | 程序 | 数据 |
| --- | --- | --- |
| 总服务器 | `bk-server`（[bk-server.py](bk-server.py)），每 5 分钟检查回执，每周一 09:00 发汇总 | `/etc/bk-server/`、存放目录（默认 `/home/bk`）、`/var/lib/bk-server/` |
| 备份机器 | `bk`（[bk.py](bk.py)），`bk.timer` 每天定时运行 | `/etc/bk/`（含恢复密码）、`/var/lib/bk/`、`/var/cache/bk/` |

每台机器在总服务器上对应一个系统用户 `bk-<名称>`，只能用 SFTP，并被锁在 `<存放目录>/<名称>` 里，看不到其他机器的备份。公钥放在 `/etc/bk-server/keys/`，机器自己改不了。sshd 的隔离配置追加在 `/etc/ssh/sshd_config` 末尾，用 `# bk-server begin` 和 `# bk-server end` 标记。

## 搭建总服务器

```bash
curl -fsSL -o bk-server.py https://raw.githubusercontent.com/white-u/vps_script/main/bk-server.py
python3 bk-server.py install                 # 可加 --root <存放目录> --tz <时区>
bk-server telegram                           # 输入 Bot Token 和 Chat ID，收到测试消息即完成
```

## 接入机器

```bash
curl -fsSL -o bk.py https://raw.githubusercontent.com/white-u/vps_script/main/bk.py
python3 bk.py install                          # 询问本机名称（回车使用主机名，可用中文）和总服务器地址:SSH端口
python3 bk.py install <本机名称> <地址:SSH端口>   # 也可以直接给出
```

1. 安装会输出一行 `bk-server add <名称> ssh-ed25519 …`，把它复制到总服务器上运行。总服务器会给每台机器分配备份时间，从 03:00 起每台错开 15 分钟。
2. 回到这台机器按回车，安装会创建备份仓库，并显示一次恢复密码。请把它存进密码管理器，以后用 `bk key` 也能查看。
3. 依次运行 `bk scan`、`bk add <应用>`、`bk run --dry`、`bk run`。

本机名称有两种：标识只能用英文小写字母、数字和 `-`，会成为总服务器上的账号名和目录名；显示名称原样保留，可以用中文，Telegram 通知、总服务器状态和菜单标题都显示它。输入英文名称时，两者相同，显示名称保留大小写；输入中文时，标识取主机名。

整台机器坏了时，在新机器上用同一个名称安装，在总服务器上重新运行 `bk-server add`，然后输入恢复密码，再对每个应用运行 `bk restore <应用>`。

## 挑选内容

`bk scan` 从 Docker 容器、systemd 服务和定时任务里找出应用，只列出来，不会自动加入备份。`bk add <应用>` 会按类列出内容，输入编号就能切换勾选：

| 类别 | 默认 | 说明 |
| --- | --- | --- |
| 配置、数据库、状态与配置、引用的文件、脚本 | 备份 | 引用的文件是在配置里找到的路径，比如证书 |
| 数据 | 500 MB 以内备份 | 应用数据目录里的其他内容 |
| 文件 `<路径>` | 不备份 | 容器挂载的、不像应用数据的目录，比如网盘文件 |
| 日志、缓存和临时文件、自带备份、可重新下载的资源 | 不备份 | |
| 程序 | 不提供 | 可以重新安装 |

选中的路径里如果有 SQLite 数据库，`bk` 会用 SQLite 备份接口导出一致的副本，再备份这份副本，服务不用停。MySQL、PostgreSQL 这类容器的数据目录会被标成暂不支持。

下面这些应用有专门规则，数据库还可以按内容细分：

| 应用 | 细分 |
| --- | --- |
| `nodehelm-hub` | 核心数据（含服务管理密钥）、监控历史、操作记录。不勾选的部分只从副本里清空，恢复后为空表 |
| `nodehelm-node` | 服务配置、`/var/lib/node-manager` 状态；组件更新前的备份默认不备份 |
| `1panel` | 面板数据库、监控记录、任务记录分开选；日志、临时文件、geo 等资源默认不备份 |
| `caddy` | `/etc/caddy`、Caddyfile 里写到的证书；自动申请的证书默认不备份 |

## 命令

| 机器上 | 作用 |
| --- | --- |
| `bk scan` | 查看本机应用和备份状态 |
| `bk add <应用>` / `bk edit <应用>` | 加入备份或重新勾选；加 `--yes` 使用默认勾选 |
| `bk add <路径>` | 备份任意路径 |
| `bk remove <应用或路径>` | 不再备份，历史备份保留 |
| `bk ignore <应用>` | 不再提醒这个新应用 |
| `bk show [应用]` | 查看会备份的路径 |
| `bk run` / `bk run --dry` | 立即备份 / 只列出内容 |
| `bk history` | 历史备份 |
| `bk restore` | 选择时间点和路径，把文件恢复到 `/root/bk-restore-<时间>/`，不覆盖现有文件 |
| `bk restore <应用>` | 停服务、替换数据、启动并检查；检查不通过会自动换回。恢复前的数据保存在 `/var/lib/bk/before-<应用>-<时间>/` |
| `bk time HH:MM` | 修改每天的备份时间 |
| `bk label <名称>` | 修改显示名称，可用中文；下次备份后总服务器同步 |
| `bk key` / `bk status` | 查看恢复密码 / 查看状态 |
| `bk update` / `bk uninstall` | 在线更新 / 卸载（总服务器上的备份保留） |

| 总服务器上 | 作用 |
| --- | --- |
| `bk-server add <名称> <公钥>` | 接入机器；对已有名称运行会换成新公钥 |
| `bk-server remove <名称> [--purge]` | 移除机器；加 `--purge` 同时删除它的备份 |
| `bk-server status` | 每台机器的备份时间、上次结果和占用空间 |
| `bk-server pause <名称或 all> [小时]` | 维护期间暂停“未收到备份”提醒，默认 24 小时，`0` 为恢复 |
| `bk-server telegram` / `bk-server test` | 设置机器人 / 发送测试通知 |
| `bk-server update` / `bk-server uninstall` | 在线更新 / 卸载：移除 sshd 隔离配置和定时检查，可选删除机器账号；备份保留 |

## 保留与通知

保留最近 7 天、4 周、6 个月的备份。每天备份后清理过期的快照，每周日再回收存储空间。

每次备份完成后，机器会上传一张回执。总服务器根据回执发送成功、失败或“还没有选择内容”的通知，并附上路径缺失之类的警告和新发现的应用。超过计划时间 1 小时还没收到回执，会发送“未收到备份”。机器宕机、断网、定时器没跑，都会触发这条提醒。

## 限制

- 只有一份备份：总服务器损坏时，所有备份都会丢失。
- 机器能删除自己的备份：被入侵的机器可以删掉自己的备份，但碰不到其他机器的。
- 总服务器如果自己也需要备份，备份不要存到它自己的存放目录，否则机器坏了会一起丢。
- 用 `docker run` 创建、没有 compose 文件的容器，恢复时只恢复数据。容器需要按备份里的 `meta/docker-<名称>.json` 重新创建。
