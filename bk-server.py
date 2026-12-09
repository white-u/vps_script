#!/usr/bin/env python3
"""bk-server：备份总服务器。

为每台备份机器开通只能 SFTP、锁定在自己目录里的存放空间，
每 5 分钟检查回执并通过 Telegram 通知，每周发送汇总。

安装：python3 bk-server.py install
"""

import argparse
import datetime as dt
import fcntl
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

VERSION = "1.0.0"
REPO = "white-u/vps_script"
CONF_DIR = "/etc/bk-server"
CONF = f"{CONF_DIR}/config.json"
HOSTS = f"{CONF_DIR}/hosts.json"
KEY_DIR = f"{CONF_DIR}/keys"
STATE = "/var/lib/bk-server/state.json"
LOCK = "/run/bk-server.lock"
BIN = "/usr/local/bin/bk-server"
CRON = "/etc/cron.d/bk-server"
SSHD = "/etc/ssh/sshd_config"
GROUP = "bk-clients"
MARK_BEGIN = "# bk-server begin"
MARK_END = "# bk-server end"
DEFAULTS = {"root": "/home/bk", "tz": "Asia/Shanghai", "token": "", "chat": "",
            "first": "03:00", "step": 15, "late": 60}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")


# ---------- 基础 ----------

def _diag(code, label, msg):
    msg = str(msg)
    if msg and msg[-1] not in "。！？：）)":
        msg += "。"
    tag = f"\033[{code}m{label}\033[0m" if sys.stderr.isatty() and "NO_COLOR" not in os.environ else label
    print(f"{tag}{msg}", file=sys.stderr)


def error(msg):
    _diag("31", "错误：", msg)


def warn(msg):
    _diag("33", "警告：", msg)


def success(msg):
    msg = str(msg)
    if msg and msg[-1] not in "。！？：）)":
        msg += "。"
    tag = "\033[32m完成：\033[0m" if sys.stdout.isatty() and "NO_COLOR" not in os.environ else "完成："
    print(f"{tag}{msg}")


def die(msg, code=1):
    error(msg)
    sys.exit(code)


def run(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, text=True, **kw)


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def save(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def config():
    c = dict(DEFAULTS)
    c.update(load(CONF, {}))
    return c


def tz():
    return ZoneInfo(config()["tz"])


def fmt_time(ts, with_date=False):
    t = dt.datetime.fromtimestamp(ts, tz())
    return t.strftime("%m-%d %H:%M" if with_date else "%H:%M")


def fmt_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def du(path):
    r = run(["du", "-sb", path], check=False, capture_output=True)
    try:
        return int(r.stdout.split()[0])
    except (IndexError, ValueError):
        return 0


def need_root():
    if os.geteuid() != 0:
        die("此操作需要 root 权限")


class Lock:
    def __enter__(self):
        self.f = open(LOCK, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *a):
        self.f.close()


# ---------- Telegram ----------

def notify(text):
    c = config()
    if not c["token"] or not c["chat"]:
        print(f"[未配置 Telegram] {text}")
        return False
    data = urllib.parse.urlencode({"chat_id": c["chat"], "text": text,
                                   "disable_web_page_preview": "true"}).encode()
    url = f"https://api.telegram.org/bot{c['token']}/sendMessage"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, data=data, timeout=20) as r:
                if json.load(r).get("ok"):
                    return True
        except Exception as e:  # noqa: BLE001 网络错误统一重试
            err = e
        time.sleep(3 * (attempt + 1))
    warn(f"Telegram 发送失败：{err}")
    return False


# ---------- sshd ----------

def sshd_block():
    return "\n".join([
        MARK_BEGIN,
        f"Match Group {GROUP}",
        f"    AuthorizedKeysFile {KEY_DIR}/%u",
        "    ChrootDirectory %h",
        "    ForceCommand internal-sftp",
        "    PasswordAuthentication no",
        "    KbdInteractiveAuthentication no",
        "    AllowTcpForwarding no",
        "    AllowAgentForwarding no",
        "    X11Forwarding no",
        "    PermitTTY no",
        MARK_END, ""])


def ensure_sshd():
    with open(SSHD) as f:
        text = f.read()
    block = sshd_block()
    if MARK_BEGIN in text:
        pattern = re.compile(re.escape(MARK_BEGIN) + r".*?" + re.escape(MARK_END) + r"\n?", re.S)
        new = pattern.sub(block, text)
    else:
        new = text.rstrip("\n") + "\n\n" + block
    if new == text:
        return
    backup = f"{SSHD}.bk-server.{int(time.time())}"
    shutil.copy2(SSHD, backup)
    with open(SSHD, "w") as f:
        f.write(new)
    if run(["sshd", "-t"], check=False).returncode != 0:
        shutil.copy2(backup, SSHD)
        die(f"sshd 配置检查未通过，已还原（备份 {backup}）")
    run(["systemctl", "reload", "ssh"])
    success(f"sshd 已加入隔离配置，原配置备份在 {backup}")


def remove_sshd():
    with open(SSHD) as f:
        text = f.read()
    if MARK_BEGIN not in text:
        return
    pattern = re.compile(r"\n*" + re.escape(MARK_BEGIN) + r".*?" + re.escape(MARK_END) + r"\n?", re.S)
    backup = f"{SSHD}.bk-server.{int(time.time())}"
    shutil.copy2(SSHD, backup)
    with open(SSHD, "w") as f:
        f.write(pattern.sub("\n", text).rstrip("\n") + "\n")
    if run(["sshd", "-t"], check=False).returncode != 0:
        shutil.copy2(backup, SSHD)
        die("sshd 配置检查未通过，已还原")
    run(["systemctl", "reload", "ssh"])
    os.remove(backup)  # 已恢复到加入前的配置
    for f in os.listdir(os.path.dirname(SSHD)):
        if re.fullmatch(r"sshd_config\.bk-server\.\d+", f):
            os.remove(os.path.join(os.path.dirname(SSHD), f))


def release_home(home):
    """账号删除后，把它的备份目录改归 root，避免留下无主文件。"""
    if os.path.isdir(home):
        run(["chown", "-R", "root:root", home], check=False)


# ---------- 机器 ----------

def hosts():
    return load(HOSTS, {})


def user_of(name):
    return f"bk-{name}"


def free_slot(h):
    c = config()
    used = {v["time"] for v in h.values()}
    base = dt.datetime.strptime(c["first"], "%H:%M")
    for i in range(96):
        t = (base + dt.timedelta(minutes=c["step"] * i)).strftime("%H:%M")
        if t not in used:
            return t
    return c["first"]


def write_schedule(name, slot):
    c = config()
    home = os.path.join(c["root"], name)
    save(os.path.join(home, "schedule.json"), {"time": slot, "tz": c["tz"]}, mode=0o644)


def cmd_add(a):
    need_root()
    name, key = a.name.strip().lower(), " ".join(a.key).strip()
    if not NAME_RE.match(name):
        die("名称只能用字母、数字和 -，最长 24 位")
    if not re.match(r"^ssh-ed25519 [A-Za-z0-9+/=]+( \S+)?$", key):
        die("公钥格式不对，应以 ssh-ed25519 开头")
    c = config()
    with Lock():
        h = hosts()
        user = user_of(name)
        home = os.path.join(c["root"], name)
        keyfile = os.path.join(KEY_DIR, user)
        try:
            with open(keyfile) as f:
                old_key = f.read().split(None, 1)[1].strip()  # 去掉开头的 restrict
        except (OSError, IndexError):
            old_key = ""
        if name in h and old_key and old_key.split()[:2] != key.split()[:2] and not a.replace:
            msg = (f"{name} 已被另一台机器使用。替换后原机器无法再备份，并会接管它的备份，"
                   "只在同一台机器重装时这样做")
            if not sys.stdin.isatty() or ask(f"{msg}。替换？[y/N] ") not in ("y", "Y"):
                die(f"{msg}；换一个名称接入，或确认后加 --replace")
        try:
            pwd.getpwnam(user)
        except KeyError:
            run(["useradd", "--system", "--gid", GROUP, "--home-dir", home,
                 "--no-create-home", "--shell", "/usr/sbin/nologin", user])
        os.makedirs(home, exist_ok=True)
        os.chown(home, 0, 0)
        os.chmod(home, 0o755)
        pw = pwd.getpwnam(user)
        for sub in ("repo", "status"):
            p = os.path.join(home, sub)
            os.makedirs(p, exist_ok=True)
            # 重新接入时目录里可能有改归 root 的旧备份，整体交还给这台机器
            run(["chown", "-R", f"{pw.pw_uid}:{pw.pw_gid}", p])
            os.chmod(p, 0o700)
        os.makedirs(KEY_DIR, exist_ok=True)
        os.chmod(KEY_DIR, 0o755)
        with open(f"{keyfile}.tmp", "w") as f:
            f.write(f"restrict {key}\n")
        os.chmod(f"{keyfile}.tmp", 0o644)
        os.replace(f"{keyfile}.tmp", keyfile)
        existed = name in h
        slot = h.get(name, {}).get("time") or free_slot(h)
        h[name] = {"time": slot, "added": h.get(name, {}).get("added", int(time.time()))}
        save(HOSTS, h)
        write_schedule(name, slot)
    success(f"{'已更新' if existed else '已开通'} {name}，每天 {slot}（{c['tz']}）备份")


def cmd_remove(a):
    need_root()
    c = config()
    with Lock():
        h = hosts()
        if a.name not in h:
            die(f"没有机器 {a.name}")
        user = user_of(a.name)
        keyfile = os.path.join(KEY_DIR, user)
        if os.path.exists(keyfile):
            os.remove(keyfile)
        run(["userdel", user], check=False)
        release_home(os.path.join(c["root"], a.name))
        del h[a.name]
        save(HOSTS, h)
        st = load(STATE, {"hosts": {}})
        st["hosts"].pop(a.name, None)
        save(STATE, st)
    home = os.path.join(c["root"], a.name)
    if a.purge:
        if input(f"删除 {home} 下的全部备份？输入机器名确认：").strip() != a.name:
            die("已取消")
        shutil.rmtree(home, ignore_errors=True)
        success(f"已移除 {a.name} 并删除备份")
    else:
        success(f"已移除 {a.name}，历史备份保留在 {home}")


# ---------- 回执检查 ----------

def last_due(slot, now):
    """slot（HH:MM，服务器时区）在 now 之前最近一次的时间戳。"""
    z = tz()
    h, m = map(int, slot.split(":"))
    t = dt.datetime.fromtimestamp(now, z).replace(hour=h, minute=m, second=0, microsecond=0)
    if t.timestamp() > now:
        t -= dt.timedelta(days=1)
    return int(t.timestamp())


def display(name, info):
    """通知里用显示名称；没有或与标识相同时用标识。"""
    label = info.get("label")
    return label if label and label != name else name


def receipt_text(name, r):
    if r.get("status") == "empty":
        lines = [f"⚠️ {name} 还没有选择备份内容，运行 bk scan 和 bk add"]
    elif r.get("status") == "ok":
        lines = [f"✅ {name} 备份成功 {fmt_time(r['end'])}，用时 {r['end'] - r['start']} 秒，"
                 f"新增 {fmt_size(r.get('added', 0))}"]
    else:
        lines = [f"❌ {name} 备份失败 {fmt_time(r.get('end', r['start']))}：{r.get('error', '未知错误')}"]
    for w in r.get("warnings", []):
        lines.append(f"⚠️ {w}")
    for app in r.get("new_apps", []):
        lines.append(f"🆕 发现 {app}，未备份。需要时运行 bk add {app}")
    return "\n".join(lines)


def cmd_check(a):
    need_root()
    c = config()
    now = int(time.time())
    with Lock():
        h = hosts()
        st = load(STATE, {"hosts": {}})
        for name, info in h.items():
            s = st["hosts"].setdefault(name, {})
            status_dir = os.path.join(c["root"], name, "status")
            files = sorted(f for f in os.listdir(status_dir)
                           if f.startswith("receipt-") and f.endswith(".json")) \
                if os.path.isdir(status_dir) else []
            for f in files:
                p = os.path.join(status_dir, f)
                try:
                    with open(p) as fh:
                        r = json.load(fh)
                    if not isinstance(r, dict) or "start" not in r:
                        raise ValueError("缺少字段")
                except (ValueError, OSError):
                    os.remove(p)
                    continue
                label = re.sub(r"[\x00-\x1f\x7f]", "", str(r.get("label") or ""))[:32].strip()
                if label and label != info.get("label"):
                    info["label"] = label  # 显示名称随回执同步
                    save(HOSTS, h)
                if r.get("status") == "info":  # 修改时间或名称：只同步，不通知
                    if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(r.get("time") or "")):
                        info["time"] = r["time"]
                        save(HOSTS, h)
                    os.remove(p)
                    continue
                if notify(receipt_text(display(name, info), r)) or not c["token"]:
                    os.remove(p)
                    s["last"] = {k: r.get(k) for k in ("start", "end", "status", "error", "added",
                                                       "snapshot", "time", "version")}
                    if r.get("time") and r["time"] != info.get("time"):
                        info["time"] = r["time"]
                        save(HOSTS, h)
                else:
                    break  # 发送失败，保留回执，下次重试
            last = s.get("last")
            if not last or s.get("paused_until", 0) > now:
                continue
            due = last_due(info["time"], now)
            if last["start"] < due - 600 and now > due + c["late"] * 60:
                if s.get("overdue_for") != due:
                    if notify(f"⚠️ {display(name, info)} 未收到备份（计划 {fmt_time(due)}）"):
                        s["overdue_for"] = due
        local = dt.datetime.fromtimestamp(now, tz())
        today = local.strftime("%Y-%m-%d")
        week = local.strftime("%G-W%V")
        # 每周一 09:00 后发汇总（按配置的时区，不依赖 cron 的时区支持）
        if h and local.weekday() == 0 and local.hour >= 9 and st.get("summary_week") != week:
            if notify(status_text()):
                st["summary_week"] = week
        usage = shutil.disk_usage(c["root"])
        if usage.used / usage.total > 0.9 and st.get("disk_warned") != today:
            if notify(f"⚠️ 备份总服务器磁盘已用 {usage.used / usage.total:.0%}，"
                      f"剩余 {fmt_size(usage.free)}"):
                st["disk_warned"] = today
        save(STATE, st)


def cmd_summary(a):
    need_root()
    notify(status_text())


def status_text():
    c = config()
    st = load(STATE, {"hosts": {}})
    lines = ["📋 备份汇总"]
    total = 0
    for name, info in sorted(hosts().items()):
        last = st["hosts"].get(name, {}).get("last")
        size = du(os.path.join(c["root"], name, "repo"))
        total += size
        if not last:
            state = "尚未备份"
        elif last["status"] == "ok":
            state = f"✅ {fmt_time(last['end'], True)}"
        else:
            state = f"❌ {fmt_time(last.get('end') or last['start'], True)} {last.get('error', '')}"
        shown = display(name, info)
        shown = f"{shown}（{name}）" if shown != name else name
        lines.append(f"{shown}  每天 {info['time']}  {state}  占用 {fmt_size(size)}")
    usage = shutil.disk_usage(c["root"])
    lines.append(f"合计 {fmt_size(total)}，磁盘已用 {fmt_size(usage.used)} / {fmt_size(usage.total)}")
    return "\n".join(lines)


def cmd_status(a):
    need_root()
    if not os.path.exists(CONF):
        die("bk-server 还没有安装，先运行 python3 bk-server.py install")
    print(status_text())


def cmd_pause(a):
    need_root()
    with Lock():
        st = load(STATE, {"hosts": {}})
        names = list(hosts()) if a.name == "all" else [a.name]
        until = int(time.time()) + a.hours * 3600 if a.hours else 0
        for n in names:
            if n not in hosts():
                die(f"没有机器 {n}")
            st["hosts"].setdefault(n, {})["paused_until"] = until
        save(STATE, st)
    success(f"已暂停 {a.name} 的未收到备份提醒 {a.hours} 小时" if a.hours else f"已恢复 {a.name} 的提醒")


def cmd_test(a):
    if notify("🔔 bk-server 测试通知"):
        success("测试通知已发送")
    elif config()["token"]:
        die("测试通知发送失败")
    else:
        warn("还没有设置 Telegram")


# ---------- 安装 ----------

def cmd_install(a):
    need_root()
    c = config()
    if a.root:
        c["root"] = a.root
    if a.tz:
        ZoneInfo(a.tz)
        c["tz"] = a.tz
    os.makedirs(c["root"], exist_ok=True)
    os.chown(c["root"], 0, 0)
    os.chmod(c["root"], 0o755)
    os.makedirs(KEY_DIR, exist_ok=True)
    os.chmod(CONF_DIR, 0o711)  # sshd 以对应用户身份读取公钥，需要能进入目录
    os.chmod(KEY_DIR, 0o755)
    if run(["getent", "group", GROUP], check=False, capture_output=True).returncode != 0:
        run(["groupadd", "--system", GROUP])
    if os.path.realpath(sys.argv[0]) != BIN:
        shutil.copy2(os.path.realpath(sys.argv[0]), BIN)
        os.chmod(BIN, 0o755)
    if sys.stdin.isatty() and not c["token"]:
        c["token"] = input("Telegram Bot Token（回车跳过）：").strip()
        if c["token"]:
            c["chat"] = input("Telegram Chat ID：").strip()
    save(CONF, c)
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(CRON, "w") as f:
        f.write("# bk-server：检查回执，并按时发送每周汇总和磁盘提醒\n"
                f"*/5 * * * * root {BIN} check >/dev/null 2>>/var/log/bk-server.log\n")
    for name, info in hosts().items():  # 时区可能已修改，同步给各机器
        write_schedule(name, info["time"])
    ensure_sshd()
    success(f"bk-server 已安装，存放目录 {c['root']}，时区 {c['tz']}")
    if c["token"]:
        cmd_test(a)


def cmd_telegram(a):
    need_root()
    c = config()
    c["token"] = a.token or input("Telegram Bot Token：").strip()
    c["chat"] = a.chat or input("Telegram Chat ID：").strip()
    save(CONF, c)
    cmd_test(a)


def cmd_uninstall(a):
    need_root()
    interactive = not a.yes  # 无人值守需加 --yes；读不到确认时取消
    if interactive and ask("卸载 bk-server？各机器将无法再上传备份 [y/N] ") not in ("y", "Y"):
        return
    c = config()
    with Lock():
        remove_sshd()
        for f in (CRON, BIN, "/var/log/bk-server.log"):
            if os.path.exists(f):
                os.remove(f)
        purge = a.purge or (interactive and ask("同时删除机器账号、公钥和配置？[y/N] ") in ("y", "Y"))
        if purge:
            for name in hosts():
                run(["userdel", user_of(name)], check=False)
                release_home(os.path.join(c["root"], name))
            run(["groupdel", GROUP], check=False)
            shutil.rmtree(CONF_DIR, ignore_errors=True)
            shutil.rmtree(os.path.dirname(STATE), ignore_errors=True)
    if os.path.exists(LOCK):
        os.remove(LOCK)
    success(f"bk-server 已卸载，备份保留在 {c['root']}")
    if not purge:
        print(f"机器账号和配置保留在 {CONF_DIR}，重新安装后继续使用")


# ---------- 更新 ----------

def version_tuple(v):
    return tuple(int(x) for x in v.split("."))


def latest_url(file):
    """按 main 最新提交号下载，避开 GitHub 缓存节点返回旧内容；查询失败时退回 main。"""
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/commits/main",
                                     headers={"Accept": "application/vnd.github.sha", "User-Agent": "bk-update"})
        with urllib.request.urlopen(req, timeout=15) as r:
            sha = r.read().decode().strip()
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            return f"https://raw.githubusercontent.com/{REPO}/{sha}/{file}"
    except Exception:  # noqa: BLE001
        pass
    return f"https://raw.githubusercontent.com/{REPO}/main/{file}"


def cmd_update(a):
    need_root()
    try:
        with urllib.request.urlopen(latest_url("bk-server.py"), timeout=30) as r:
            data = r.read()
        text = data.decode()
        import ast
        ast.parse(text)
    except Exception as e:  # noqa: BLE001
        die(f"下载或校验失败：{e}")
    m = re.search(r'^VERSION = "([0-9.]+)"$', text, re.M)
    if not m or not text.startswith("#!/usr/bin/env python3"):
        die("下载的文件不是有效的脚本")
    new = m.group(1)
    if version_tuple(new) < version_tuple(VERSION):
        die(f"拒绝从 v{VERSION} 降级到 v{new}")
    if os.path.exists(BIN):
        with open(BIN, "rb") as f:
            if f.read() == data:
                success(f"已是最新 v{VERSION}")
                return
    with open(f"{BIN}.update", "wb") as f:
        f.write(data)
    os.chmod(f"{BIN}.update", 0o755)
    os.replace(f"{BIN}.update", BIN)
    success(f"bk-server 已更新到 v{new}")


# ---------- 菜单 ----------

COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM", "") not in ("", "dumb")


def color(code, text):
    return f"\033[{code}m{text}\033[0m" if COLOR and code else text


def option(n, text, tone=None):
    print(f"  {color('36', f'{n:>2}.')} {color(tone, text)}")


def ask(prompt):
    try:
        return input(prompt).replace("\r", "").strip()
    except EOFError:
        return None


def call(fn, **kw):
    fn(argparse.Namespace(**kw))


def menu_action(label, fn):
    """菜单操作失败时提示后回到菜单。"""
    try:
        fn()
    except SystemExit:
        pass  # 错误已由 die 输出
    except KeyboardInterrupt:
        print()
    except Exception as e:  # noqa: BLE001
        error(f"{label}未完成：{e}")


def pick_host(prompt, allow_all=False):
    h = hosts()
    names = sorted(h)
    if not names:
        print("还没有接入机器")
        return None
    for i, n in enumerate(names, 1):
        shown = display(n, h[n])
        print(f"  {color('36', f'{i:>2}.')} {shown if shown == n else f'{shown}（{n}）'}")
    v = ask(f"{prompt}（0 返回）：")
    if not v or v == "0":
        return None
    if v.isdigit() and 1 <= int(v) <= len(names):
        return names[int(v) - 1]
    if v in names or (allow_all and v == "all"):
        return v
    warn(f"没有机器 {v}")
    return None


def menu_add():
    v = ask("粘贴机器上显示的 bk-server add 那一行（0 返回）：")
    if not v or v == "0":
        return
    tokens = v.split()
    if tokens[:2] == ["bk-server", "add"]:
        tokens = tokens[2:]
    if len(tokens) < 2:
        key = ask("公钥（0 返回）：")
        if not key or key == "0":
            return
        tokens += key.split()
    call(cmd_add, name=tokens[0], key=tokens[1:], replace=False)


def menu_remove():
    name = pick_host("选择要移除的机器")
    if name:
        call(cmd_remove, name=name, purge=ask("同时删除它的备份？[y/N] ") in ("y", "Y"))


def menu_pause():
    name = pick_host("选择机器，all 为全部", allow_all=True)
    if not name:
        return
    h = ask("暂停小时数（回车为 24，0 为恢复提醒）：")
    if h is not None and (h == "" or h.isdigit()):
        call(cmd_pause, name=name, hours=int(h or 24))


def menu_settings():
    """返回 True 表示 bk-server 已卸载。"""
    while True:
        c = config()
        print("\n" + color("1;36", "设置"))
        print(color("36", "-" * 32))
        option(1, f"Telegram（{'已设置' if c['token'] else '未设置'}，设置后发送测试通知）")
        option(2, "在线更新 bk-server")
        option(3, "卸载 bk-server", "31")
        print()
        option(0, "返回")
        print()
        ch = ask("请选择编号： ")
        if ch is None or ch == "0":
            return False
        if ch == "1":
            menu_action("设置 Telegram", lambda: call(cmd_telegram, token=None, chat=None))
        elif ch == "2":
            menu_action("在线更新 bk-server", lambda: call(cmd_update))
        elif ch == "3":
            menu_action("卸载 bk-server", lambda: call(cmd_uninstall, yes=False, purge=False))
            if not os.path.exists(BIN):
                return True
            continue
        else:
            warn("无效选项，请按菜单输入编号。")
            continue
        ask("\n按回车返回… ")


def menu():
    need_root()
    while True:
        installed = os.path.exists(CONF)
        print("\n" + color("1;36", "备份总服务器"))
        if installed:
            c = config()
            tg = color("32", "已设置") if c["token"] else color("33", "未设置")
            print(f"存放目录 {c['root']} · {c['tz']} · Telegram {tg}")
            print("\n".join(status_text().splitlines()[1:]))  # 各机器状态和磁盘用量
        print(color("36", "-" * 32))
        if not installed:
            items = [("安装", lambda: call(cmd_install, root=None, tz=None))]
        else:
            items = [("接入机器", menu_add),
                     ("移除机器", menu_remove),
                     ("暂停未收到备份提醒", menu_pause),
                     ("设置", None)]
        for i, (text, _) in enumerate(items, 1):
            option(i, text)
        print()
        option(0, "返回备份" if os.environ.get("VT_BK_FROM_TOOLBOX") == "1" else "退出")
        print()
        ch = ask("请选择编号： ")
        if ch is None or ch == "0":
            return
        if not ch.isdigit() or not 1 <= int(ch) <= len(items):
            warn("无效选项，请按菜单输入编号。")
            continue
        text, fn = items[int(ch) - 1]
        if fn is None:
            if menu_settings():
                return
            continue
        menu_action(text, fn)
        ask("\n按回车返回… ")


def main():
    if len(sys.argv) == 1:
        try:
            return menu()
        except KeyboardInterrupt:
            print()
            return
    p = argparse.ArgumentParser(prog="bk-server", description="备份总服务器")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("install", help="安装或更新")
    s.add_argument("--root")
    s.add_argument("--tz")
    s.set_defaults(fn=cmd_install)
    s = sub.add_parser("telegram", help="设置 Telegram 机器人")
    s.add_argument("--token")
    s.add_argument("--chat")
    s.set_defaults(fn=cmd_telegram)
    s = sub.add_parser("add", help="接入机器")
    s.add_argument("name")
    s.add_argument("key", nargs="+")
    s.add_argument("--replace", action="store_true", help="同名机器已存在时替换公钥（整机重装）")
    s.set_defaults(fn=cmd_add)
    s = sub.add_parser("remove", help="移除机器")
    s.add_argument("name")
    s.add_argument("--purge", action="store_true", help="同时删除备份")
    s.set_defaults(fn=cmd_remove)
    sub.add_parser("status", help="查看所有机器").set_defaults(fn=cmd_status)
    s = sub.add_parser("pause", help="暂停未收到备份提醒")
    s.add_argument("name", help="机器名或 all")
    s.add_argument("hours", type=int, nargs="?", default=24, help="小时数，0 为恢复")
    s.set_defaults(fn=cmd_pause)
    sub.add_parser("test", help="发送测试通知").set_defaults(fn=cmd_test)
    sub.add_parser("check", help="检查回执（定时任务）").set_defaults(fn=cmd_check)
    sub.add_parser("summary", help="发送汇总（定时任务）").set_defaults(fn=cmd_summary)
    sub.add_parser("update", help="在线更新").set_defaults(fn=cmd_update)
    s = sub.add_parser("uninstall", help="卸载（备份保留）")
    s.add_argument("--yes", action="store_true", help="不询问")
    s.add_argument("--purge", action="store_true", help="同时删除机器账号、公钥和配置")
    s.set_defaults(fn=cmd_uninstall)
    sub.add_parser("version").set_defaults(fn=lambda a: print(VERSION))
    a = p.parse_args()
    try:
        a.fn(a)
    except KeyboardInterrupt:
        print()
        sys.exit(130)
    except Exception as e:  # noqa: BLE001
        die(f"{a.cmd} 未完成：{e}")


if __name__ == "__main__":
    main()
