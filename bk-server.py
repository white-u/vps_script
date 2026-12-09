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
import unicodedata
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
            "first": "03:00", "step": 15, "late": 60, "mirror_remote": "", "mirror_path": ""}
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


def full_name(name, info):
    shown = display(name, info)
    return f"{shown}（{name}）" if shown != name else name


def err_key(text):
    """同一类失败只通知一次：取中文说明部分（原文里常带时间、地址等变化的内容）。"""
    return re.split(r"[（(]", str(text or ""), maxsplit=1)[0].strip()[:60]


def short_names(names, n=3):
    names = list(names)
    return "、".join(names[:n]) + (f" 等 {len(names)} 个" if len(names) > n else "")


PROBLEM_TITLES = {"empty": "未选择备份内容", "new": "未备份的服务", "missing": "本机找不到",
                  "path": "路径不存在", "warn": "备份警告"}
PROBLEM_COUNTS = {"missing": "个服务找不到", "path": "个路径不存在", "warn": "个备份警告"}


def by_type(items):
    groups = {}
    for x in items:
        groups.setdefault(x.get("type", "warn"), []).append(x)
    return {t: groups[t] for t in PROBLEM_TITLES if t in groups}


def problems_summary(items):
    groups = by_type(items)
    if "empty" in groups:
        return "还没有选择备份内容"
    return "、".join(f"{len(xs)} {PROBLEM_COUNTS[t]}" for t, xs in groups.items())


def problem_lines(items):
    """Telegram 里新问题的说明，同类合并成一行。"""
    lines = []
    for t, xs in by_type(items).items():
        names = [x.get("name", "") for x in xs]
        if t == "empty":
            lines.append("⚠️ 还没有选择备份内容，在这台机器运行 bk 选择")
        elif t == "new":
            lines.append(f"🆕 发现 {len(xs)} 个未备份的服务：{short_names(names)}")
        elif t == "missing":
            lines.append(f"⚠️ 本机找不到 {len(xs)} 个服务：{short_names(names)}")
        elif t == "path":
            lines.append(f"⚠️ {len(xs)} 个路径不存在：{short_names(names)}")
        else:
            lines += [f"⚠️ {n}" for n in names]
    return lines


def overdue_due(s, info, c, now):
    """超时未收到备份时返回计划时间，否则返回 None。"""
    last = s.get("last")
    if not last:
        return None
    due = last_due(info["time"], now)
    if last["start"] < due - 600 and now > due + c["late"] * 60:
        return due
    return None


def host_issues(name, info, s, c, now):
    """这台机器当前的问题，按严重程度排序：[(颜色, 文字)]。"""
    issues = []
    f = s.get("fail")
    if f:
        reason = clip(err_key(f.get("error")) or "未知错误", 24)
        issues.append(("31", f"备份失败：{reason}，连续 {f.get('count', 1)} 次"))
    if not s.get("last"):
        issues.append(("33", "还没有收到备份"))
    elif overdue_due(s, info, c, now):
        hours = (now - s["last"]["start"]) // 3600
        paused = "，已暂停提醒" if s.get("paused_until", 0) > now else ""
        issues.append(("33", f"超过 {hours} 小时没有收到备份{paused}"))
    # 未备份的新服务只在出现时通知一次、在详情里列出，不算机器有问题
    probs = [x for x in s.get("problems", {}).values() if x.get("type") != "new"]
    if probs:
        issues.append(("33", problems_summary(probs)))
    return issues


def read_receipts(c, name):
    status_dir = os.path.join(c["root"], name, "status")
    if not os.path.isdir(status_dir):
        return
    for f in sorted(f for f in os.listdir(status_dir) if f.startswith("receipt-") and f.endswith(".json")):
        p = os.path.join(status_dir, f)
        try:
            with open(p) as fh:
                r = json.load(fh)
            if not isinstance(r, dict) or not isinstance(r.get("start"), int):
                r = None
        except (ValueError, OSError):
            r = None
        try:
            os.remove(p)
        except OSError:
            pass
        if r:
            yield r


def apply_receipt(s, info, r):
    """把回执合并进这台机器的状态，返回 (新问题说明, 恢复说明, 新问题数)。"""
    lines, recovered, count = [], [], 0
    if r.get("status") == "info":  # 修改时间或名称，已在 cmd_check 同步
        return lines, recovered, count
    cur = {}
    for x in r.get("problems") or []:
        if isinstance(x, dict) and x.get("key"):
            cur[str(x["key"])] = {k: str(x.get(k) or "")[:200] for k in ("key", "type", "name", "detail")}
    for w in r.get("warnings") or []:
        k = "warn:" + err_key(w)
        cur[k] = {"key": k, "type": "warn", "name": str(w)[:200], "detail": ""}
    old = s.get("problems", {})
    for k, x in cur.items():
        x["since"] = old.get(k, {}).get("since", r["start"])
    new = [x for k, x in cur.items() if k not in old]
    s["problems"] = cur
    lines += problem_lines(new)
    count += len(new)
    s["last"] = {k: r.get(k) for k in ("start", "end", "status", "error", "added", "snapshot", "time", "version")}
    if isinstance(r.get("apps"), list):
        s["apps"] = [str(x)[:40] for x in r["apps"]][:100]
        s["paths"] = int(r.get("paths") or 0)
    if s.pop("overdue", None):
        recovered.append("重新收到备份")
    if r.get("status") == "fail":
        k, f = err_key(r.get("error")), s.get("fail")
        if not f or f.get("key") != k:
            lines.insert(0, f"❌ 备份失败：{r.get('error') or '未知错误'}")
            count += 1
        s["fail"] = {"key": k, "since": (f or {}).get("since", r["start"]),
                     "count": (f or {}).get("count", 0) + 1, "error": str(r.get("error") or "")[:300]}
    else:
        if r.get("status") == "ok":
            s["last_ok"] = r.get("end") or r["start"]
        f = s.pop("fail", None)
        if f:
            recovered.append(f"备份成功（此前连续失败 {f.get('count', 1)} 次）")
    return lines, recovered, count


def cmd_check(a):
    need_root()
    c = config()
    now = int(time.time())
    local = dt.datetime.fromtimestamp(now, tz())
    today = local.strftime("%Y-%m-%d")
    with Lock():
        h = hosts()
        st = load(STATE, {"hosts": {}})
        st.setdefault("hosts", {})
        outbox = st.setdefault("outbox", [])
        changed = False
        for name, info in h.items():
            s = st["hosts"].setdefault(name, {})
            s.pop("overdue_for", None)  # 旧版字段
            lines, recovered, count = [], [], 0
            for r in read_receipts(c, name):
                label = re.sub(r"[\x00-\x1f\x7f]", "", str(r.get("label") or ""))[:32].strip()
                if label and label != info.get("label"):
                    info["label"] = label  # 显示名称随回执同步
                    changed = True
                t = str(r.get("time") or "")
                if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", t) and t != info.get("time"):
                    info["time"] = t
                    changed = True
                ln, rc, n = apply_receipt(s, info, r)
                lines, recovered, count = lines + ln, recovered + rc, count + n
            shown = display(name, info)
            if s.get("paused_until", 0) <= now and not s.get("overdue"):
                due = overdue_due(s, info, c, now)
                if due:
                    lines.append(f"⏰ 没有按时备份（计划 {fmt_time(due)}，上次收到 "
                                 f"{fmt_time(s['last']['start'], True)}）")
                    count += 1
                    s["overdue"] = due
            msg = []
            if lines:
                msg.append(f"⚠️ {shown} 有 {count} 个新问题" if count > 1 else f"⚠️ {shown} 出现新问题")
                msg += lines
            if recovered:
                msg.append(f"✅ {shown} 已恢复：{'，'.join(recovered)}")
            if msg:
                outbox.append("\n".join(msg))
            if s.get("size_day") != today:  # 占用每天统计一次，菜单直接读取
                s["size"] = du(os.path.join(c["root"], name, "repo"))
                s["size_day"] = today
        if changed:
            save(HOSTS, h)
        week = local.strftime("%G-W%V")
        # 每周一 09:00 后发周报（按配置的时区，不依赖 cron 的时区支持）
        if h and local.weekday() == 0 and local.hour >= 9 and st.get("summary_week") != week:
            outbox.append(summary_text(st))
            st["summary_week"] = week
        problem = mirror_problem(st, now)
        if problem and not st.get("mirror_warned"):
            outbox.append(f"⚠️ 备份异地副本{problem}")
            st["mirror_warned"] = True
        elif not problem and st.pop("mirror_warned", None):
            outbox.append("✅ 备份异地副本已恢复同步")
        if mirror_target() and local.hour >= MIRROR_HOUR and st.get("mirror_day") != today:
            st["mirror_day"] = today
            start_mirror()  # 后台运行，不占用检查
        usage = shutil.disk_usage(c["root"])
        ratio = usage.used / usage.total
        if ratio > 0.9 and not st.get("disk_warned"):
            outbox.append(f"⚠️ 备份总服务器磁盘已用 {ratio:.0%}，剩余 {fmt_size(usage.free)}")
            st["disk_warned"] = True
        elif ratio < 0.85:
            st.pop("disk_warned", None)
        if not c["token"] or not c["chat"]:
            outbox.clear()  # 没有设置 Telegram，不积压
        while outbox and notify(outbox[0]):
            outbox.pop(0)
        st["outbox"] = outbox[-50:]  # 发送失败的留到下次
        save(STATE, st)


def cmd_summary(a):
    need_root()
    notify(summary_text(load(STATE, {"hosts": {}})))


def summary_text(st):
    """Telegram 周报：每台机器一行，问题机器在前。"""
    c = config()
    now = int(time.time())
    rows, total = [], 0
    for name, info in hosts().items():
        s = st.get("hosts", {}).get(name, {})
        total += s.get("size", 0)
        issues = host_issues(name, info, s, c, now)
        if issues:
            icon = "❌" if issues[0][0] == "31" else "⚠️"
            more = f"，另有 {len(issues) - 1} 项" if len(issues) > 1 else ""
            rows.append((0, f"{icon} {display(name, info)} · {issues[0][1]}{more}"))
        else:
            ok = s.get("last_ok")
            when = fmt_time(ok, True) if ok else "-"
            rows.append((1, f"✅ {display(name, info)} · {when} · {fmt_size(s.get('size'))}"))
    usage = shutil.disk_usage(c["root"])
    lines = ["📋 备份周报"] + [t for _, t in sorted(rows, key=lambda x: x[0])]
    lines.append(f"合计 {fmt_size(total)} · 磁盘 {fmt_size(usage.used)} / {fmt_size(usage.total)}")
    return "\n".join(lines)


def cmd_status(a):
    need_root()
    if not os.path.exists(CONF):
        die("bk-server 还没有安装，先运行 python3 bk-server.py install")
    print_overview(all_hosts=True)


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


# ---------- 异地副本 ----------

MIRROR_UNIT = "bk-server-mirror"
MIRROR_LOCK = "/run/bk-server-mirror.lock"
MIRROR_HOUR = 7       # 每天这个钟点后同步（配置的时区），各机器的备份已基本完成
MIRROR_KEEP = 30      # 异地被删除的文件在 deleted/ 下保留的天数
MIRROR_STALE = 2      # 超过这么多天没有同步成功就提醒


def mirror_target():
    c = config()
    return f"{c['mirror_remote']}{c['mirror_path']}" if c.get("mirror_remote") else ""


def mirror_running():
    r = run(["systemctl", "is-active", MIRROR_UNIT], check=False, capture_output=True)
    return r.stdout.strip() in ("activating", "active")


def start_mirror():
    run(["systemd-run", f"--unit={MIRROR_UNIT}", "--collect", "--quiet", BIN, "mirror"],
        check=False, capture_output=True)


def cmd_mirror(a):
    """把各机器的备份仓库同步到异地；异地被删除的文件先移到 deleted/<日期>/，保留一段时间。"""
    need_root()
    target = mirror_target()
    if not target:
        die("还没有设置异地副本")
    lock = open(MIRROR_LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        die("异地同步正在进行")
    c = config()
    start = int(time.time())
    today = dt.datetime.fromtimestamp(start, tz()).strftime("%Y-%m-%d")
    if hosts() and not any(os.path.isdir(os.path.join(c["root"], n, "repo")) for n in hosts()):
        res = {"ok": False, "error": f"{c['root']} 下没有找到任何备份仓库，为避免清空异地副本，已停止同步"}
    else:
        r = run(["rclone", "sync", c["root"], f"{target}/current", "--include", "/*/repo/**",
                 "--backup-dir", f"{target}/deleted/{today}", "--transfers", "4", "--log-level", "ERROR"],
                check=False, capture_output=True)
        lines = [x for x in r.stderr.strip().splitlines() if x.strip()]
        res = {"ok": r.returncode == 0, "error": lines[-1][-200:] if lines and r.returncode else ""}
        if r.returncode == 0:
            run(["rclone", "delete", f"{target}/deleted", "--min-age", f"{MIRROR_KEEP}d", "--rmdirs"],
                check=False, capture_output=True)
    res.update(start=start, end=int(time.time()))
    with Lock():
        st = load(STATE, {"hosts": {}})
        st["mirror"] = res
        if res["ok"]:
            st["mirror_ok"] = res["end"]
        save(STATE, st)
    if not res["ok"]:
        die(f"异地同步失败：{res['error']}")
    success(f"已同步到 {target}，用时 {res['end'] - start} 秒")


def mirror_problem(st, now):
    """异地副本当前的问题；没有设置或正常时返回空。"""
    if not mirror_target():
        return ""
    m = st.get("mirror")
    if m and not m.get("ok"):
        return f"同步失败：{m.get('error') or '未知错误'}"
    ok = st.get("mirror_ok")
    if ok and now - ok > MIRROR_STALE * 86400:
        return f"超过 {MIRROR_STALE} 天没有同步成功"
    return ""


def mirror_status(st):
    if not mirror_target():
        return color("33", "未设置")
    if mirror_running():
        return color("33", "同步中")
    m = st.get("mirror")
    if not m:
        return f"{mirror_target()} · 还没有同步过"
    res = color("32", "成功") if m.get("ok") else color("31", "失败")
    return f"{mirror_target()} · 上次 {fmt_time(m['end'], True)} {res}"


def setup_mirror():
    """选择 rclone 中已配置的存储作为异地副本的目标。"""
    if not shutil.which("rclone"):
        if ask("异地副本使用 rclone，现在安装？[Y/n] ") in ("n", "N", None):
            return
        print("正在安装 rclone……")
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        r = run(["apt-get", "install", "-y", "-qq", "rclone"], check=False, capture_output=True, env=env)
        if r.returncode != 0:
            die("安装 rclone 失败：" + ((r.stderr or r.stdout).strip().splitlines() or [""])[-1])
    remotes = [x.strip() for x in run(["rclone", "listremotes"], check=False,
                                      capture_output=True).stdout.splitlines() if x.strip()]
    if not remotes:
        print("rclone 里还没有存储。先运行 rclone config 添加一个（如 Cloudflare R2、Backblaze B2，"
              "或另一台服务器的 SFTP），再回到这里。")
        return
    for i, r in enumerate(remotes, 1):
        option(i, r)
    v = ask("选择存储（0 返回）：")
    if not v or not v.isdigit() or not 1 <= int(v) <= len(remotes):
        return
    remote = remotes[int(v) - 1]
    path = ask("存放路径（回车为 bk-backup，0 返回）：")
    if path is None or path == "0":
        return
    path = path.strip("/") or "bk-backup"
    print("正在检查能否写入……")
    r = run(["rclone", "mkdir", f"{remote}{path}"], check=False, capture_output=True)
    if r.returncode != 0:
        die("无法写入：" + (r.stderr.strip().splitlines() or [""])[-1])
    c = config()
    c["mirror_remote"], c["mirror_path"] = remote, path
    save(CONF, c)
    success(f"异地副本设置为 {remote}{path}，每天 {MIRROR_HOUR:02d}:00 后同步")
    if ask("现在开始第一次同步？首次会上传全部备份 [Y/n] ") not in ("n", "N", None):
        start_mirror()
        print("已在后台同步，进度在“设置 → 异地副本”查看")


def menu_mirror():
    if not mirror_target():
        return setup_mirror()
    while True:
        st = load(STATE, {"hosts": {}})
        heading("异地副本")
        print(f"每天 {MIRROR_HOUR:02d}:00 后同步 · 异地删除的文件保留 {MIRROR_KEEP} 天")
        print(mirror_status(st))
        problem = mirror_problem(st, int(time.time()))
        if problem:
            print(color("31", problem))
        rule()
        option(1, "立即同步")
        option(2, "更改目标")
        option(3, "关闭异地副本")
        print()
        option(0, "返回")
        print()
        v = ask("请选择编号： ")
        if v is None or v == "0":
            return
        if v == "1":
            if mirror_running():
                warn("正在同步，稍后再看")
            else:
                start_mirror()
                success("已在后台开始同步")
        elif v == "2":
            menu_action("设置异地副本", setup_mirror)
        elif v == "3":
            if ask("关闭后不再同步，已有的异地副本保留 [y/N] ") in ("y", "Y"):
                c = config()
                c["mirror_remote"] = c["mirror_path"] = ""
                save(CONF, c)
                with Lock():
                    s2 = load(STATE, {"hosts": {}})
                    for k in ("mirror", "mirror_ok", "mirror_warned", "mirror_day"):
                        s2.pop(k, None)
                    save(STATE, s2)
                success("已关闭异地副本")
                return
        else:
            warn("无效选项，请按菜单输入编号。")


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


def width(text):
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in str(text))


def pad(text, w):
    return f"{text}{' ' * max(w - width(text), 1)}"


def clip(text, w):
    text = str(text)
    if width(text) <= w:
        return text
    res = ""
    for ch in text:
        if width(res + ch) > w - 1:
            break
        res += ch
    return res + "…"


def heading(text):
    print("\n" + color("1;36", text))


def rule():
    print(color("36", "-" * 32))


def host_rows(c, st, now):
    """[(严重程度, 名称, 问题列表)]，问题机器在前。"""
    rows = []
    for name, info in hosts().items():
        issues = host_issues(name, info, st["hosts"].get(name, {}), c, now)
        level = 0 if issues and issues[0][0] == "31" else 1 if issues else 2
        rows.append((level, name, issues))
    return sorted(rows, key=lambda x: (x[0], display(x[1], hosts()[x[1]]).lower()))


def host_line(name, info, s, issues):
    if issues:
        tone, text = issues[0]
        more = f" 另有 {len(issues) - 1} 项" if len(issues) > 1 else ""
        return f"{display(name, info)} · {color(tone, clip(text, 48))}{more}"
    ok = s.get("last_ok")
    return f"{display(name, info)} · " + color("32", f"{fmt_time(ok, True)} 备份成功" if ok else "正常")


def print_overview(all_hosts=False):
    """第一屏：机器数量、磁盘，以及有问题的机器（all_hosts 时列出全部）。"""
    c = config()
    st = load(STATE, {"hosts": {}})
    st.setdefault("hosts", {})
    now = int(time.time())
    h = hosts()
    usage = shutil.disk_usage(c["root"])
    line = f"{len(h)} 台机器 · 磁盘 {fmt_size(usage.used)} / {fmt_size(usage.total)}"
    if not c["token"]:
        line += " · Telegram " + color("33", "未设置")
    if not mirror_target():
        line += " · 异地副本 " + color("33", "未设置")
    print(line)
    problem = mirror_problem(st, now)
    if problem:
        print("  异地副本 · " + color("31", clip(problem, 48)))
    if not h:
        print(color("33", "还没有接入机器，选 2 接入"))
        return
    rows = host_rows(c, st, now)
    shown = [r for r in rows if all_hosts or r[2]]
    for _, name, issues in shown:
        print(f"  {host_line(name, h[name], st['hosts'].get(name, {}), issues)}")
    if not any(r[2] for r in rows) and not all_hosts:
        print("  " + color("32", "全部正常"))


def menu_hosts():
    while True:
        c = config()
        st = load(STATE, {"hosts": {}})
        st.setdefault("hosts", {})
        h = hosts()
        heading("机器")
        rule()
        if not h:
            print("还没有接入机器")
            return
        rows = host_rows(c, st, int(time.time()))
        for i, (_, name, issues) in enumerate(rows, 1):
            option(i, host_line(name, h[name], st["hosts"].get(name, {}), issues))
        print()
        option(0, "返回")
        print()
        v = ask("请选择编号： ")
        if v is None or v == "0":
            return
        if v.isdigit() and 1 <= int(v) <= len(rows):
            menu_host(rows[int(v) - 1][1])
        else:
            warn("无效选项，请按菜单输入编号。")


def print_host(name):
    c = config()
    now = int(time.time())
    info = hosts()[name]
    s = load(STATE, {"hosts": {}}).get("hosts", {}).get(name, {})
    heading(full_name(name, info))
    ok = s.get("last_ok")
    size = fmt_size(s["size"]) if "size" in s else "未统计"
    print(f"每天 {info['time']} · 占用 {size} · 上次成功 {fmt_time(ok, True) if ok else '无'}")
    apps = list(s.get("apps", [])) + ([f"路径 {s['paths']} 个"] if s.get("paths") else [])
    if apps:
        print(f"备份内容 {short_names(apps, 5)}")
    if s.get("paused_until", 0) > now:
        print(color("33", f"未收到备份提醒已暂停到 {fmt_time(s['paused_until'], True)}"))
    rule()
    issues = 0
    f = s.get("fail")
    if f:
        issues += 1
        print(color("31", f"备份失败 · {fmt_time(f['since'], True)} 起，连续 {f.get('count', 1)} 次"))
        m = re.fullmatch(r"(.*?)（(.*)）", f.get("error") or "", re.S)
        if m:
            print(f"  {m.group(1)}\n  原文：{m.group(2)}")
        else:
            print(f"  {f.get('error') or '未知错误'}")
    if not s.get("last"):
        issues += 1
        print(color("33", "还没有收到备份"))
    else:
        due = overdue_due(s, info, c, now)
        if due:
            issues += 1
            print(color("33", f"未收到备份 · 计划 {fmt_time(due, True)}，上次收到 {fmt_time(s['last']['start'], True)}"))
    # 未备份的服务只在出现时提醒一次，详情里不列出
    groups = by_type(x for x in s.get("problems", {}).values() if x.get("type") != "new")
    for t, xs in groups.items():
        issues += 1
        print(color("33", f"{PROBLEM_TITLES[t]} · {len(xs)}" if t != "empty" else PROBLEM_TITLES[t]))
        for x in xs:
            if t == "missing":
                print(f"  {pad(x['name'], 16)}{fmt_time(x['since'], True)} 起")
            elif t == "path":
                print(f"  {x['name']}" + (f"（{x['detail']}）" if x.get("detail") else ""))
            elif t == "warn":
                print(f"  {x['name']}")
    if set(groups) - {"warn"}:
        print(f"在 {display(name, info)} 上运行 bk，从“备份内容”处理，下次备份后这里更新")
    if not issues:
        print(color("32", "正常"))


def menu_host(name):
    while name in hosts():
        print_host(name)
        rule()
        paused = load(STATE, {"hosts": {}}).get("hosts", {}).get(name, {}).get("paused_until", 0) > time.time()
        option(1, "恢复未收到备份提醒" if paused else "暂停未收到备份提醒")
        option(2, "移除这台机器", "31")
        print()
        option(0, "返回")
        print()
        v = ask("请选择编号： ")
        if v is None or v == "0":
            return
        if v == "1":
            if paused:
                menu_action("恢复提醒", lambda: call(cmd_pause, name=name, hours=0))
                continue
            hrs = ask("暂停小时数（回车为 24，0 返回）：")
            if hrs is None or hrs == "0":
                continue
            if hrs and not hrs.isdigit():
                warn("请输入小时数。")
                continue
            menu_action("暂停提醒", lambda: call(cmd_pause, name=name, hours=int(hrs or 24)))
        elif v == "2":
            if ask(f"移除 {name}？它将无法再上传备份 [y/N] ") not in ("y", "Y"):
                continue
            menu_action("移除机器", lambda: call(cmd_remove, name=name,
                                               purge=ask("同时删除它的备份？[y/N] ") in ("y", "Y")))
            ask("\n按回车返回… ")
            return
        else:
            warn("无效选项，请按菜单输入编号。")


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


def menu_settings():
    """返回 True 表示 bk-server 已卸载。"""
    while True:
        c = config()
        heading("设置")
        print(f"存放目录 {c['root']} · 时区 {c['tz']}")
        rule()
        option(1, f"Telegram（{'已设置' if c['token'] else '未设置'}，设置后发送测试通知）")
        option(2, f"异地副本（{mirror_status(load(STATE, {'hosts': {}}))}）")
        option(3, "在线更新 bk-server")
        option(4, "卸载 bk-server", "31")
        print()
        option(0, "返回")
        print()
        ch = ask("请选择编号： ")
        if ch is None or ch == "0":
            return False
        if ch == "1":
            menu_action("设置 Telegram", lambda: call(cmd_telegram, token=None, chat=None))
        elif ch == "2":
            menu_action("异地副本", menu_mirror)
            continue
        elif ch == "3":
            menu_action("在线更新 bk-server", lambda: call(cmd_update))
        elif ch == "4":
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
        heading(f"备份总服务器 v{VERSION}")
        if installed:
            print_overview()
        else:
            print(color("33", "还没有安装"))
        rule()
        if not installed:
            items = [("安装", lambda: call(cmd_install, root=None, tz=None))]
        else:
            items = [("机器", menu_hosts),
                     ("接入机器", menu_add),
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
        if fn is not menu_hosts:  # 机器列表自带返回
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
    sub.add_parser("mirror", help="立即同步异地副本").set_defaults(fn=cmd_mirror)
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
