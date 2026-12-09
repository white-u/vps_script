#!/usr/bin/env python3
"""bk：按服务挑选内容，每天加密备份到总服务器。

安装：python3 bk.py install [本机名称] [总服务器地址:SSH端口]
"""

import argparse
import datetime as dt
import fcntl
import getpass
import grp
import json
import os
import pwd
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

VERSION = "1.0.0"
REPO = "white-u/vps_script"
CONF_DIR = "/etc/bk"
CONF = f"{CONF_DIR}/config.json"
KEY = f"{CONF_DIR}/id_ed25519"
KNOWN = f"{CONF_DIR}/known_hosts"
PASS = f"{CONF_DIR}/password"
SEL = f"{CONF_DIR}/selection.json"
STATE = "/var/lib/bk/state.json"
CACHE = "/var/cache/bk"
STAGE = f"{CACHE}/stage"
LISTS = f"{CACHE}/lists"
LOCK = "/run/bk.lock"
PROGRESS = "/run/bk-progress.json"
MANUAL = "/run/bk-manual"  # 菜单里手动开始的后台备份
SEL_LOCK = "/run/bk-selection.lock"
BIN = "/usr/local/bin/bk"
UNIT = "/etc/systemd/system/bk.service"
TIMER = "/etc/systemd/system/bk.timer"
# 只保留最近 7 天（相对最新一次备份计算，备份长期失败时不会把旧备份清空）
KEEP = ["--keep-within", "7d"]
BIG = 500 * 1024 * 1024
WALK_LIMIT = 20000

LABELS = {
    "config": ("配置", True), "db": ("数据库", True), "data": ("数据", True),
    "refs": ("引用的文件", True), "state": ("状态与配置", True), "scripts": ("脚本", True),
    "logs": ("日志", False), "cache": ("缓存和临时文件", False), "backups": ("自带备份", False),
    "redownload": ("可重新下载的资源", False),
}
LOG_DIRS = {"log", "logs"}
CACHE_DIRS = {"cache", ".cache", "tmp", "temp"}
BACKUP_DIRS = {"backup", "backups"}
CONFIG_EXT = (".json", ".yml", ".yaml", ".conf", ".toml", ".ini", ".env", ".cfg", ".xml",
              ".properties", ".pem", ".key", ".crt")
SKIP_SUFFIX = ("-wal", "-shm", "-journal", ".lock", ".pid", ".sock")
SKIP_EXACT = {"/", "/etc", "/usr", "/usr/local", "/usr/local/bin", "/var", "/var/lib", "/var/log",
              "/opt", "/home", "/root", "/srv", "/tmp", "/bin", "/sbin", "/lib", "/boot", "/mnt",
              "/media", "/var/cache", "/var/tmp", "/etc/systemd", "/etc/systemd/system"}
SKIP_PREFIX = ("/usr/", "/run/", "/proc/", "/sys/", "/dev/", "/tmp/", "/var/tmp/", "/lib", "/bin/",
               "/sbin/", "/boot/", "/var/run/", "/var/lib/docker/", "/var/lib/containerd/",
               "/etc/ssl/", "/etc/ssh/", "/etc/alternatives/", "/var/cache/", "/var/lib/apt/",
               "/var/lib/dpkg/", "/etc/bk/", "/var/lib/bk/", "/var/lib/systemd/")
SKIP_UNITS = re.compile(r"^(systemd-|getty@|serial-getty@|user@|user-runtime-dir@|dbus|ssh|cron|"
                        r"rsyslog|networking|ifup@|apt-|unattended-upgrades|qemu-guest-agent|cloud-|"
                        r"containerd|docker|chrony|ntp|polkit|udisks|ModemManager|NetworkManager|"
                        r"wpa_supplicant|e2scrub|fstrim|man-db|logrotate|dpkg-db-backup|keyboard-setup|"
                        r"console-setup|kmod|haveged|irqbalance|multipathd|snapd|bk\.|nftables|"
                        r"iptables|netfilter-persistent|fail2ban|rc-local|grub|emergency|rescue|apparmor|auditd|ufw|"
                        r"firewalld|lvm2|mdmonitor|mdadm|smartd|smartmontools|sysstat|acpid|atd|anacron|"
                        r"rpcbind|nfs-|avahi|cups|bluetooth|open-iscsi|iscsid|tuned|rng-tools|hv-|vmtoolsd|"
                        r"open-vm-tools|google-|walinuxagent|oracle-cloud-agent|getty|plymouth|setvtrgb)")
DB_IMAGES = re.compile(r"(^|/)(mysql|mariadb|postgres|postgis|mongo|redis|valkey|influxdb|clickhouse|"
                       r"elasticsearch)(:|$|@)")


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


LAST_ERROR = ""


def die(msg, code=1):
    global LAST_ERROR
    LAST_ERROR = str(msg)
    error(msg)
    sys.exit(code)


def run(cmd, check=True, **kw):
    return subprocess.run(cmd, check=check, text=True, **kw)


def out(cmd):
    r = run(cmd, check=False, capture_output=True)
    return r.stdout if r.returncode == 0 else ""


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


def need_root():
    if os.geteuid() != 0:
        die("此操作需要 root 权限")


def conf():
    c = load(CONF, None)
    if not c:
        die("还没有安装，先运行 bk install")
    return c


def selection():
    s = load(SEL, {})
    s.setdefault("apps", {})
    s.setdefault("paths", [])
    s.setdefault("ignored", [])
    s.setdefault("acked", [])  # 确认保留、不再提醒的待处理项
    return s


def fmt_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def fmt_time(ts, c=None, with_date=True):
    z = ZoneInfo((c or conf()).get("tz", "UTC"))
    return dt.datetime.fromtimestamp(ts, z).strftime("%m-%d %H:%M" if with_date else "%H:%M")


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


def short_names(names, n=3):
    names = list(names)
    return "、".join(names[:n]) + (f" 等 {len(names)} 项" if len(names) > n else "")


def size_of(paths):
    paths = [p for p in paths if os.path.lexists(p)]
    if not paths:
        return 0
    r = run(["du", "-sbc", "--"] + paths, check=False, capture_output=True)
    try:
        return int(r.stdout.strip().splitlines()[-1].split()[0])
    except (IndexError, ValueError):
        return 0


def skipped(p):
    return p in SKIP_EXACT or p.startswith(SKIP_PREFIX)


def head(path, n=16):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def is_sqlite(path):
    return head(path) == b"SQLite format 3\x00"


def is_elf(path):
    return head(path, 4) == b"\x7fELF"


def is_text(path):
    b = head(path, 2048)
    return b"\x00" not in b


class Lock:
    """备份与恢复互斥；被占用时直接报错。"""
    def __enter__(self):
        self.f = open(LOCK, "w")
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.f.close()
            die("有其他备份或恢复正在执行，请稍后重试")

    def __exit__(self, *a):
        self.f.close()


class SelLock:
    """选择记录的读改写；时间很短，排队等待。"""
    def __enter__(self):
        self.f = open(SEL_LOCK, "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)

    def __exit__(self, *a):
        self.f.close()


class NoInterrupt:
    """替换数据期间暂缓 Ctrl+C、TERM 和 SSH 断开，结束后再处理。"""
    SIGS = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}

    def __enter__(self):
        signal.pthread_sigmask(signal.SIG_BLOCK, self.SIGS)

    def __exit__(self, *a):
        signal.pthread_sigmask(signal.SIG_UNBLOCK, self.SIGS)


# ---------- 总服务器连接 ----------

def ssh_opts(c):
    # IPQoS=none：有些线路会丢弃 ssh 默认带 QoS（DSCP）标记的数据包，表现为连接超时
    return ["-i", KEY, "-o", f"UserKnownHostsFile={KNOWN}", "-o", "StrictHostKeyChecking=yes",
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "IPQoS=none"]


def ssh_sftp_cmd(c):
    """restic 用的 ssh 命令：选项和 -s 必须放在目标地址之前。"""
    return ["ssh", "-p", str(c["port"])] + ssh_opts(c) + ["-o", "ServerAliveInterval=30", "-s",
                                                        f"bk-{c['name']}@{c['host']}", "sftp"]


def sftp(c, commands):
    cmd = ["sftp", "-q", "-b", "-", "-P", str(c["port"])] + ssh_opts(c) + [f"bk-{c['name']}@{c['host']}"]
    return run(cmd, check=False, input="\n".join(commands) + "\n", capture_output=True)


def restic_cmd(c, args):
    env = dict(os.environ, RESTIC_REPOSITORY=f"sftp:bk-{c['name']}@{c['host']}:/repo",
               RESTIC_PASSWORD_FILE=PASS, RESTIC_CACHE_DIR=f"{CACHE}/restic", RESTIC_PROGRESS_FPS="0.5")
    opts = ["-o", "sftp.command=" + shlex.join(ssh_sftp_cmd(c))]
    return ["restic"] + opts + args, env


def restic(c, args, **kw):
    cmd, env = restic_cmd(c, args)
    return run(cmd, env=env, **kw)


def progress_text(p):
    text = f"{p['label']} {p['percent']:.0%}"
    if p.get("total"):
        text += f"（{fmt_size(p['done'])} / {fmt_size(p['total'])}）"
    eta = p.get("eta")
    if eta:
        text += f"，预计还需 {eta // 60} 分 {eta % 60} 秒" if eta >= 60 else f"，预计还需 {eta} 秒"
    return text


def restic_stream(c, args, label):
    """运行 restic --json：终端上实时刷新进度，同时写进度文件供菜单查看。返回 (退出码, 汇总, 错误输出)。"""
    cmd, env = restic_cmd(c, args + ["--json"])
    tty = sys.stdout.isatty()
    summary, last, start = {}, 0.0, int(time.time())
    with tempfile.TemporaryFile("w+") as err:
        p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=err, text=True)
        try:
            for line in p.stdout:
                try:
                    j = json.loads(line)
                except json.JSONDecodeError:
                    continue
                kind = j.get("message_type")
                if kind == "summary":
                    summary = j
                elif kind == "status" and time.time() - last >= 2:
                    last = time.time()
                    info = {"label": label, "start": start, "percent": j.get("percent_done", 0) or 0,
                            "done": j.get("bytes_done", j.get("bytes_restored", 0)) or 0,
                            "total": j.get("total_bytes", 0) or 0, "eta": j.get("seconds_remaining")}
                    save(PROGRESS, info, mode=0o644)
                    if tty:
                        print("\r\033[K" + progress_text(info), end="", flush=True)
            rc = p.wait()
        finally:
            if p.poll() is None:
                p.kill()
            if tty and last:
                print("\r\033[K", end="", flush=True)
            if os.path.exists(PROGRESS):
                os.remove(PROGRESS)
        err.seek(0)
        return rc, summary, err.read()


def restic_restore(c, args):
    rc, _, err = restic_stream(c, args, "正在取回")
    if rc != 0:
        die(friendly(err, "restic 恢复失败"))


FRIENDLY = [
    (r"Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED",
     "总服务器的指纹变了（可能重装过）。确认无误后重新运行 bk install 更新指纹"),
    (r"Permission denied \(publickey\)",
     "总服务器拒绝了本机密钥：还没有接入，或这个名称已被另一台机器接替（这台机器不再使用时运行 bk uninstall）"),
    (r"Connection refused|Connection timed out|No route to host|Could not resolve hostname|"
     r"Network is unreachable|ssh: connect to host",
     "连不上总服务器，检查网络、地址和端口"),
    (r"wrong password|no key found", "恢复密码不对"),
    (r"no space left on device", "磁盘空间不足"),
    (r"repository is already locked", "仓库正被其他操作占用，稍后重试"),
    (r"unable to open config file|Is there a repository at the following location",
     "总服务器上没有本机的备份仓库，在菜单里选“连接总服务器”"),
]


def friendly(err, fallback):
    """把 restic / ssh 的常见报错换成中文说明，附上匹配到的原文便于排查。"""
    lines = [x.strip() for x in (err or "").strip().splitlines() if x.strip()]
    for pattern, text in FRIENDLY:
        hit = next((x for x in lines if re.search(pattern, x, re.I)), "")
        if hit:
            return f"{text}（{hit[:160]}）"
    return lines[-1][:160] if lines else fallback


def restic_ok(c, args):
    r = restic(c, args, check=False, capture_output=True)
    if r.returncode != 0:
        die(friendly(r.stderr, "restic 失败"))
    return r.stdout


# ---------- 发现应用 ----------

class App:
    def __init__(self, aid, kind, where):
        self.id, self.kind, self.where = aid, kind, where
        self.items = {}      # key -> dict(label, paths, default, tables?, requires?, unsupported?)
        self.assigned = set()
        self.programs = []
        self.control = {}

    def add(self, key, path, label=None, default=None):
        if path in self.assigned:
            return
        self.assigned.add(path)
        base = key.split(":")[0]
        lab, dflt = LABELS.get(base, (key, True))
        it = self.items.setdefault(key, {"label": label or lab, "paths": [],
                                         "default": dflt if default is None else default})
        it["paths"].append(path)

    def classify(self, root):
        """把目录的直接子项按用途归类。"""
        try:
            entries = sorted(os.scandir(root), key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            p, name = e.path, e.name.lower()
            if p in self.assigned or name.endswith(SKIP_SUFFIX):
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if name in LOG_DIRS:
                        self.add("logs", p)
                    elif name in CACHE_DIRS:
                        self.add("cache", p)
                    elif name in BACKUP_DIRS:
                        self.add("backups", p)
                    else:
                        self.add("data", p)
                elif e.is_file(follow_symlinks=False):
                    if is_sqlite(p):
                        self.add("db", p)
                    elif is_elf(p):
                        self.programs.append(p)
                    elif name.endswith(".log") or re.search(r"\.log\.\d+(\.gz)?$", name):
                        self.add("logs", p)
                    elif name.endswith(CONFIG_EXT) or name in (".env", "env"):
                        self.add("config", p)
                    else:
                        self.add("data", p)
                elif e.is_symlink():
                    self.add("data", p)
            except OSError:
                continue

    def looks_like_app_dir(self, root):
        try:
            for e in os.scandir(root):
                if e.is_file(follow_symlinks=False) and (
                        e.name.lower().endswith(CONFIG_EXT) or is_sqlite(e.path)):
                    return True
        except OSError:
            pass
        return False

    def scan_refs(self):
        """在配置文件里找写到的其他路径（证书、日志等）。"""
        files = []
        for key in ("config", "state"):
            for p in self.items.get(key, {}).get("paths", []):
                if os.path.isfile(p):
                    files.append(p)
                elif os.path.isdir(p):
                    for dirpath, _, names in os.walk(p):
                        files += [os.path.join(dirpath, n) for n in names]
                        if len(files) > 200:
                            break
        found = []
        for f in files[:200]:
            try:
                if os.path.getsize(f) > 512 * 1024 or not is_text(f):
                    continue
                with open(f, errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            for m in re.finditer(r"(?<![\w/.])(/(?:etc|home|opt|srv|root|var|data|mnt)/[^\s\"'`;,)}{<>]+)", text):
                found.append(m.group(1).rstrip("."))
        for p in found:
            rp = os.path.realpath(p)
            if not os.path.exists(rp) or skipped(rp) or self.covered(rp) or self.in_program(rp):
                continue
            if rp.startswith("/var/log/") or rp.endswith(".log"):
                self.add("logs", rp)
            elif os.path.isfile(rp) and not is_elf(rp):
                self.add("refs", rp)
            elif os.path.isfile(rp):
                self.programs.append(rp)

    def in_program(self, p):
        return any(p == q or p.startswith(q.rstrip("/") + "/") for q in self.programs)

    def covered(self, p):
        for q in self.assigned:
            if p == q or p.startswith(q.rstrip("/") + "/"):
                return True
        return False

    def to_dict(self):
        return {"id": self.id, "kind": self.kind, "where": self.where, "control": self.control,
                "programs": sorted(set(self.programs)),
                "items": [dict(key=k, **v) for k, v in self.items.items() if v["paths"] or v.get("tables")]}


def discover_docker():
    apps = {}
    if not shutil.which("docker"):
        return apps
    ids = out(["docker", "ps", "-aq"]).split()
    if not ids:
        return apps
    try:
        info = json.loads(out(["docker", "inspect"] + ids) or "[]")
    except json.JSONDecodeError:
        return apps
    for ct in info:
        labels = ct.get("Config", {}).get("Labels") or {}
        name = ct["Name"].lstrip("/")
        project = labels.get("com.docker.compose.project")
        aid = project or name
        app = apps.get(aid)
        if not app:
            app = apps[aid] = App(aid, "docker", "")
            app.control = {"type": "docker", "containers": [], "images": []}
            if project:
                files = [f for f in labels.get("com.docker.compose.project.config_files", "").split(",") if f]
                workdir = labels.get("com.docker.compose.project.working_dir", "")
                app.control["compose"] = {"project": project, "files": files, "workdir": workdir}
                app.where = workdir
                for f in files + ([os.path.join(workdir, ".env")] if workdir else []):
                    if os.path.isfile(f):
                        app.add("config", os.path.realpath(f))
        app.control["containers"].append(name)
        image = ct.get("Config", {}).get("Image", "")
        img_info = json.loads(out(["docker", "image", "inspect", ct.get("Image", "")]) or "[{}]")[0]
        app.control["images"].append({"name": image, "id": ct.get("Image", ""),
                                      "digests": img_info.get("RepoDigests") or []})
        unsupported = bool(DB_IMAGES.search(image))
        for m in ct.get("Mounts") or []:
            src = m.get("Source", "")
            if not src or m.get("Type") not in ("bind", "volume"):
                continue
            src = os.path.realpath(src)
            if m.get("Type") == "bind" and (skipped(src) or src.endswith((".sock", "localtime", "timezone"))):
                continue
            if not app.where:
                app.where = src
            if unsupported:
                app.items.setdefault("unsupported", {"label": "数据库目录（暂不支持，需要导出工具）",
                                                     "paths": [], "default": False, "unsupported": True})
                app.items["unsupported"]["paths"].append(src)
                app.assigned.add(src)
            elif os.path.isfile(src):
                app.add("config", src)
            elif m.get("Type") == "volume" or app.looks_like_app_dir(src):
                app.classify(src)
            else:
                app.add(f"files:{src}", src, label=f"文件 {src}", default=False)
    return apps


def unit_props(units):
    props = ["Id", "FragmentPath", "DropInPaths", "ExecStart", "WorkingDirectory", "EnvironmentFiles",
             "StateDirectory", "ConfigurationDirectory", "ActiveState", "UnitFileState"]
    text = out(["systemctl", "show", "--no-pager", "-p", ",".join(props)] + units)
    res, cur = [], {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur:
                res.append(cur)
            cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    return res


def exec_paths(value):
    paths = []
    for m in re.finditer(r"argv\[\]=([^;]*)", value):
        for tok in m.group(1).split():
            tok = tok.split("=", 1)[1] if tok.startswith("-") and "=" in tok else tok
            if tok.startswith("/"):
                paths.append(tok)
    return paths


def package_priority(path):
    pkg = out(["dpkg", "-S", path]).split(":")[0].strip()
    if not pkg:
        alt = path.replace("/usr/lib/", "/lib/", 1) if path.startswith("/usr/lib/") else ""
        pkg = out(["dpkg", "-S", alt]).split(":")[0].strip() if alt else ""
    return out(["dpkg-query", "-W", "-f", "${Priority}", pkg]).strip() if pkg else ""


def unit_app_id(unit):
    base = unit[:-8] if unit.endswith(".service") else unit
    base = base.split("@")[0]
    if base.startswith("node-manager-") and base != "node-manager-hub":
        return "nodehelm-node"
    if base == "node-manager-hub":
        return "nodehelm-hub"
    if base.startswith("1panel"):
        return "1panel"
    return base


def discover_systemd():
    names = set()
    for line in out(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend",
                     "--plain"]).splitlines():
        if line.split():
            names.add(line.split()[0])
    for line in out(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"
                     ]).splitlines():
        if line.split():
            names.add(line.split()[0])
    names = sorted(n for n in names if not SKIP_UNITS.match(n) and not n.endswith("@.service"))
    if not names:
        return {}
    apps = {}
    for u in unit_props(names):
        frag = u.get("FragmentPath", "")
        if not frag:
            continue
        if not frag.startswith("/etc/") and package_priority(frag) in ("required", "important", "standard"):
            continue
        aid = unit_app_id(u["Id"])
        app = apps.get(aid)
        if not app:
            app = apps[aid] = App(aid, "systemd", "")
            app.control = {"type": "systemd", "units": []}
        app.control["units"].append(u["Id"])
        known = KNOWN_APPS.get(aid)
        if known:
            continue  # 由专门规则处理
        if frag.startswith("/etc/"):
            app.add("config", frag)
        for d in u.get("DropInPaths", "").split():
            if d.startswith("/etc/"):
                app.add("config", d)
        cands = exec_paths(u.get("ExecStart", ""))
        for ef in u.get("EnvironmentFiles", "").split(" ("):
            ef = ef.strip().split(" ")[0]
            if ef.startswith("/"):
                cands.append(ef)
        wd = u.get("WorkingDirectory", "")
        if wd.startswith("/"):
            cands.append(wd)
        cands += [f"/var/lib/{d}" for d in u.get("StateDirectory", "").split()]
        cands += [f"/etc/{d}" for d in u.get("ConfigurationDirectory", "").split()]
        etc_dir = f"/etc/{aid}"
        if os.path.isdir(etc_dir):
            app.add("config", etc_dir)
        for p in cands:
            rp = os.path.realpath(p)
            if not os.path.exists(rp) or skipped(rp) or app.covered(rp):
                continue
            if os.path.isdir(rp):
                if rp.startswith("/etc/"):
                    app.add("config", rp)
                else:
                    app.classify(rp)
                    app.where = app.where or rp
            elif is_elf(rp):
                app.programs.append(rp)
                parent = os.path.dirname(rp)
                if parent.startswith(("/opt/", "/srv/")) and not skipped(parent):
                    app.classify(parent)
                    app.where = app.where or parent
            elif is_text(rp):
                app.add("config", rp)
                app.where = app.where or os.path.dirname(rp)
    for aid, app in apps.items():
        if aid in KNOWN_APPS:
            KNOWN_APPS[aid](app)
        app.scan_refs()
    return apps


# ---------- 已知应用 ----------

def known_nodehelm_hub(app):
    u = unit_props(["node-manager-hub.service"])[0]
    args = re.search(r"argv\[\]=([^;]*)", u.get("ExecStart", ""))
    argv = args.group(1).split() if args else []
    db, listen = None, None
    for i, a in enumerate(argv):
        if a == "--db" and i + 1 < len(argv):
            db = argv[i + 1]
        if a == "--listen" and i + 1 < len(argv):
            listen = argv[i + 1]
    db = os.path.realpath(db or "/var/lib/node-manager-hub/hub.db")
    d = os.path.dirname(db)
    app.where = d
    if u.get("FragmentPath", "").startswith("/etc/"):
        app.add("config", u["FragmentPath"], label="服务配置和主题")
    for x in u.get("DropInPaths", "").split():
        app.add("config", x)
    app.add("config", os.path.join(d, "themes"))
    app.add("db", db, label="核心数据：设置、节点、规则、密钥")
    if os.path.exists(f"{db}.management.key"):
        app.add("db", f"{db}.management.key")
    app.items["db:history"] = {"label": "监控历史：CPU/内存/流量曲线、延迟记录", "paths": [], "default": False,
                               "requires": "db", "tables": {db: ["metric", "metric_hour", "ping_record",
                                                                 "ping_hour", "link_record"]}}
    app.items["db:ops"] = {"label": "操作记录：服务管理操作历史", "paths": [], "default": False,
                           "requires": "db", "tables": {db: ["managed_operation"]}}
    app.classify(d)
    app.programs.append("/opt/node-manager-hub")
    if listen:
        app.control["check"] = f"http://{listen}/"


def known_nodehelm_node(app):
    for u in unit_props(app.control["units"]):
        if u.get("FragmentPath", "").startswith("/etc/"):
            app.add("config", u["FragmentPath"], label="服务配置")
    d = "/var/lib/node-manager"
    app.where = d
    if os.path.isdir(d):
        for e in sorted(os.scandir(d), key=lambda e: e.name):
            if e.name.endswith(SKIP_SUFFIX):
                continue
            if e.name == "component-backups":
                app.add("backups", e.path, label="组件更新前的备份")
            else:
                app.add("state", e.path)
    app.programs.append("/opt/node-manager")


def known_1panel(app):
    base = "/opt"
    try:
        with open("/usr/local/bin/1pctl") as f:
            m = re.search(r'^BASE_DIR=["\']?([^"\'\n]+)', f.read(), re.M)
            if m:
                base = m.group(1)
    except OSError:
        pass
    root = os.path.join(base, "1panel")
    app.where = root
    for u in unit_props(app.control["units"]):
        if u.get("FragmentPath", "").startswith("/etc/"):
            app.add("config", u["FragmentPath"], label="面板设置和应用配置")
    if os.path.exists("/usr/local/bin/1pctl"):
        app.add("config", "/usr/local/bin/1pctl")
    for sub in ("apps", "docker", "firewall", "runtime", "mcp"):
        p = os.path.join(root, sub)
        if os.path.exists(p):
            app.add("config", p)
    dbdir = os.path.join(root, "db")
    app.assigned.add(dbdir)
    groups = {"monitor": ("db:monitor", "监控记录"), "gpu_monitor": ("db:monitor", "监控记录"),
              "task": ("db:task", "任务记录")}
    if os.path.isdir(dbdir):
        for e in sorted(os.scandir(dbdir), key=lambda e: e.name):
            if not e.name.endswith(".db"):
                continue
            key, label = groups.get(e.name[:-3], ("db", "面板数据库"))
            app.add(key, e.path, label=label, default=key == "db")
    for sub, key in (("backup", "backups"), ("log", "logs"), ("tmp", "cache"), ("geo", "redownload"),
                     ("resource", "redownload")):
        p = os.path.join(root, sub)
        if os.path.exists(p):
            app.add(key, p)
    app.classify(root)


def known_caddy(app):
    app.add("config", "/etc/caddy")
    for u in unit_props(app.control["units"]):
        for x in u.get("DropInPaths", "").split():
            if x.startswith("/etc/"):
                app.add("config", x)
    auto = "/var/lib/caddy/.local/share/caddy"
    if os.path.isdir(auto):
        app.add("auto", auto, label="自动申请的证书（可重新申请）", default=False)
    app.where = "/etc/caddy"


KNOWN_APPS = {"nodehelm-hub": known_nodehelm_hub, "nodehelm-node": known_nodehelm_node,
              "1panel": known_1panel, "caddy": known_caddy}


def discover_cron():
    lines = out(["crontab", "-l"]).splitlines()
    for f in sorted(os.listdir("/etc/cron.d")) if os.path.isdir("/etc/cron.d") else []:
        p = f"/etc/cron.d/{f}"
        if f.startswith(".") or f in ("bk-server",) or package_priority(p):
            continue
        try:
            with open(p) as fh:
                lines += fh.read().splitlines()
        except OSError:
            pass
    app = App("cron", "cron", "定时任务")
    app.control = {"type": "none"}
    for line in lines:
        if line.strip().startswith("#") or not line.strip():
            continue
        for m in re.finditer(r"(?<![\w.])(/[^\s;|&>\"']+)", line):
            rp = os.path.realpath(m.group(1))
            if not os.path.isfile(rp) or skipped(rp) or rp == BIN:
                continue
            if "/.acme.sh/" in rp:
                acme = rp.split("/.acme.sh/")[0] + "/.acme.sh"
                if acme not in app.assigned:
                    app.add("acme", acme, label=f"acme.sh 证书和账号 {acme}", default=True)
            elif not app.covered(rp):
                app.add("scripts", rp)
    return {"cron": app} if app.items else {}


def discover():
    apps = {}
    apps.update(discover_systemd())
    for aid, app in discover_docker().items():
        apps[aid if aid not in apps else f"{aid}-docker"] = app
    apps.update(discover_cron())
    res = {k: v.to_dict() for k, v in apps.items()}
    return {k: v for k, v in res.items() if v["items"]}


def custom_app(paths):
    return {"id": "paths", "kind": "custom", "where": "", "control": {"type": "none"}, "programs": [],
            "items": [{"key": f"path:{p}", "label": p, "paths": [p], "default": True} for p in paths]}


# ---------- 选择 ----------

def short_paths(paths):
    names = [os.path.basename(p.rstrip("/")) or p for p in paths]
    if len(names) > 3:
        return "、".join(names[:2]) + f" 等 {len(names)} 项"
    return "、".join(names)


def item_name(it):
    """勾选列表里的简短名称：去掉说明和路径，如“核心数据：设置、节点…”显示为“核心数据”。"""
    name = re.split(r"[：（(]", it["label"], maxsplit=1)[0]
    return re.sub(r"\s*/\S*", "", name).strip() or "路径"


def item_path(it, w=46):
    paths = it["paths"] or list(it.get("tables") or {})  # 数据库中的部分内容显示所在的数据库
    if not paths:
        return ""
    more = f" 等 {len(paths)} 个" if len(paths) > 1 else ""
    return clip(paths[0], w - width(more)) + more


def checklist(app, chosen, interactive):
    items = app["items"]
    sizes = {it["key"]: size_of(it["paths"]) for it in items}
    if not chosen:
        chosen = {it["key"] for it in items if it["default"] and not it.get("unsupported")
                  and not (it["key"].startswith("data") and sizes[it["key"]] > BIG)}
    selectable = [it for it in items if not it.get("unsupported")]
    nw = max(width(item_name(it)) for it in items) + 2
    pw = min(max(width(item_path(it)) for it in items), 46) + 2
    while True:
        heading(app["id"])
        rule()
        for i, it in enumerate(selectable, 1):
            mark = "x" if it["key"] in chosen else " "
            size = fmt_size(sizes[it["key"]]) if it["paths"] else ""
            option(i, f"[{mark}] {pad(item_name(it), nw)}{pad(item_path(it, pw - 2), pw)}{size}".rstrip())
        for it in items:
            if it.get("unsupported"):
                print(f"      [-] {pad(item_name(it), nw)}{pad(item_path(it, pw - 2), pw)}暂不支持")
        rule()
        total = sum(sizes[k] for k in chosen if k in sizes)
        print(f"已选 {len(chosen)} 项 · {fmt_size(total)}")
        if not interactive:
            break
        ans = ask("输入编号切换，回车保存，0 取消：")
        if ans is None or ans == "0":
            return None, 0
        if not ans:
            break
        for tok in re.split(r"[\s,，]+", ans):
            if tok.isdigit() and 1 <= int(tok) <= len(selectable):
                it = selectable[int(tok) - 1]
                if it["key"] in chosen:
                    chosen.discard(it["key"])
                    chosen -= {x["key"] for x in items if x.get("requires") == it["key"]}
                else:
                    chosen.add(it["key"])
                    if it.get("requires"):
                        chosen.add(it["requires"])
    return chosen, sum(sizes[k] for k in chosen if k in sizes)


def cmd_scan(a):
    need_root()
    conf()
    apps = discover()
    sel = selection()
    groups = {"已备份": [], "未备份": [], "已忽略": []}
    for aid, app in sorted(apps.items()):
        g = "已备份" if aid in sel["apps"] else "已忽略" if aid in sel["ignored"] else "未备份"
        kind = {"docker": "Docker", "systemd": "系统服务", "cron": "定时任务"}.get(app["kind"], app["kind"])
        groups[g].append(f"    {aid:<16}{kind:<8}{app['where']}")
    for aid in sel["apps"]:
        if aid not in apps:
            groups["已备份"].append(f"    {aid:<16}（本机已找不到）")
    if sel["paths"]:
        groups["已备份"].append(f"    {'paths':<16}{'路径':<8}{len(sel['paths'])} 个")
    for g, rows in groups.items():
        if rows:
            print(f"  {g}")
            print("\n".join(rows))
    mark_seen(apps)
    refresh_pending(apps)
    print("\n加入备份：bk add <名称>")


def cmd_add(a):
    need_root()
    conf()
    sel = selection()
    if a.target.startswith("/"):
        p = os.path.realpath(a.target)
        if not os.path.exists(p):
            die(f"{p} 不存在")
        with SelLock():
            sel = selection()
            if p not in sel["paths"]:
                sel["paths"].append(p)
                save(SEL, sel)
        success(f"已加入 {p}（{fmt_size(size_of([p]))}）")
        return
    apps = getattr(a, "apps", None) or discover()
    app = apps.get(a.target)
    if not app:
        die(f"没有找到服务 {a.target}，运行 bk scan 查看")
    prev = set(sel["apps"].get(a.target, {}).get("keys", []))
    chosen, total = checklist(app, set(prev), sys.stdin.isatty() and not a.yes)
    if chosen is None:
        return
    if not chosen:
        if prev and confirm(f"全部取消即不再备份 {a.target}，继续？"):
            return cmd_remove(argparse.Namespace(target=a.target))
        if not prev and sys.stdin.isatty() and not a.yes and confirm(f"不备份 {a.target}，以后也不再提醒？"):
            return cmd_ignore(argparse.Namespace(target=a.target))
        die("没有勾选任何内容，未加入")
    with SelLock():
        sel = selection()
        sel["apps"][a.target] = {"keys": sorted(chosen), "app": app}
        if a.target in sel["ignored"]:
            sel["ignored"].remove(a.target)
        save(SEL, sel)
    labels = [item_name(it) for it in app["items"] if it["key"] in chosen]
    success(f"已{'更新' if prev else '加入'} {a.target}：{'、'.join(labels)}，约 {fmt_size(total)}")


def cmd_remove(a):
    need_root()
    with SelLock():
        sel = selection()
        if a.target.startswith("/"):
            p = os.path.realpath(a.target)
            if p not in sel["paths"]:
                die(f"{p} 不在备份里")
            sel["paths"].remove(p)
        elif a.target in sel["apps"]:
            del sel["apps"][a.target]
        else:
            die(f"{a.target} 不在备份里")
        save(SEL, sel)
    success(f"已不再备份 {a.target}，历史备份保留")


def cmd_ignore(a):
    need_root()
    with SelLock():
        sel = selection()
        if a.target not in sel["ignored"]:
            sel["ignored"].append(a.target)
        save(SEL, sel)
    success(f"已忽略 {a.target}，不再提醒")


PENDING_COUNTS = {"missing": "个服务找不到", "path": "个路径不存在"}


def problems(sel, apps, seen):
    """需要用户知道的事：未选择内容、新服务（没在菜单里看过的）、本机找不到的服务、不存在的路径。"""
    items = {}
    if not sel["apps"] and not sel["paths"]:
        items["empty"] = {"key": "empty", "type": "empty", "name": "", "detail": ""}
    for aid in sorted(apps):
        if aid not in sel["apps"] and aid not in sel["ignored"] and aid not in seen:
            items[f"new:{aid}"] = {"key": f"new:{aid}", "type": "new", "name": aid, "detail": apps[aid]["where"]}
    for aid, entry in sorted(sel["apps"].items()):
        if aid not in apps:
            items[f"missing:{aid}"] = {"key": f"missing:{aid}", "type": "missing", "name": aid, "detail": ""}
            continue
        for it in apps[aid]["items"]:
            if it["key"] in entry["keys"] and not it.get("unsupported"):
                for p in it["paths"]:
                    if not os.path.lexists(p):
                        items.setdefault(f"path:{p}", {"key": f"path:{p}", "type": "path", "name": p, "detail": aid})
    for p in sel["paths"]:
        if not os.path.lexists(p):
            items[f"path:{p}"] = {"key": f"path:{p}", "type": "path", "name": p, "detail": ""}
    return list(items.values())


def refresh_pending(apps):
    """重新计算待处理项并存入状态；问题消失后清掉对应的“保留”记录。"""
    seen = set(load(STATE, {}).get("seen", []))
    with SelLock():
        sel = selection()
        raw = problems(sel, apps, seen)
        acked = [k for k in sel["acked"] if k in {x["key"] for x in raw}]
        if acked != sel["acked"]:
            sel["acked"] = acked
            save(SEL, sel)
    items = [x for x in raw if x["key"] not in acked]
    st = load(STATE, {})
    st["pending"] = items
    save(STATE, st)
    return items


def mark_seen(apps):
    """在列表里给用户看过的服务不算新服务，之后不再提醒。"""
    st = load(STATE, {})
    seen = set(st.pop("notified", [])) | set(st.get("seen", [])) | set(apps)  # notified 为旧版字段
    st["seen"] = sorted(seen)
    save(STATE, st)


def live_pending():
    """菜单标题用：上次计算的、仍然有效的问题（找不到的服务和路径），不重新扫描。"""
    sel = selection()

    def valid(x):
        if x["key"] in sel["acked"]:
            return False
        if x["type"] == "missing":
            return x["name"] in sel["apps"]
        if x["type"] == "path":
            return x["detail"] in sel["apps"] if x["detail"] else x["name"] in sel["paths"]
        return False  # 未备份的新服务不算问题
    return [x for x in load(STATE, {}).get("pending", []) if valid(x)]


def pending_summary(items):
    counts = {}
    for x in items:
        if x["type"] in PENDING_COUNTS:
            counts[x["type"]] = counts.get(x["type"], 0) + 1
    return "、".join(f"{n} {PENDING_COUNTS[t]}" for t, n in counts.items())


def ack(key):
    with SelLock():
        sel = selection()
        if key not in sel["acked"]:
            sel["acked"].append(key)
            save(SEL, sel)


# ---------- 备份 ----------

def build_plan(sel, apps):
    """根据选择和当前发现结果，得出要备份的路径、排除项和数据库副本。"""
    plan = {"include": [], "exclude": set(), "dbs": {}, "warnings": [], "apps": {}}
    drop = {}  # 数据库 -> 要从副本中清空的表（只对确实备份的数据库生效）
    for aid, entry in sel["apps"].items():
        app = apps.get(aid)
        if not app:
            app = entry["app"]  # 本机已找不到：按上次记录的路径备份，作为待处理项提醒
        else:
            entry["app"] = app
        keys = set(entry["keys"])
        for it in app["items"]:
            if it.get("unsupported"):
                continue
            if it["key"] in keys:
                plan["include"] += [p for p in it["paths"] if os.path.lexists(p)]
            else:
                plan["exclude"].update(it["paths"])
                for db, tables in (it.get("tables") or {}).items():
                    drop.setdefault(db, set()).update(tables)
        plan["apps"][aid] = {"app": app, "keys": sorted(keys)}
    plan["include"] += [p for p in sel["paths"] if os.path.lexists(p)]
    if sel["paths"]:
        plan["apps"]["paths"] = {"app": custom_app(sel["paths"]), "keys": [f"path:{p}" for p in sel["paths"]]}
    # 找出所选路径里的 SQLite 数据库：导出一致副本，原文件排除
    files_keys = set()
    for aid, x in plan["apps"].items():
        for it in x["app"]["items"]:
            if it["key"].startswith(("files:", "path:")) and it["key"] in x["keys"]:
                files_keys.update(it["paths"])
    for p in plan["include"]:
        if p in files_keys:
            continue
        if os.path.isfile(p) and is_sqlite(p):
            plan["dbs"].setdefault(p, set())
        elif os.path.isdir(p):
            n = 0
            for dirpath, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if os.path.join(dirpath, d) not in plan["exclude"]]
                for name in names:
                    n += 1
                    fp = os.path.join(dirpath, name)
                    if fp not in plan["exclude"] and not os.path.islink(fp) and is_sqlite(fp):
                        plan["dbs"].setdefault(fp, set())
                if n > WALK_LIMIT:
                    break
    plan["include"] = sorted(set(plan["include"]))
    for db, tables in drop.items():
        if db in plan["dbs"]:
            plan["dbs"][db].update(tables)
    # 其他应用明确要备份的路径，不能被这里没勾选的上级目录排除掉
    plan["exclude"] = {x for x in plan["exclude"]
                       if not any(i == x or i.startswith(x.rstrip("/") + "/") for i in plan["include"])}
    for db in plan["dbs"]:
        plan["exclude"].update({db, f"{db}-wal", f"{db}-shm", f"{db}-journal"})
    return plan


def dump_db(src, dest, drop):
    import sqlite3
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    st = os.stat(src)

    def copy_from(path, uri):
        s = sqlite3.connect(path, uri=uri, timeout=60)
        d = sqlite3.connect(dest)
        try:
            s.backup(d)
        finally:
            s.close()
            d.close()

    try:
        copy_from(f"file:{urllib.parse.quote(src)}?mode=ro", True)
    except sqlite3.Error:
        # 只读打开失败（如缺少 -shm）时，复制后再导出
        if os.path.exists(dest):
            os.remove(dest)
        tmp = tempfile.mkdtemp(dir=CACHE)
        try:
            for suf in ("", "-wal"):
                if os.path.exists(src + suf):
                    shutil.copy2(src + suf, os.path.join(tmp, "db" + suf))
            copy_from(os.path.join(tmp, "db"), False)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if drop:
        d = sqlite3.connect(dest)
        have = {r[0] for r in d.execute("select name from sqlite_master where type='table'")}
        for t in sorted(drop & have):
            d.execute(f'DELETE FROM "{t}"')
        d.commit()
        d.execute("VACUUM")
        d.close()
    os.chown(dest, st.st_uid, st.st_gid)
    os.chmod(dest, stat.S_IMODE(st.st_mode))


def stage_db(p):
    return os.path.join(STAGE, "db", p.lstrip("/"))


def restic_pattern(p):
    return re.sub(r"([\\*?\[])", r"\\\1", p)


def send_receipt(c, r):
    os.makedirs(CACHE, exist_ok=True)
    local = os.path.join(CACHE, "receipt.json")
    save(local, r)
    name = f"receipt-{r['start']}-{secrets.token_hex(3)}.json"
    res = sftp(c, [f"put {local} /status/{name}"])
    os.remove(local)
    return res.returncode == 0


def send_info(c):
    """把备份时间和显示名称立即告诉总服务器，不产生通知。"""
    r = {"status": "info", "start": int(time.time()), "name": c["name"],
         "label": c.get("label", c["name"]), "time": c["time"]}
    if os.path.exists(PASS) and not send_receipt(c, r):
        warn("暂时无法通知总服务器，下次备份时同步")


def cmd_run(a):
    need_root()
    c = conf()
    if not a.auto and os.path.exists(PASS):
        ensure_timer(c)
    with Lock():
        start = int(time.time())
        r = {"name": c["name"], "label": c.get("label", c["name"]), "start": start, "time": c["time"], "version": VERSION, "warnings": []}
        manual = not a.auto
        if os.path.exists(MANUAL):
            manual = True
            os.remove(MANUAL)
        try:
            sel = selection()
            apps = discover()
            if not a.dry:
                # 每次回执带上全部待处理项，由总服务器比对，只通知新出现的
                r["problems"] = refresh_pending(apps)[:100]
                r["apps"], r["paths"] = sorted(sel["apps"]), len(sel["paths"])
            if not sel["apps"] and not sel["paths"]:
                if a.dry or not a.auto:
                    die("还没有选择备份内容，先运行 bk scan 和 bk add")
                r.update(status="empty", end=int(time.time()))
            else:
                plan = build_plan(sel, apps)
                if a.dry:
                    show_plan(plan)
                    return dry_run(c, plan)
                res = backup(c, plan, sel, manual)
                res["warnings"] = plan["warnings"] + res["warnings"]
                r.update(res)
                with SelLock():  # 只更新应用记录，保留备份期间的其他修改
                    fresh = selection()
                    for aid, entry in sel["apps"].items():
                        if aid in fresh["apps"]:
                            fresh["apps"][aid]["app"] = entry["app"]
                    save(SEL, fresh)
        except SystemExit:
            if a.auto:
                r.update(status="fail", error=LAST_ERROR or "脚本退出", end=int(time.time()))
            else:
                raise
        except Exception as e:  # noqa: BLE001 失败也要发回执
            r.update(status="fail", error=str(e).strip().splitlines()[-1][:300] if str(e).strip() else type(e).__name__,
                     end=int(time.time()))
        finally:
            shutil.rmtree(STAGE, ignore_errors=True)
            shutil.rmtree(LISTS, ignore_errors=True)
        if not a.auto:
            if r["status"] == "ok":
                success(f"备份完成，用时 {r['end'] - start} 秒，新增 {fmt_size(r.get('added'))}")
            for w in r["warnings"]:
                warn(w)
        sent = send_receipt(c, r)
        st = load(STATE, {})
        st["last"] = {k: v for k, v in r.items() if k not in ("problems", "apps")}
        save(STATE, st)
        if not sent:
            warn("回执上传失败，总服务器会按未收到备份提醒")
        if r["status"] == "fail":
            die(r["error"])


def prepare_stage(plan, sel):
    shutil.rmtree(STAGE, ignore_errors=True)
    os.makedirs(f"{STAGE}/meta", mode=0o700)
    for db, drop in plan["dbs"].items():
        dump_db(db, stage_db(db), drop)
    # 记下用户和组的名称：换机器恢复时数字 ID 可能不同，按名称换算
    meta = {"version": VERSION, "time": int(time.time()), "apps": {},
            "owners": {"users": {str(u.pw_uid): u.pw_name for u in pwd.getpwall()},
                       "groups": {str(g.gr_gid): g.gr_name for g in grp.getgrall()}}}
    for aid, x in plan["apps"].items():
        meta["apps"][aid] = {"app": x["app"], "keys": x["keys"],
                             "dbs": [d for d in plan["dbs"] if any(
                                 d == p or d.startswith(p.rstrip("/") + "/")
                                 for it in x["app"]["items"] if it["key"] in x["keys"] for p in it["paths"])]}
        if x["app"]["kind"] == "docker":
            for ct in x["app"]["control"].get("containers", []):
                with open(f"{STAGE}/meta/docker-{ct}.json", "w") as f:
                    f.write(out(["docker", "inspect", ct]))
        if x["app"]["kind"] == "cron":
            with open(f"{STAGE}/meta/crontab.txt", "w") as f:
                f.write(out(["crontab", "-l"]))
    save(f"{STAGE}/meta/selection.json", meta)


def write_lists(plan):
    os.makedirs(LISTS, mode=0o700, exist_ok=True)
    inc, exc = f"{LISTS}/include.txt", f"{LISTS}/exclude.txt"
    with open(inc, "w") as f:
        f.write("\n".join(plan["include"] + [STAGE]) + "\n")
    with open(exc, "w") as f:
        f.write("\n".join(restic_pattern(p) for p in sorted(plan["exclude"])) + "\n")
    return inc, exc


def backup(c, plan, sel, manual=False):
    prepare_stage(plan, sel)
    inc, exc = write_lists(plan)
    # 只有本机使用这个仓库，且已持有本机锁：清掉异常中断留下的仓库锁
    restic(c, ["unlock", "--quiet"], check=False, capture_output=True)
    # 标签记录手动或定时、包含哪些服务，供时间点列表显示
    tags = ["bk", "manual" if manual else "auto"] + [f"app:{x}" for x in sorted(plan["apps"]) if x != "paths"]
    if "paths" in plan["apps"]:
        tags.append("paths")
    rc, summary, err = restic_stream(c, ["backup", "--files-from-verbatim", inc, "--exclude-file", exc,
                                         "--host", c["name"], "--tag", ",".join(tags)], "正在备份")
    warnings = []
    if rc == 3:
        warnings.append("部分文件读取失败，其余已备份")
    elif rc != 0 or not summary:
        raise RuntimeError(friendly(err, "restic 备份失败"))
    # 按整台机器统一保留；默认按路径分组，调整备份内容后旧备份会各自保留
    # 过期的立即删除并回收空间；按整台机器统一计算（默认按路径分组，调整备份内容后旧备份会各自保留）
    forget = ["forget", "--host", c["name"], "--tag", "bk", "--group-by", "host", "--prune"] + KEEP
    fr = restic(c, forget + ["--quiet"], check=False, capture_output=True)
    if fr.returncode != 0:
        warnings.append("清理旧备份失败：" + (fr.stderr.strip().splitlines() or [""])[-1])
    if dt.date.today().weekday() == 6:  # 每周检查一次仓库结构是否完好
        ck = restic(c, ["check", "--quiet"], check=False, capture_output=True)
        if ck.returncode != 0:
            warnings.append("仓库检查发现问题：" + (ck.stderr.strip().splitlines() or ["请运行 restic check 查看"])[-1])
    return {"status": "ok", "end": int(time.time()), "added": summary.get("data_added", 0),
            "files": summary.get("total_files_processed", 0), "bytes": summary.get("total_bytes_processed", 0),
            "snapshot": summary.get("snapshot_id", "")[:8], "warnings": warnings}


def show_plan(plan):
    for aid, x in plan["apps"].items():
        print(f"{aid}")
        for it in x["app"]["items"]:
            if it.get("unsupported"):
                continue
            mark = "备份" if it["key"] in x["keys"] else "不备份"
            print(f"  {mark:<4} {it['label']}")
            if it["key"] in x["keys"]:
                for p in it["paths"]:
                    tag = "  （数据库副本）" if p in plan["dbs"] else ""
                    print(f"         {p}{tag}")
    for db, drop in plan["dbs"].items():
        if drop:
            print(f"  {db} 副本中清空：{'、'.join(sorted(drop))}")
    for w in plan["warnings"]:
        warn(w)


def dry_run(c, plan):
    excluded = [p for p in plan["exclude"] if os.path.exists(p)
                and any(p.startswith(i.rstrip("/") + "/") or p == i for i in plan["include"])]
    # 数据库原文件被排除、改备份导出副本，按原文件大小补回（裁剪的表会让实际更小）
    dbs = sum(os.path.getsize(d) for d in plan["dbs"] if os.path.exists(d))
    total = max(size_of(plan["include"]) - size_of(excluded), 0) + dbs
    print(f"\n合计约 {fmt_size(total)}（数据库按原文件大小估算，清空的表会让实际更小）")


# ---------- 历史与恢复 ----------

def snapshots(c):
    try:
        snaps = json.loads(restic_ok(c, ["snapshots", "--host", c["name"], "--tag", "bk", "--json"]) or "[]")
    except json.JSONDecodeError:
        snaps = []
    for s in snaps:
        s["ts"] = int(dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d*", r"\1", s["time"])).timestamp())
    return sorted(snaps, key=lambda s: s["ts"], reverse=True)


def snap_time(ts, c):
    t = dt.datetime.fromtimestamp(ts, ZoneInfo(c.get("tz", "UTC")))
    return t.strftime("%m-%d %H:%M" if t.year == dt.datetime.now(t.tzinfo).year else "%Y-%m-%d %H:%M")


def print_snapshots(c, snaps, numbered):
    """每条显示时间、手动或定时、大小和包含的服务。"""
    tw = max(width(snap_time(s["ts"], c)) for s in snaps) + 1  # 跨年时带年份，列宽随之调整
    for i, s in enumerate(snaps, 1):
        tags = s.get("tags") or []
        names = [t[4:] for t in tags if t.startswith("app:")] + (["路径"] if "paths" in tags else [])
        sm = s.get("summary") or {}
        num = color("36", f"{i:>2}.") if numbered else f"{i:>2} "
        print(f"  {num} {pad(snap_time(s['ts'], c), tw)}{pad('手动' if 'manual' in tags else '', 5)}"
              f"{pad(fmt_size(sm.get('total_bytes_processed')), 10)}{short_names(names)}".rstrip())


def cmd_history(a):
    need_root()
    c = conf()
    snaps = snapshots(c)
    if not snaps:
        print("还没有备份")
        return
    print_snapshots(c, snaps, False)


def pick_snapshot(c, which):
    if which is None and sys.stdin.isatty():
        print("正在读取备份列表……")
    snaps = snapshots(c)
    if not snaps:
        die("还没有备份")
    if which is None:
        if not sys.stdin.isatty():
            return snaps[0]
        heading("选择时间点")
        print_snapshots(c, snaps, True)
        ans = ask("选择时间点（回车为最新，0 返回）：")
        if ans is None or ans == "0":
            return None
        which = ans or "1"
    if which.isdigit() and 1 <= int(which) <= len(snaps):
        return snaps[int(which) - 1]
    for s in snaps:
        if s["short_id"] == which or s["id"].startswith(which):
            return s
    die(f"没有找到备份 {which}")


def cmd_restore(a):
    need_root()
    c = conf()
    snap = pick_snapshot(c, a.at)
    if not snap:
        return
    if a.all:
        return restore_all(c, snap)
    if not a.app:
        return restore_files(c, snap, a.path)
    return restore_app(c, snap, a.app, a.yes)


def remap_owners(root, meta):
    """restic 按数字 ID 还原属主；按备份机器上的用户名和组名换成本机的 ID（旧备份没有记录则不变）。"""
    owners = (meta or {}).get("owners")
    if not owners:
        return

    def local(table, kind, old):
        name = table.get(str(old))
        try:
            return (pwd.getpwnam(name).pw_uid if kind == "u" else grp.getgrnam(name).gr_gid) if name else old
        except KeyError:
            return old  # 本机没有这个用户或组，保持原样
    cache = {}
    for dirpath, dirs, files in os.walk(root):
        for n in dirs + files:
            fp = os.path.join(dirpath, n)
            st = os.lstat(fp)
            key = (st.st_uid, st.st_gid)
            if key not in cache:
                cache[key] = (local(owners["users"], "u", st.st_uid), local(owners["groups"], "g", st.st_gid))
            if cache[key] != key:
                os.lchown(fp, *cache[key])


def restore_files(c, snap, path):
    meta = None
    if path is None and sys.stdin.isatty():
        meta = snapshot_meta(c, snap) or {"apps": {}}
        paths = []
        for entry in meta["apps"].values():
            for it in entry["app"]["items"]:
                if it["key"] in entry["keys"]:
                    paths += [p for p in it["paths"] if p not in paths]
        print(f"  {color('36', ' 1.')} 全部")
        for i, p in enumerate(paths, 2):
            print(f"  {color('36', f'{i:>2}.')} {p}")
        v = ask("选择要恢复的内容，或输入路径（回车为全部，0 返回）：")
        if v is None or v == "0":
            return
        if v.isdigit() and 2 <= int(v) <= len(paths) + 1:
            path = paths[int(v) - 2]
        elif v and v != "1":
            path = v
    stamp = dt.datetime.fromtimestamp(snap["ts"], ZoneInfo(c["tz"])).strftime("%Y%m%d-%H%M")
    target = f"/root/bk-restore-{stamp}"
    args = ["restore", snap["id"], "--target", target]
    if path:
        path = os.path.realpath(path)
        # 数据库备份的是导出副本，存放在 stage/db 下，一并取回
        args += ["--include", restic_pattern(path), "--include", restic_pattern(stage_db(path))]
    restic_restore(c, args)
    remap_owners(target, meta or snapshot_meta(c, snap))
    staged = target + STAGE
    if os.path.isdir(f"{staged}/db"):
        for dirpath, _, names in os.walk(f"{staged}/db"):
            for n in names:
                src = os.path.join(dirpath, n)
                dst = target + "/" + os.path.relpath(src, f"{staged}/db")
                move(src, dst)
    if os.path.isdir(f"{staged}/meta"):
        move(f"{staged}/meta", f"{target}/bk-meta")
    shutil.rmtree(target + CACHE, ignore_errors=True)
    if not os.path.isdir(target) or not os.listdir(target):
        shutil.rmtree(target, ignore_errors=True)
        die(f"这份备份里没有 {path}" if path else "这份备份是空的")
    success(f"已取回到 {target}，现有文件没有改动")
    if path:
        src = target + path
        hint = (f"cp -a {shlex.quote(src)} {shlex.quote(path)}" if os.path.isfile(src)
                else f"cp -a {shlex.quote(src)}/<文件> {shlex.quote(path)}/")
        print(f"  取回的内容在 {src}")
    else:
        hint = f"cp -a {target}/<原路径> <原路径>"
        print(f"  目录结构与原位置相同，原来的 /a/b 在 {target}/a/b")
    print(f"  对比后把需要的文件复制回原位置，例如：{hint}")
    print(f"  用完删除：rm -rf {target}")


def app_stop(ctl):
    if ctl.get("type") == "systemd":
        run(["systemctl", "stop"] + ctl["units"], check=False)
    elif ctl.get("type") == "docker":
        if ctl.get("compose"):
            run(compose_cmd(ctl) + ["stop"], check=False, capture_output=True)
        else:
            run(["docker", "stop"] + ctl["containers"], check=False, capture_output=True)


def compose_cmd(ctl):
    cp = ctl["compose"]
    cmd = ["docker", "compose", "-p", cp["project"]]
    for f in cp["files"]:
        cmd += ["-f", f]
    if cp.get("workdir"):
        cmd += ["--project-directory", cp["workdir"]]
    return cmd


def tail_of(r, n=3):
    lines = [x for x in (r.stdout + r.stderr).strip().splitlines() if x.strip()]
    return "\n".join(lines[-n:])


def app_start(ctl):
    # 输出只在失败时显示；启动失败的原因由检查环节从日志里取
    if ctl.get("type") == "systemd":
        run(["systemctl", "daemon-reload"], check=False)
        run(["systemctl", "start"] + ctl["units"], check=False, capture_output=True)
    elif ctl.get("type") == "docker":
        if not shutil.which("docker"):
            die("本机没有 Docker，先安装 Docker 再恢复")
        for img in ctl.get("images", []):
            if out(["docker", "image", "inspect", img["name"]]) or not img.get("digests"):
                continue
            print(f"正在拉取镜像 {img['name']}……")  # 用备份时的同一版本
            r = run(["docker", "pull", img["digests"][0]], check=False, capture_output=True)
            if r.returncode == 0:
                run(["docker", "tag", img["digests"][0], img["name"]], check=False, capture_output=True)
            else:
                warn(f"拉取 {img['name']} 失败：{tail_of(r, 1)}")
        if ctl.get("compose"):
            r = run(compose_cmd(ctl) + ["up", "-d"], check=False, capture_output=True)
            if r.returncode != 0:
                warn(f"docker compose 启动失败：\n{tail_of(r)}")
        else:
            missing = [ct for ct in ctl["containers"] if not out(["docker", "inspect", ct])]
            if missing:
                warn(f"容器 {'、'.join(missing)} 需要按备份中的 meta/docker-<名称>.json 重新创建")
            run(["docker", "start"] + [ct for ct in ctl["containers"] if ct not in missing], check=False)


def app_logs(ctl, n=5):
    """服务最近的日志，用于说明检查为什么没通过。"""
    if ctl.get("type") == "systemd":
        cmd = ["journalctl", "--no-pager", "-o", "cat", "-n", str(n), "--since", "-3min"]
        for u in ctl["units"]:
            cmd += ["-u", u]
        text = out(cmd)
    elif ctl.get("type") == "docker":
        text = "\n".join(tail_of(run(["docker", "logs", "--tail", str(n), ct], check=False, capture_output=True), n)
                         for ct in ctl.get("containers", []))
    else:
        return []
    return [x.strip() for x in text.splitlines() if x.strip()][-n:]


def app_check(ctl):
    if ctl.get("type") == "none":
        return True
    time.sleep(8)
    for _ in range(2):
        ok = True
        if ctl["type"] == "systemd":
            for u in ctl["units"]:
                if out(["systemctl", "is-active", u]).strip() != "active":
                    ok = False
        else:
            for ct in ctl["containers"]:
                if out(["docker", "inspect", "-f", "{{.State.Running}} {{.State.Restarting}}", ct]).strip() \
                        != "true false":
                    ok = False
        if ok and ctl.get("check"):
            try:
                with urllib.request.urlopen(ctl["check"], timeout=10) as r:
                    ok = r.status < 500
            except urllib.error.HTTPError as e:
                ok = e.code < 500
            except Exception:  # noqa: BLE001
                ok = False
        if not ok:
            return False
        time.sleep(5)
    return True


def move(src, dst):
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.move(src, dst)


def snapshot_meta(c, snap):
    r = restic(c, ["dump", snap["id"], f"{STAGE}/meta/selection.json"], check=False, capture_output=True)
    try:
        return json.loads(r.stdout) if r.returncode == 0 else None
    except json.JSONDecodeError:
        return None


def recover_selection(c):
    """新机器接回已有仓库时，按最近一次备份恢复选择记录，每天继续备份同样的内容。"""
    if os.path.exists(SEL):
        return
    snaps = snapshots(c)
    meta = snapshot_meta(c, snaps[0]) if snaps else None
    if not meta:
        return
    sel = {"apps": {}, "paths": [], "ignored": []}
    for aid, entry in meta["apps"].items():
        if aid == "paths":
            sel["paths"] = [p for it in entry["app"]["items"] for p in it["paths"]]
        else:
            sel["apps"][aid] = {"keys": entry["keys"], "app": entry["app"]}
    save(SEL, sel)
    print(f"已按 {fmt_time(snaps[0]['ts'], c)} 的备份恢复选择：{'、'.join(sel['apps']) or '仅路径'}")


def restore_app(c, snap, aid, yes, meta=None):
    meta = meta or snapshot_meta(c, snap)
    if not meta:
        die("这份备份里没有服务信息")
    entry = meta["apps"].get(aid)
    if not entry:
        die(f"这份备份里没有 {aid}，包含：{'、'.join(meta['apps'])}")
    app, keys = entry["app"], set(entry["keys"])
    inc = [it for it in app["items"] if it["key"] in keys]
    exc = [it for it in app["items"] if it["key"] not in keys and not it.get("unsupported")]
    print(f"备份 {fmt_time(snap['ts'], c)} 包含：{'、'.join(it['label'].split('：')[0] for it in inc)}")
    if exc:
        print(f"不包含：{'、'.join(it['label'].split('：')[0] for it in exc)}"
              f"{'（数据库中这部分恢复后为空）' if any(it.get('tables') for it in exc) else ''}")
    if not yes and input("将停止服务并替换数据，继续？[y/N] ").strip().lower() != "y":
        die("已取消")
    paths = [p for it in inc for p in it["paths"]]
    dbs = entry.get("dbs", [])
    for old in os.listdir(CACHE) if os.path.isdir(CACHE) else []:
        if old.startswith("restore-"):  # 上次中断留下的临时目录
            shutil.rmtree(os.path.join(CACHE, old), ignore_errors=True)
    tmp = tempfile.mkdtemp(prefix="restore-", dir=CACHE)
    args = ["restore", snap["id"], "--target", tmp]
    for p in paths + [stage_db(d) for d in dbs]:
        args += ["--include", restic_pattern(p)]
    restic_restore(c, args)
    remap_owners(tmp, meta)
    # 先放目录和文件，再放数据库副本（数据库可能在目录里面）
    sources = [(tmp + p, p) for p in paths if p not in dbs] + [(tmp + stage_db(d), d) for d in dbs]
    targets = [p for p in paths if p not in dbs] + dbs
    olds = targets + [f"{d}{x}" for d in dbs for x in ("-wal", "-shm", "-journal")]
    ctl = app["control"]
    before = f"/var/lib/bk/before-{aid}-{int(time.time())}"
    moved, placed = [], []
    with Lock(), NoInterrupt():
        app_stop(ctl)
        try:
            for p in olds:
                if os.path.lexists(p) and not any(p.startswith(m.rstrip("/") + "/") for m in moved):
                    move(p, before + p)
                    moved.append(p)
            for src, dst in sources:
                if os.path.lexists(src):
                    move(src, dst)
                    placed.append(dst)
            app_start(ctl)
            ok = app_check(ctl)
        except (Exception, SystemExit) as e:  # noqa: BLE001 任何失败都要换回
            if not isinstance(e, SystemExit):
                error(f"恢复出错：{e}")
            ok = False
        if not ok:
            logs = app_logs(ctl)
            if logs:
                print("服务日志：\n  " + "\n  ".join(clip(x, 160) for x in logs), file=sys.stderr)
            # 跳过 systemd 自己的通用提示，取服务输出的报错
            own = [x for x in logs if not re.match(r"(\S+\.service: |Failed to start |Started |Stopped )", x)]
            reason = next((x for x in reversed(own) if re.search(r"error|fail|denied|错误", x, re.I)), "")
            app_stop(ctl)
            for p in reversed(placed):
                if os.path.isdir(p) and not os.path.islink(p):
                    shutil.rmtree(p, ignore_errors=True)
                elif os.path.lexists(p):
                    os.remove(p)
            for p in moved:
                move(before + p, p)
            try:
                app_start(ctl)
            except SystemExit:
                pass
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.rmtree(before, ignore_errors=True)
            die("恢复后检查未通过，已换回恢复前的数据" + (f"：{clip(reason, 120)}" if reason else ""))
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.rmtree(before, ignore_errors=True)  # 恢复成功，替换下来的旧数据不再保留
    success(f"已恢复到 {fmt_time(snap['ts'], c)}，{aid} 运行正常")


def app_needs(app):
    """恢复前需要先装好的东西：Docker 或程序本身（程序不在备份里）。"""
    if app["control"].get("type") == "docker" and not shutil.which("docker"):
        return "Docker"
    progs = [p for p in app.get("programs", []) if not os.path.exists(p)]
    return f"程序 {short_paths(progs)}" if progs else ""


def restore_all(c, snap, meta=None):
    """按顺序恢复这份备份里的全部服务；某项失败会自动换回，继续下一项。"""
    meta = meta or snapshot_meta(c, snap)
    if not meta or not meta["apps"]:
        die("这份备份里没有服务信息")
    names = sorted(n for n in meta["apps"] if n != "paths") + (["paths"] if "paths" in meta["apps"] else [])
    label = {n: "单独备份的路径" if n == "paths" else n for n in names}
    ready = [n for n in names if not app_needs(meta["apps"][n]["app"])]
    print(f"\n备份 {fmt_time(snap['ts'], c)} 包含 {len(names)} 项，可以恢复："
          f"{'、'.join(label[n] for n in ready) or '无'}")
    for n in names:
        if n not in ready:
            warn(f"{label[n]} 需要先安装{app_needs(meta['apps'][n]['app'])}，这次跳过")
    if not ready:
        die("没有可以恢复的服务，先安装上面提到的程序")
    if not confirm(f"将依次停止这 {len(ready)} 项并替换数据，继续？"):
        return
    results = []
    for n in ready:
        print(f"\n{color('1', label[n])}")
        try:
            restore_app(c, snap, n, True, meta)
            results.append((n, ""))
        except SystemExit:
            results.append((n, LAST_ERROR or "恢复失败"))
    print()
    for n, err in results:
        if err:
            error(f"{label[n]}：{err}")
    ok = [n for n, err in results if not err]
    if ok:
        success(f"已恢复 {len(ok)} 项：{'、'.join(label[n] for n in ok)}")



# ---------- 安装与设置 ----------

def unit_texts(c):
    # 超时后 systemd 结束本次备份，第二天照常运行，不会一直卡住
    service = ("[Unit]\nDescription=bk 备份\nWants=network-online.target\nAfter=network-online.target\n\n"
               f"[Service]\nType=oneshot\nExecStart={BIN} run --auto\nTimeoutStartSec=6h\nNice=10\n"
               "IOSchedulingClass=idle\n")
    timer = (f"[Unit]\nDescription=bk 每日备份\n\n[Timer]\nOnCalendar=*-*-* {c['time']}:00 {c['tz']}\n"
             "Persistent=true\n\n[Install]\nWantedBy=timers.target\n")
    return service, timer


def ensure_timer(c):
    """更新 bk 后定时器写法可能变化，内容不同时重写。"""
    want = unit_texts(c)
    have = []
    for f in (UNIT, TIMER):
        try:
            with open(f) as fh:
                have.append(fh.read())
        except OSError:
            have.append("")
    if tuple(have) != want:
        write_timer(c)


TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def valid_tz(tz):
    """时区会写进 systemd 定时器，只接受真实存在的 IANA 时区名。"""
    if not isinstance(tz, str) or not re.fullmatch(r"[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*", tz):
        return False
    try:
        ZoneInfo(tz)
        return True
    except Exception:  # noqa: BLE001 无效时区有多种异常
        return False


def write_timer(c):
    if not (isinstance(c.get("time"), str) and TIME_RE.fullmatch(c["time"]) and valid_tz(c.get("tz"))):
        die(f"备份时间或时区无效：{c.get('time')!r} {c.get('tz')!r}")
    service, timer = unit_texts(c)
    with open(UNIT, "w") as f:
        f.write(service)
    with open(TIMER, "w") as f:
        f.write(timer)
    run(["systemctl", "daemon-reload"])
    run(["systemctl", "enable", "--now", "bk.timer"], capture_output=True)
    run(["systemctl", "restart", "bk.timer"])


NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")


def default_name():
    """主机名转成合法的机器名称：小写，只留字母、数字和 -，最长 24 位。"""
    name = re.sub(r"[^a-z0-9-]+", "-", os.uname().nodename.split(".")[0].lower())
    name = re.sub(r"-{2,}", "-", name).strip("-")[:24].rstrip("-")
    return name if NAME_RE.match(name) else ""


def cmd_install(a):
    need_root()
    if not shutil.which("systemctl") or not os.path.exists("/etc/debian_version"):
        die("只支持使用 systemd 的 Debian / Ubuntu")
    if not a.name or not a.server:
        if not sys.stdin.isatty():
            die("用法：bk install <本机名称> <总服务器地址:SSH端口>")
        if not a.name:
            print("  1. 新机器\n  2. 迁移新机器")
            kind = ask("请选择（回车为 1，0 返回）：")
            if kind is None or kind == "0":
                return
            if kind == "2":
                a.name = (ask("原来的名称（总服务器上的标识，如 web-sg）：") or "").lower()
                if not NAME_RE.match(a.name):
                    die("名称只能用字母、数字和 -，最长 24 位")
                a.takeover = True
                print("接回后需要输入原来的恢复密码（在原机器运行 bk key 查看）。"
                      "原机器还能用时，先在原机器上立即备份一次，再到总服务器运行下面那一行。")
            else:
                dflt = default_name()
                a.name = (ask(f"本机名称（回车使用 {dflt}）：" if dflt else "本机名称：") or "") or dflt
                if not a.name:
                    return
        if not a.server:
            a.server = ask("总服务器地址:SSH端口（只填地址时用 22）：") or ""
            if not a.server:
                return
    # 标识会成为总服务器上的用户名和目录名，只能用小写英文；显示名称保留原样，可以是中文
    label = a.name.strip()
    a.name = label.lower()
    if not NAME_RE.match(a.name):
        a.name = default_name()
        if not a.name:
            if not sys.stdin.isatty():
                die("主机名无法转成标识，请用字母、数字和 - 作为本机名称")
            a.name = (ask("英文标识（字母、数字和 -）：") or "").lower()
            if not NAME_RE.match(a.name):
                die("标识只能用字母、数字和 -，最长 24 位")
        print(f"显示名称 {label}，标识 {a.name}")
    host, sep, port = a.server.rpartition(":")
    if not sep:
        host, port = a.server, "22"
    if not host or not port.isdigit():
        die("总服务器地址格式为 地址:SSH端口")
    added = []  # 记录由 bk 装上的软件包，卸载时只移除这些
    if not shutil.which("restic") or not shutil.which("sftp"):
        added = [p for p in ("restic",) if not shutil.which(p)]
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        apt = ["apt-get", "install", "-y", "restic", "openssh-client"]
        print("正在安装 restic……")
        r = run(apt, check=False, env=env, capture_output=True)
        if r.returncode != 0:  # 软件源索引过旧时先更新再装
            run(["apt-get", "update", "-qq"], check=False, env=env, capture_output=True)
            r = run(apt, check=False, env=env, capture_output=True)
        if r.returncode != 0:
            print("\n".join((r.stdout + r.stderr).strip().splitlines()[-8:]), file=sys.stderr)
            die("安装 restic 失败，检查 APT 软件源后重试")
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    os.makedirs(CACHE, mode=0o700, exist_ok=True)
    src = os.path.realpath(sys.argv[0])
    if src != BIN:
        shutil.copy2(src, BIN)
        os.chmod(BIN, 0o755)
    old = load(CONF, {})
    c = {"name": a.name, "label": label, "host": host, "port": int(port), "time": old.get("time", "03:00"),
         "tz": old.get("tz", "Asia/Shanghai"), "packages": sorted(set(old.get("packages", []) + added))}
    save(CONF, c)
    if not os.path.exists(KEY):
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"bk@{a.name}", "-f", KEY])
    print("正在读取总服务器指纹……")
    keys = out(["ssh-keyscan", "-p", port, "-t", "ed25519", "-T", "10", host])
    if not keys.strip():
        die(f"连不上总服务器 {host}:{port}")
    with open(KNOWN, "w") as f:
        f.write(keys)
    fp = out(["ssh-keygen", "-lf", KNOWN]).split()
    print(f"总服务器指纹：{fp[1] if len(fp) > 1 else '未知'}")
    with open(f"{KEY}.pub") as f:
        pub = f.read().strip()
    print(f"\n在总服务器上运行（或在总服务器的 bk-server 菜单里选“接入机器”粘贴这一行）：\n\n"
          f"  bk-server add {a.name} {pub}\n")
    if not sys.stdin.isatty():
        print("然后在本机运行：bk connect")
        return
    while True:
        v = ask("运行后按回车继续（0 稍后再连）：")
        if v is None or v == "0":
            print("之后在 bk 菜单里选“连接总服务器”继续")
            return
        r = sftp(c, ["ls /schedule.json"])
        if r.returncode == 0:
            break
        if re.search(r"Permission denied", r.stderr):
            warn("总服务器还没有接入这台机器，确认上面那一行已运行成功"
                 + ("并选择了替换" if getattr(a, "takeover", False) else ""))
        else:
            warn(friendly(r.stderr, "连不上总服务器"))
    cmd_connect(a)


def cmd_connect(a):
    need_root()
    c = conf()
    os.makedirs(CACHE, mode=0o700, exist_ok=True)
    local = f"{CACHE}/schedule.json"
    print("正在连接总服务器……")
    r = sftp(c, [f"get /schedule.json {local}"])
    if r.returncode != 0:
        die(friendly(r.stderr, "总服务器拒绝连接，确认已在总服务器接入这台机器"))
    sch = load(local, {})
    os.remove(local)
    # 只采用格式正确的时间和时区，总服务器下发的内容会写进定时器
    if isinstance(sch, dict) and isinstance(sch.get("time"), str) and TIME_RE.fullmatch(sch["time"]):
        c["time"] = sch["time"]
    if isinstance(sch, dict) and valid_tz(sch.get("tz")):
        c["tz"] = sch["tz"]
    save(CONF, c)
    exists = sftp(c, ["ls /repo/config"]).returncode == 0
    rejoined = False  # 输入恢复密码接回已有备份（多半是新机器）
    if not exists:
        pw = secrets.token_urlsafe(24)
        fd = os.open(PASS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(pw + "\n")
        print("正在创建加密备份仓库……")
        restic_ok(c, ["init"])
        if sys.stdin.isatty():
            print(f"\n恢复密码（整台机器损坏时要用它恢复，请存进密码管理器；以后可用 bk key 查看）：\n\n  {pw}\n")
            ask("存好后按回车继续：")
        else:
            print("备份仓库已创建，运行 bk key 查看恢复密码并存进密码管理器")
    elif not (os.path.exists(PASS) and restic(c, ["cat", "config"], check=False,
                                              capture_output=True).returncode == 0):
        pw = os.environ.get("BK_PASSWORD") or getpass.getpass("这台机器已有备份，输入恢复密码：")
        fd = os.open(PASS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(pw.strip() + "\n")
        if restic(c, ["cat", "config"], check=False, capture_output=True).returncode != 0:
            os.remove(PASS)
            die(f"恢复密码不对。忘记密码时，只能在总服务器运行 bk-server remove {c['name']} --purge "
                "删除旧备份后重新接入")
        recover_selection(c)
        rejoined = True
    write_timer(c)
    success(f"已连接，每天 {c['time']}（{c['tz']}）备份")
    if rejoined and sys.stdin.isatty():  # 新机器接回已有备份：顺带提供整机恢复
        snaps = snapshots(c)
        if snaps and confirm(f"现在从最近一次备份（{fmt_time(snaps[0]['ts'], c)}）恢复全部服务？"):
            restore_all(c, snaps[0])


def cmd_time(a):
    need_root()
    c = conf()
    if not TIME_RE.fullmatch(a.time):
        die("时间格式为 HH:MM")
    c["time"] = a.time
    save(CONF, c)
    write_timer(c)
    success(f"已改为每天 {a.time}（{c['tz']}）")
    send_info(c)


def cmd_label(a):
    need_root()
    c = conf()
    label = a.label.strip()
    if not label or len(label) > 32:
        die("显示名称不能为空，最长 32 个字")
    c["label"] = label
    save(CONF, c)
    success(f"显示名称已改为 {label}")
    send_info(c)


def cmd_key(a):
    need_root()
    with open(PASS) as f:
        print(f.read().strip())


def cmd_show(a):
    need_root()
    sel = selection()
    plan = build_plan(sel, discover())
    if a.app:
        plan["apps"] = {k: v for k, v in plan["apps"].items() if k == a.app}
        if not plan["apps"]:
            die(f"{a.app} 不在备份里")
    show_plan(plan)


def cmd_status(a):
    need_root()
    c = conf()
    sel = selection()
    st = load(STATE, {})
    print(f"本机 {c.get('label', c['name'])}（{c['name']}），总服务器 {c['host']}:{c['port']}，每天 {c['time']}（{c['tz']}）")
    print(f"备份服务：{'、'.join(sel['apps']) or '无'}" + (f"，路径 {len(sel['paths'])} 个" if sel["paths"] else ""))
    last = st.get("last")
    if last:
        res = {"ok": "成功", "fail": f"失败：{last.get('error')}", "empty": "未选择内容"}.get(last["status"])
        print(f"上次备份：{fmt_time(last['start'], c)} {res}")
    nxt = out(["systemctl", "show", "-p", "NextElapseUSecRealtime", "--value", "bk.timer"]).strip()
    if nxt:
        print(f"下次备份：{nxt}")


def cmd_uninstall(a):
    need_root()
    interactive = not a.yes  # 无人值守需加 --yes；读不到确认时取消
    if interactive and ask("卸载 bk？[y/N] ") not in ("y", "Y"):
        return
    c = load(CONF, {})
    with Lock():  # 不在备份或恢复进行中卸载
        run(["systemctl", "disable", "--now", "bk.timer"], check=False, capture_output=True)
        for f in (UNIT, TIMER, BIN):
            if os.path.exists(f):
                os.remove(f)
        run(["systemctl", "daemon-reload"], check=False)
        shutil.rmtree(CACHE, ignore_errors=True)
        state_dir = os.path.dirname(STATE)
        befores = sorted(f"{state_dir}/{d}" for d in (os.listdir(state_dir) if os.path.isdir(state_dir) else [])
                         if d.startswith("before-"))
        purge = a.purge or (interactive and ask(
            "同时删除 /etc/bk？其中的恢复密码删除后，总服务器上的备份将无法打开 [y/N] ") in ("y", "Y"))
        if purge:
            shutil.rmtree(CONF_DIR, ignore_errors=True)
            for p in (STATE, f"{STATE}.tmp"):
                if os.path.exists(p):
                    os.remove(p)
            if not befores:
                shutil.rmtree(state_dir, ignore_errors=True)
        pkgs = [p for p in c.get("packages", []) if shutil.which(p)]
        if pkgs:
            run(["apt-get", "purge", "-y"] + pkgs, check=False, capture_output=True,
                env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    for f in (LOCK, SEL_LOCK):
        if os.path.exists(f):
            os.remove(f)
    success("bk 已卸载" + (f"，并移除 {'、'.join(pkgs)}" if pkgs else ""))
    if befores:
        warn(f"中断的恢复留下了原数据 {'、'.join(befores)}，确认不需要后手动删除")
    if c.get("name"):
        print(f"总服务器上的备份保留；不再需要时在总服务器运行：bk-server remove {c['name']} --purge")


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


def self_update(file, target, label):
    need_root()
    try:
        with urllib.request.urlopen(latest_url(file), timeout=30) as r:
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
    if os.path.exists(target):
        with open(target, "rb") as f:
            if f.read() == data:
                success(f"已是最新 v{VERSION}")
                return
    tmp = f"{target}.update"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, 0o755)
    os.replace(tmp, target)
    success(f"{label} 已更新到 v{new}")


def cmd_update(a):
    self_update("bk.py", BIN, "bk")


# ---------- 菜单 ----------

COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM", "") not in ("", "dumb")


def color(code, text):
    return f"\033[{code}m{text}\033[0m" if COLOR and code else text


def heading(text):
    print("\n" + color("1;36", text))


def rule():
    print(color("36", "-" * 32))


def option(n, text, tone=None):
    print(f"  {color('36', f'{n:>2}.')} {color(tone, text)}")


def ask(prompt):
    try:
        return input(prompt).replace("\r", "").strip()
    except EOFError:
        return None


def pause():
    ask("\n按回车返回… ")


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


def pick(rows, prompt):
    """rows: [(值, 显示文字)]。输入编号返回对应值，0 或回车返回 None，其他文字原样返回。"""
    for i, (_, text) in enumerate(rows, 1):
        print(f"  {color('36', f'{i:>2}.')} {text}")
    v = ask(f"{prompt}（0 返回）：")
    if not v or v == "0":
        return None
    if v.isdigit() and 1 <= int(v) <= len(rows):
        return rows[int(v) - 1][0]
    return v


def confirm(prompt, default=False):
    v = ask(f"{prompt} {'[Y/n]' if default else '[y/N]'} ")
    return default if v == "" else v in ("y", "Y")


FOLD = 5  # 每组超过这个数量时折叠


def menu_choose(title, options):
    print(f"\n{title}")
    for i, text in enumerate(options, 1):
        option(i, text)
    print()
    option(0, "返回")
    print()
    v = ask("请选择编号： ")
    return int(v) if v and v.isdigit() and 1 <= int(v) <= len(options) else None


def kind_name(app):
    return {"docker": "Docker", "systemd": "系统服务", "cron": "定时任务"}.get(app.get("kind"), "")


def menu_content():
    """分组列出已备份、未备份和已忽略的服务；可多选，连续处理，按 0 返回。"""
    print("正在扫描本机服务……")
    apps = discover()
    mark_seen(apps)
    expanded = set()
    sizes = {}  # 已备份内容的大小，按选择缓存，选择变了才重新计算
    while True:
        sel = selection()
        pend = refresh_pending(apps)
        missing = {x["name"] for x in pend if x["type"] == "missing"}
        gone = {x["name"]: x["detail"] for x in pend if x["type"] == "path"}
        total = 0
        rows = []
        for aid, entry in sorted(sel["apps"].items()):
            app = apps.get(aid) or entry["app"]
            key = (aid, tuple(entry["keys"]))
            if key not in sizes:
                sizes[key] = size_of([p for it in app["items"] if it["key"] in entry["keys"] for p in it["paths"]])
            total += sizes[key]
            head = f"{pad(aid, 16)}{pad(kind_name(app), 10)}"
            if aid in missing:
                rows.append((("missing", aid), head + color("33", "本机找不到")))
            else:
                rows.append((("app", aid), head + (app.get("where", "") if aid in apps else "本机找不到，已保留")))
            rows += [(("path", p, aid), "  " + color("33", f"{p} 不存在"))
                     for p, owner in sorted(gone.items()) if owner == aid]
        for p in sel["paths"]:
            if ("path", p) not in sizes:
                sizes[("path", p)] = size_of([p])
            total += sizes[("path", p)]
            if p in gone:
                rows.append((("path", p, ""), color("33", f"{p} 不存在")))
            else:
                rows.append((("upath", p), f"{pad('', 16)}{pad('路径', 10)}{p}"
                             + ("" if os.path.lexists(p) else "  不存在，已保留")))
        new = [aid for aid in sorted(apps) if aid not in sel["apps"] and aid not in sel["ignored"]]
        groups = [
            ("done", f"已备份 · {len(sel['apps']) + len(sel['paths'])} · 约 {fmt_size(total)}", "32", rows),
            ("new", f"未备份 · {len(new)}", "33",
             [(("app", aid), f"{pad(aid, 16)}{pad(kind_name(apps[aid]), 10)}{apps[aid]['where']}") for aid in new]),
            ("ignored", None, None,
             [(("app", aid), f"{pad(aid, 16)}{pad(kind_name(apps[aid]), 10)}{apps[aid]['where']}")
              for aid in sorted(sel["ignored"]) if aid in apps]),
        ]
        heading("备份内容")
        rule()
        choices = []
        for gid, title, tone, items in groups:
            if not items:
                continue
            print(color(tone, title or f"已忽略 · {len(items)}"))
            if len(items) > FOLD and gid not in expanded:
                items = items[:FOLD] + [(("expand", gid), f"显示全部 {len(items)} 个")]
            for value, text in items:
                choices.append(value)
                option(len(choices), text)
        if choices:
            print()
        choices.append(("add_path",))
        option(len(choices), "添加其他路径")
        if new:
            choices.append(("ignore_all",))
            option(len(choices), "忽略所有未备份的服务")
        print()
        option(0, "返回")
        print()
        v = ask("选择服务编号，可多选（如 2 5）：")
        if v is None or v in ("", "0"):
            return
        if v.startswith("/"):
            menu_action("加入备份", lambda: call(cmd_add, target=v, yes=False))
            continue
        nums = re.split(r"[\s,，]+", v)
        if not all(n.isdigit() and 1 <= int(n) <= len(choices) for n in nums):
            warn("无效选项，请按菜单输入编号。")
            continue
        for n in dict.fromkeys(nums):  # 去重并保持顺序
            content_action(choices[int(n) - 1], apps, expanded)


def content_action(value, apps, expanded):
    kind = value[0]
    if kind == "expand":
        expanded.add(value[1])
    elif kind == "add_path":
        p = ask("要备份的路径（0 返回）：")
        if p and p != "0":
            menu_action("加入备份", lambda: call(cmd_add, target=p, yes=False))
    elif kind == "ignore_all":
        sel = selection()
        new = [aid for aid in apps if aid not in sel["apps"] and aid not in sel["ignored"]]
        if confirm(f"忽略 {short_names(new)}，以后不再提醒？"):
            with SelLock():
                sel = selection()
                sel["ignored"] += [aid for aid in new if aid not in sel["ignored"]]
                save(SEL, sel)
            success(f"已忽略 {len(new)} 个服务，需要时在“已忽略”里选择加入")
    elif kind == "app":
        menu_action("调整备份内容", lambda: call(cmd_add, target=value[1], yes=False, apps=apps))
    elif kind == "upath":
        if confirm(f"不再备份 {value[1]}？"):
            menu_action("不再备份", lambda: call(cmd_remove, target=value[1]))
    elif kind == "missing":
        aid = value[1]
        ch = menu_choose(f"{aid} 本机已找不到，目前仍按上次记录的路径备份",
                         ["不再备份（已有备份保留）", "保留，不再提醒"])
        if ch == 1:
            menu_action("不再备份", lambda: call(cmd_remove, target=aid))
        elif ch == 2:
            ack(f"missing:{aid}")
    elif kind == "path":
        _, p, aid = value
        if aid:
            ch = menu_choose(f"{p} 不存在（{aid}）", [f"重新勾选 {aid} 的内容", "不再提醒"])
            if ch == 1:
                menu_action("调整备份内容", lambda: call(cmd_add, target=aid, yes=False, apps=apps))
        else:
            ch = menu_choose(f"{p} 不存在", ["不再备份", "不再提醒"])
            if ch == 1:
                menu_action("不再备份", lambda: call(cmd_remove, target=p))
        if ch == 2:
            ack(f"path:{p}")


def status_line(c):
    """标题下的状态：机器名、备份时间，以及进度或上次结果。"""
    line = f"{c.get('label', c['name'])} · 每天 {c['time']}"
    if not os.path.exists(PASS):
        return line + " · " + color("33", "还没连接总服务器")
    if backup_running():
        prog = load(PROGRESS, None)
        return line + " · " + color("33", progress_text(prog) if prog else "正在备份（准备中）")
    last = load(STATE, {}).get("last")
    if last and last.get("status") == "ok":
        line += " · " + color("32", f"上次 {fmt_time(last['start'], c)} 成功")
    elif last and last.get("status") == "fail":
        line += " · " + color("31", f"上次 {fmt_time(last['start'], c)} 失败：{clip(last.get('error') or '', 30)}")
    return line


def backup_running():
    # 备份进行中 is-active 输出 activating，退出码非零，不能按退出码判断
    r = run(["systemctl", "is-active", "bk.service"], check=False, capture_output=True)
    return r.stdout.strip() in ("activating", "active", "reloading")


def watch_backup(before):
    """实时显示后台备份进度；按回车随时返回菜单，备份继续。before 为开始前上次备份的时间。"""
    import select
    print("备份在后台进行，断开 SSH 也不影响。按回车返回菜单。")
    deadline = time.time() + 15  # 等 systemd 真正启动服务
    while not backup_running() and time.time() < deadline:
        if (load(STATE, {}).get("last") or {}).get("start", 0) > before:
            break  # 很快就完成了
        time.sleep(0.5)
    while backup_running():
        prog = load(PROGRESS, None)
        sys.stdout.write("\r\033[K" + color("33", progress_text(prog) if prog else "正在备份（准备中）"))
        sys.stdout.flush()
        if select.select([sys.stdin], [], [], 1)[0]:
            sys.stdin.readline()
            return
    sys.stdout.write("\r\033[K")
    last = load(STATE, {}).get("last") or {}
    if last.get("start", 0) <= before:
        warn("没有看到这次备份的结果，可运行 journalctl -u bk.service 查看")
    elif last.get("status") == "ok":
        success(f"备份完成，用时 {last['end'] - last['start']} 秒，新增 {fmt_size(last.get('added'))}")
    else:
        error(f"备份失败：{last.get('error') or '未知错误'}")
    pause()


def menu_backup():
    before = (load(STATE, {}).get("last") or {}).get("start", 0)
    if backup_running():
        return watch_backup(before)
    call(cmd_run, dry=True, auto=False)
    if not confirm("\n在后台开始备份？", default=True):
        return
    ensure_timer(conf())
    open(MANUAL, "w").close()
    run(["systemctl", "start", "--no-block", "bk.service"])
    watch_backup(before)


def menu_restore():
    c = conf()
    snap = pick_snapshot(c, None)
    if not snap:
        return
    meta = snapshot_meta(c, snap) or {"apps": {}}
    rows = [("\0all", f"全部（{len(meta['apps'])} 项）")] if len(meta["apps"]) > 1 else []
    rows += [(n, f"服务 {n}") for n in sorted(meta["apps"]) if n != "paths"]
    if "paths" in meta["apps"]:
        rows.append(("paths", "单独备份的路径，放回原位置"))
    rows.append(("\0files", "部分文件，取回到 /root/bk-restore-<时间>/，不改动现有文件"))
    v = pick(rows, "恢复什么")
    if v == "\0all":
        restore_all(c, snap, meta)
    elif v == "\0files":
        restore_files(c, snap, None)
    elif v in meta["apps"]:
        restore_app(c, snap, v, False, meta)
    elif v:
        warn("无效选项，请按菜单输入编号。")


def menu_settings():
    """返回 True 表示 bk 已卸载。"""
    while True:
        c = conf()
        heading("设置")
        print(f"总服务器 {c['host']}:{c['port']} · 时区 {c['tz']}")
        rule()
        option(1, f"备份时间（每天 {c['time']}）")
        option(2, f"显示名称（{c.get('label', c['name'])}）")
        option(3, "查看恢复密码")
        option(4, "在线更新 bk")
        option(5, "卸载 bk", "31")
        print()
        option(0, "返回")
        print()
        ch = ask("请选择编号： ")
        if ch is None or ch == "0":
            return False
        if ch == "1":
            v = ask("每天备份时间（HH:MM，0 返回）：")
            if v and v != "0":
                menu_action("修改备份时间", lambda: call(cmd_time, time=v))
        elif ch == "2":
            v = ask("新的显示名称，可用中文（0 返回）：")
            if v and v != "0":
                menu_action("修改显示名称", lambda: call(cmd_label, label=v))
        elif ch == "3":
            menu_action("查看恢复密码", lambda: call(cmd_key))
            pause()
        elif ch == "4":
            menu_action("在线更新 bk", lambda: call(cmd_update))
            pause()
        elif ch == "5":
            menu_action("卸载 bk", lambda: call(cmd_uninstall, yes=False, purge=False))
            if not os.path.exists(BIN):
                return True
        else:
            warn("无效选项，请按菜单输入编号。")


def menu():
    need_root()
    c = load(CONF, None)
    if c and os.path.exists(PASS):
        ensure_timer(c)
    while True:
        c = load(CONF, None)
        heading(f"本机备份 v{VERSION}")
        if not c:
            print(color("33", "还没有接入总服务器"))
        else:
            print(status_line(c))
            if os.path.exists(PASS):
                pend = live_pending()  # 未备份的新服务只提醒一次，列在“备份内容”里
                if pend:
                    print(color("33", f"备份内容有 {len(pend)} 项需要处理：{pending_summary(pend)}，选 1 查看"))
        rule()
        if not c:
            items = [("接入总服务器", lambda: call(cmd_install, name=None, server=None))]
        elif not os.path.exists(PASS):
            items = [("连接总服务器", lambda: call(cmd_connect)),
                     ("重新接入", lambda: call(cmd_install, name=None, server=None))]
        else:
            items = [("备份内容", menu_content),
                     ("立即备份", menu_backup),
                     ("备份恢复", menu_restore)]
        if c:
            items.append(("设置", None))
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
        if fn not in (menu_content, menu_backup):  # 这两项自己处理返回，不再停顿
            pause()


def main():
    if len(sys.argv) == 1:
        try:
            return menu()
        except KeyboardInterrupt:
            print()
            return
    p = argparse.ArgumentParser(prog="bk", description="按服务挑选内容，每天加密备份到总服务器")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("install", help="安装并接入总服务器")
    s.add_argument("name", nargs="?", help="本机名称，可用中文，默认取主机名")
    s.add_argument("server", nargs="?", help="总服务器地址:SSH端口")
    s.set_defaults(fn=cmd_install)
    sub.add_parser("connect", help="连接总服务器、创建或接回备份仓库").set_defaults(fn=cmd_connect)
    sub.add_parser("scan", help="查看本机服务").set_defaults(fn=cmd_scan)
    for name, hlp in (("add", "加入备份并勾选内容"), ("edit", "重新勾选")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("target", help="服务名或路径")
        s.add_argument("--yes", action="store_true", help="使用默认勾选")
        s.set_defaults(fn=cmd_add)
    s = sub.add_parser("remove", help="不再备份")
    s.add_argument("target")
    s.set_defaults(fn=cmd_remove)
    s = sub.add_parser("ignore", help="忽略服务，不再提醒")
    s.add_argument("target")
    s.set_defaults(fn=cmd_ignore)
    s = sub.add_parser("show", help="查看备份内容")
    s.add_argument("app", nargs="?")
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser("run", help="立即备份")
    s.add_argument("--dry", action="store_true", help="只列出内容，不备份")
    s.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)
    s.set_defaults(fn=cmd_run)
    sub.add_parser("history", help="历史备份").set_defaults(fn=cmd_history)
    s = sub.add_parser("restore", help="恢复文件或服务")
    s.add_argument("app", nargs="?")
    s.add_argument("--at", help="备份编号或 ID，默认交互选择")
    s.add_argument("--path", help="只恢复这个路径（恢复文件时）")
    s.add_argument("--all", action="store_true", help="恢复全部服务")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_restore)
    s = sub.add_parser("time", help="修改每天备份时间")
    s.add_argument("time", help="HH:MM")
    s.set_defaults(fn=cmd_time)
    s = sub.add_parser("label", help="修改显示名称（可用中文）")
    s.add_argument("label")
    s.set_defaults(fn=cmd_label)
    sub.add_parser("key", help="查看恢复密码").set_defaults(fn=cmd_key)
    sub.add_parser("status", help="查看状态").set_defaults(fn=cmd_status)
    sub.add_parser("update", help="在线更新").set_defaults(fn=cmd_update)
    s = sub.add_parser("uninstall", help="卸载（总服务器上的备份保留）")
    s.add_argument("--yes", action="store_true", help="不询问")
    s.add_argument("--purge", action="store_true", help="同时删除 /etc/bk（含恢复密码）")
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
