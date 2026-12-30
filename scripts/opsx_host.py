"""Trusted SSH bootstrap and systemd worker for single-host development sites.

Only the operator's SSH command runs before admission. Do not run even
'opsx version' from an upload in the read-only or status paths.
"""
import contextlib
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path("/var/lib/opsx/maintenance")
SITE = ROOT / "site.json"
LATEST = ROOT / "latest"
BIN = Path("/opt/opsx/bin/opsx")
UNIT = Path("/etc/systemd/system/opsx.service")
ENV = Path("/etc/opsx/server/server.env")
DATA = Path("/var/lib/opsx/server")
BLOCK = Path("/etc/opsx/maintenance.block")
DROP = Path(str(UNIT) + ".d/90-opsx-maintenance.conf")
DEFAULT = "127.0.0.1:8443"
ARCHES = {"x86_64": ("amd64", 62), "aarch64": ("arm64", 183), "loongarch64": ("loong64", 258)}
CLEAN = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}


class Refused(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def confirm(message, answer="yes"):
    require(sys.stdin.isatty(), "请在交互式终端确认")
    require(input(message + " > ").strip() == answer, "已取消")


def run(*args, timeout=30):
    # Never copy service logs, secrets or subprocess output into a job record.
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       env=CLEAN, timeout=timeout, text=True)
    if p.returncode and args[1] == "maintenance":
        for reason in ("拒绝数据库降级", "主密钥无法解开本站 CA", "CA 证书与私钥不匹配",
                       "仍有任务、部署或产品变更未完成", "隔离迁移校验失败"):
            if reason in p.stderr:
                raise Refused(reason)
        if "backup:" in p.stderr:
            raise Refused("严格备份失败，请核对快照制品、时序文件与空间")
    require(p.returncode == 0, f"{Path(args[0]).name} {args[1]} 执行失败")
    return p.stdout.strip()


def properties(unit, names):
    out = run("systemctl", "show", unit, "--property=" + ",".join(names))
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(part)
    return h.hexdigest()


def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def trusted(path, directory=False):
    require(path.is_absolute() and path.resolve() == path, f"拒绝链接或非规范路径 {path}")
    info = path.stat()
    check = stat.S_ISDIR if directory else stat.S_ISREG
    require(check(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            f"请检查属主、类型和权限 {path}")
    for parent in path.parents:
        s = parent.stat()
        require(s.st_uid == 0 and not s.st_mode & 0o022, f"非受控目录 {parent}")


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    sync(path.parent)


def save(path, obj):
    atomic(path, json.dumps(obj, sort_keys=True, ensure_ascii=False).encode())


def read(path):
    trusted(path)
    return json.loads(path.read_bytes())


def ensure_dir(path):
    if not os.path.lexists(path):
        trusted(path.parent, True)
        path.mkdir(mode=0o700)
        sync(path.parent)
    trusted(path, True)


@contextlib.contextmanager
def locked():
    ensure_dir(ROOT.parent)
    ensure_dir(ROOT)
    require(ROOT.stat().st_mode & 0o077 == 0, "维护目录须为 0700")
    fd = os.open(ROOT, os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("已有维护任务，请查询 --status")
        yield
    finally:
        os.close(fd)


def job_dir(task):
    require(re.fullmatch("[0-9a-f]{16}", task), "任务号无效")
    return ROOT / task


def latest():
    if os.path.lexists(LATEST):
        task = read(LATEST)
        return read(job_dir(task) / "task.json")
    require(not os.path.lexists(SITE) and not any(ROOT.glob("*/task.json")), "维护记录不完整")
    return None


def phase(job, name, **extra):
    job.update(extra, phase=name, updated=int(time.time()))
    job["history"].append([job["updated"], name, job["sha"], job["operator"]])
    save(job_dir(job["id"]) / "task.json", job)


def address(value, listen=False):
    h, _, p = value.rpartition(":")
    require(p.isdecimal() and 0 < int(p) <= 65535, "地址须包含有效端口")
    if listen:
        h = h or "0.0.0.0"
        ipaddress.IPv4Address(h)
    else:
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", h), "通告地址须为域名或 IPv4")
    return h, int(p)


def site_data(data):
    dbfile = data / "opsx.db"
    trusted(data, True)
    trusted(dbfile)
    require(not os.path.lexists(data / "drill-mode"), "拒绝演练目录")
    with contextlib.closing(sqlite3.connect(dbfile.as_uri() + "?mode=ro", uri=True)) as db:
        pem = db.execute("SELECT value FROM settings WHERE name='ca_cert_pem'").fetchone()
        require(pem, "缺少站点 CA")
        ca = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem[0])).hexdigest()
        version = db.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
        users = db.execute("SELECT EXISTS(SELECT 1 FROM users)").fetchone()[0]
        return dict(ca="sha256:" + ca, schema=version, initialized=bool(users)), pem[0]


def online(data):
    with contextlib.closing(sqlite3.connect((data / "opsx.db").as_uri() + "?mode=ro", uri=True)) as db:
        return {row[0]: row[1] for row in db.execute(
            "SELECT id, last_seen FROM nodes WHERE access_mode != 'ssh' "
            "AND cert_serial != '' AND status='online'")}


def ready(cfg, pem, legacy=False):
    host, port = address(cfg["listen"], True)
    if host == "0.0.0.0":
        host = "127.0.0.1"
    name = address(cfg["advertise"].split(",")[0])[0]
    if cfg.get("tls-cert"):
        tls = ssl.create_default_context(cafile=cfg["tls-cert"])
        tls.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    else:
        tls = ssl.create_default_context(cadata=pem)
        if legacy:  # Older versions included host:port in the SAN, plus localhost.
            name = "localhost"
    with socket.create_connection((host, port), timeout=3) as raw:
        with tls.wrap_socket(raw, server_hostname=name) as conn:
            conn.sendall(f"GET /readyz HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            resp = http.client.HTTPResponse(conn)
            resp.begin()
            require(resp.status == 200 and json.loads(resp.read(4096)).get("status") == "ready",
                    "HTTPS /readyz 未就绪")
            return "sha256:" + hashlib.sha256(conn.getpeercert(True)).hexdigest()


def service():
    return properties("opsx.service", [
        "LoadState", "ActiveState", "MainPID", "FragmentPath", "DropInPaths",
        "ExecStart", "EnvironmentFiles", "Environment", "NeedDaemonReload", "UnitFileState"])


def check_dropins(info, guarded=False):
    # Some distributions and containers set sandbox defaults for all units.
    # Only accept directives that cannot change the command, environment or
    # unit conditions, and pin their contents across the stop.
    paths = info["DropInPaths"].split()
    require((str(DROP) in paths) == guarded, "启动保护配置不符")
    allowed = {"ProcSubset", "ProtectProc", "ProtectControlGroups", "ProtectKernelTunables",
               "NoNewPrivileges", "LoadCredential", "ProtectHome", "ProtectSystem",
               "PrivateDevices", "PrivateTmp", "ProtectKernelLogs", "ProtectKernelModules",
               "ReadWritePaths", "ReadOnlyPaths", "MemoryMax", "CPUQuota"}
    hashes = {}
    for path in map(Path, paths):
        if path == DROP:
            continue
        trusted(path)
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith(("#", ";")) or line == "[Service]":
                continue
            require(line.partition("=")[0].strip() in allowed and not line.endswith(chr(92)),
                    f"不支持的 systemd 覆盖配置 {path}")
        hashes[str(path)] = digest(path)
    return hashes


def config(info, guarded=False):
    require(info["LoadState"] == "loaded" and info["FragmentPath"] == str(UNIT)
            and info["NeedDaemonReload"] == "no", "服务未加载、路径异常或配置尚未重载")
    overrides = check_dropins(info, guarded)
    require(not info["Environment"], "存在额外 systemd 环境，需人工核查")
    require(info["UnitFileState"] in ("enabled", "disabled"), "不支持当前服务启用状态")
    for path in (UNIT, BIN, ENV):
        trusted(path)
    require(info["EnvironmentFiles"] == f"{ENV} (ignore_errors=yes)", "不支持的服务环境文件")
    for line in UNIT.read_text().splitlines():
        key = line.strip().partition("=")[0].strip()
        if not key or key.startswith(("[", "#", ";")):
            continue
        require(key in {"Description", "After", "Wants", "Type", "EnvironmentFile", "ExecStart",
                        "Restart", "RestartSec", "LimitNOFILE", "CPUQuota", "MemoryMax", "WantedBy"},
                "不支持的服务配置，请核对 opsx.service")
    for line in ENV.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        require(re.fullmatch(r"OPSX_BIN_DIR=/[a-zA-Z0-9_./-]+", line),
                "仅支持文件密钥和 SQLite，请检查 server.env 中的环境覆盖")
    lines = UNIT.read_text().splitlines()
    commands = [line[10:].split() for line in lines if line.startswith("ExecStart=")]
    require(len(commands) == 1 and commands[0][:2] == [str(BIN), "server"],
            "仅支持 opsx install 生成的标准服务")
    argv = commands[0]
    require("argv[]=" + " ".join(argv) + " ;" in info["ExecStart"], "生效的 ExecStart 与文件不符")
    flags = argv[2::2]
    allowed = {"--listen", "--advertise", "--master-key-file", "--data-dir",
               "--agent-listen", "--tls-cert", "--tls-key", "--trusted-proxies"}
    require(len(argv) % 2 == 0 and len(set(flags)) == len(flags) and set(flags) <= allowed,
            "不支持 standby、包装命令或非标准参数")
    cfg = {k[2:]: v for k, v in zip(flags, argv[3::2])}
    for flag in ("data-dir", "master-key-file", "listen", "advertise"):
        require(flag in cfg, f"缺少 --{flag}")
    address(cfg["listen"], True)
    address(cfg["advertise"].split(",")[0])
    for key in ("master-key-file", "tls-cert", "tls-key"):
        if key in cfg:
            trusted(Path(cfg[key]))
    cfg.update(overrides=overrides, unit=digest(UNIT), env=digest(ENV), enabled=info["UnitFileState"])
    return cfg, argv


def process(info, argv, sha):
    pid = info["MainPID"]
    require(info["ActiveState"] == "active" and int(pid) > 0, "原服务未运行")
    proc = Path("/proc") / pid
    require((proc / "exe").resolve() == BIN and digest(proc / "exe") == sha, "运行程序与磁盘不一致")
    require((proc / "cmdline").read_bytes().decode().split("\0")[:-1] == argv, "运行参数与服务不一致")
    for item in (proc / "environ").read_bytes().split(b"\0"):
        name, _, value = item.partition(b"=")
        require(not value or name not in (b"OPSX_META_DSN", b"OPSX_MASTER_KEY"),
                "服务使用外置库或环境密钥，停止更新")
    return pid


def no_other_server(except_pid="0"):
    for proc in Path("/proc").glob("[0-9]*"):
        if proc.name == except_pid:
            continue
        try:
            args = (proc / "cmdline").read_bytes().split(b"\0")
        except (FileNotFoundError, ProcessLookupError):
            continue
        if len(args) > 1 and args[0].split(b"/")[-1] == b"opsx":
            require(args[1] == b"version", "发现其他控制面进程或 CLI 操作")


def space(path, need):
    while not path.exists():
        path = path.parent
    free = shutil.disk_usage(path).free
    require(free > need, f"{path} 空间不足，需至少 {need} 字节，仅余 {free}")


def preview(task, listen, advertise):
    require(platform.system() == "Linux" and platform.machine() in ARCHES, "不支持的 Linux 架构")
    for tool in ("systemd-run", "busctl", "du"):
        require(shutil.which(tool, path=CLEAN["PATH"]), f"缺少 {tool}")
    info = service()
    previous = latest()
    repair = task != "-"
    if repair:
        require(previous and "cfg" in previous and "ca" in previous
                and previous["id"] == task and previous["phase"] in
                ("replacing", "starting", "verifying", "repairing", "failed"),
                "仅能接续原任务的程序切换故障")
    elif previous:
        require(previous["phase"] in ("done", "aborted"),
                f"上次任务 {previous['id']} 处于 {previous['phase']}，请先 --status")
    guarded = os.path.lexists(BLOCK) or os.path.lexists(DROP)
    if guarded:
        require(repair and guard_owned(task), "已有启动保护，禁止普通部署")
    plan = dict(arch=ARCHES[platform.machine()][0], current="unknown", previous=previous and previous["id"])
    if info["LoadState"] == "not-found":
        check_dropins(info)
        require(not repair and not os.path.lexists(SITE), "站点记录与服务不符")
        for path in (BIN, UNIT, ENV.parent, DATA, Path("/etc/opsx/master.key"),
                     ROOT.parent / "opsx.db", DROP.parent):
            require(not os.path.lexists(path), f"存在部分安装痕迹 {path}")
            parent = path.parent
            while not os.path.lexists(parent):
                parent = parent.parent
            trusted(parent, True)
        no_other_server()
        listen = DEFAULT if listen == "-" else listen
        advertise = DEFAULT if advertise == "-" else advertise
        address(advertise)
        with socket.socket() as sock:
            sock.bind(address(listen, True))
        agent = properties("opsx-agent.service", ["LoadState"])["LoadState"] != "not-found"
        plan.update(kind="install", listen=listen, advertise=advertise, agent=agent)
    else:
        cfg, argv = config(info, guarded)
        require(listen in ("-", cfg["listen"]) and advertise in ("-", cfg["advertise"]),
                "监听或通告地址与现有配置不同，请单独改址")
        data = Path(cfg["data-dir"])
        identity, pem = site_data(data)
        sha = digest(BIN)
        if os.path.lexists(SITE):
            site = read(SITE)
            require(site["channel"] == "development", "正式站点拒绝本地构建")
            require(site["ca"] == identity["ca"] and site["data"] == str(data), "站点身份或数据目录漂移")
            require(re.fullmatch("[0-9a-f]{40}", site["commit"]) and site["version"],
                    "渠道记录缺少有效版本或提交")
            require(repair or site["sha"] == sha, "在用程序摘要与渠道记录不符")
            plan.update(kind="update", current=site["commit"], version=site["version"])
        else:
            require(not previous or previous.get("legacy"), "渠道记录丢失，拒绝重新接管")
            require(identity["initialized"], "旧站点未初始化，请先在原站点完成初始化")
            plan.update(kind="adopt")
        if repair:
            require(sha == previous["sha"] and previous["ca"] == identity["ca"]
                    and cfg == previous["cfg"], "故障现场与任务记录不一致")
            plan.update(kind="repair", current=previous["commit"])
        else:
            pid = process(info, argv, sha)
            no_other_server(pid)
            ready(cfg, pem, plan["kind"] == "adopt")
            plan.update(pid=pid)
        plan.update(cfg=cfg, old=sha, **identity)
        total = int(run("du", "-sb", data).split()[0])
        space(ROOT, total * 4 + BIN.stat().st_size * 2)
        space(data, total)
    space(BIN.parent, 128 << 20)
    return plan


def copy_checked(src, dst, sha, size, mode):
    # Do not follow links or execute a file owned by the upload account.
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as incoming, dst.open("xb") as out:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size,
                "制品类型或长度不符")
        remaining = size
        while remaining:
            chunk = incoming.read(min(remaining, 1 << 20))
            require(chunk, "制品传输不完整")
            out.write(chunk)
            remaining -= len(chunk)
        os.fchmod(out.fileno(), mode)
        out.flush()
        os.fsync(out.fileno())
    sync(dst.parent)
    require(digest(dst) == sha, "制品 SHA-256 不符")


def check_binary(path, sha):
    trusted(path)
    require(digest(path) == sha, "候选程序在确认后变更")
    with path.open("rb") as f:
        hdr = f.read(20)
    require(hdr[:6] == b"\x7fELF\x02\x01" and int.from_bytes(hdr[18:20], "little")
            == ARCHES[platform.machine()][1], "制品架构不符")


def inspect(path, req, backup=None):
    plan = req["plan"]
    check_binary(path, req["sha"])
    args = [path, "maintenance"]
    if "cfg" in plan:
        cfg = plan["cfg"]
        args += ["--data-dir", cfg["data-dir"], "--master-key-file", cfg["master-key-file"]]
    if backup:
        args += ["--backup-dir", backup]
    report = json.loads(run(*args, timeout=None if backup else 60))
    require(report["Commit"] == req["commit"], "候选提交不符")
    if "cfg" in plan:
        require(report["CA"] == plan["ca"] and report["Schema"] == plan["schema"],
                "CA 或数据库版本变化")
    unknown = []
    for a in report["Agents"] or []:
        if a["Compatibility"] != "compatible":
            print("Agent", json.dumps(a))
        require(a["Compatibility"] != "incompatible", "存在不兼容 Agent")
        if a["Compatibility"] == "unknown":
            unknown.append([a["ID"], a["Version"]])
    require(unknown == req.get("unknown", unknown), "未知版本节点清单已变更")
    req["unknown"] = unknown
    return report


def guard_text(task):
    return f"# {task}\n[Unit]\nConditionPathExists=!{BLOCK}\n".encode()


def guard_owned(task):
    trusted(BLOCK)
    trusted(DROP)
    return BLOCK.read_text() == task and DROP.read_bytes() == guard_text(task)


def protect(task):
    if not os.path.lexists(BLOCK) and not os.path.lexists(DROP):
        ensure_dir(DROP.parent)
        atomic(BLOCK, task.encode())
        atomic(DROP, guard_text(task))
    require(guard_owned(task), "保护标记归属异常")
    run("systemctl", "daemon-reload")
    check_dropins(service(), True)
    conditions = run("busctl", "get-property", "org.freedesktop.systemd1",
                     "/org/freedesktop/systemd1/unit/opsx_2eservice",
                     "org.freedesktop.systemd1.Unit", "Conditions")
    require(f'"ConditionPathExists" false true "{BLOCK}"' in conditions,
            "systemd 启动保护未加载")


def unprotect(task):
    require(guard_owned(task), "保护标记归属异常")
    DROP.unlink()
    sync(DROP.parent)
    run("systemctl", "daemon-reload")
    check_dropins(service())
    BLOCK.unlink()
    sync(BLOCK.parent)


def stopped(job, expected):
    require(guard_owned(job["id"]), "启动保护丢失")
    info = service()
    require(info["MainPID"] == "0" and info["ActiveState"] in ("inactive", "failed"),
            "服务仍在运行")
    no_other_server()
    cfg, _ = config(info, True)
    require(cfg == job["cfg"] and digest(BIN) == expected, "服务配置或程序漂移")
    identity, _ = site_data(Path(cfg["data-dir"]))
    require(identity["ca"] == job["ca"] and identity["schema"] == job["schema"],
            "停服后站点或数据库结构变化")


def verify(job, *, old=False, timeout=120):
    expected = job["old"] if old else job["sha"]
    target = job["schema"] if old else job["target"]
    deadline = time.monotonic() + timeout
    previous = None
    reason = "服务启动超时"
    while time.monotonic() < deadline:
        try:
            info = service()
            cfg, argv = config(info)
            if "cfg" in job:
                require(cfg == job["cfg"], "启动配置与任务不符")
            else:
                require(cfg["data-dir"] == str(DATA) and cfg["listen"] == job["listen"]
                        and cfg["advertise"] == job["advertise"], "首装参数不符")
            require(digest(BIN) == expected, "磁盘程序摘要异常")
            pid = process(info, argv, expected)
            identity, pem = site_data(Path(cfg["data-dir"]))
            if job.get("ca") and identity["ca"] != job["ca"]:
                raise Refused("启动了其他站点")
            require(identity["schema"] == target, "数据库尚未达到目标版本")
            leaf = ready(cfg, pem, old and job.get("legacy"))
            if previous == (pid, identity["ca"]):
                job.update(ca=identity["ca"], cfg=cfg, leaf=leaf)
                return
            previous = pid, identity["ca"]
            time.sleep(5)
        except (OSError, sqlite3.Error, Refused, http.client.HTTPException, ValueError) as e:
            if isinstance(e, Refused) and str(e) == "启动了其他站点":
                raise
            previous = None
            reason = str(e) if isinstance(e, Refused) else type(e).__name__
            time.sleep(2)
    raise Refused("未通过连续就绪检查：" + reason)


def finish(job):
    cfg = job["cfg"]
    now = online(Path(cfg["data-dir"]))
    pending = [node for node in job.get("online", {})
               if (now.get(node) or 0) < job["started_ms"]]
    if pending:
        phase(job, "nodes_pending", pending=pending)
        return
    save(SITE, dict(channel="development", data=cfg["data-dir"], ca=job["ca"],
                    sha=job["sha"], version=job["version"], commit=job["commit"]))
    phase(job, "done", pending=[])


def replace(job, req, candidate, directory):
    repair = req["plan"]["kind"] == "repair"
    task = job["id"]
    old = req["plan"]["old"]
    stage = BIN.with_name(".opsx-" + secrets.token_hex(8))
    try:
        copy_checked(candidate, stage, req["sha"], req["size"], 0o755)
        copy_checked(BIN, directory / "previous", old, BIN.stat().st_size, 0o600)
        if repair:
            phase(job, "repairing")
            protect(task)
            run("systemctl", "stop", "opsx", timeout=120)
            stopped(job, old)
        report = inspect(candidate, req, directory)
        archive = Path(report["Backup"])
        sync(archive)
        sync(directory)
        job["backups"].append(dict(path=str(archive), sha=digest(archive), binary=old,
                                   time=int(time.time()), schema=job["schema"]))
        if not repair:
            # The service stays up throughout backup. Recheck before the stop.
            cfg, argv = config(service())
            require(cfg == job["cfg"] and digest(BIN) == old, "备份期间服务配置或程序变化")
            require(process(service(), argv, old) == req["plan"]["pid"], "原进程发生变化")
            identity, pem = site_data(Path(cfg["data-dir"]))
            require(identity["ca"] == job["ca"], "站点变化")
            ready(cfg, pem, job["legacy"])
            inspect(candidate, req)
            phase(job, "stopping", online=online(Path(cfg["data-dir"])))
            protect(task)
            run("systemctl", "stop", "opsx", timeout=120)
        stopped(job, old)
        inspect(candidate, req)
        check_binary(stage, req["sha"])
        # Once replacement intent is durable the new binary could migrate
        # SQLite. Never infer that restarting the old binary is safe again.
        phase(job, "replacing", sha=req["sha"], commit=req["commit"],
              version=report["Version"], target=report["TargetSchema"])
        os.replace(stage, BIN)
        sync(BIN.parent)
        stopped(job, job["sha"])
        check_binary(BIN, job["sha"])
        phase(job, "starting")
        unprotect(task)
    finally:
        if stage.exists():
            stage.unlink()


def execute(req, stage):
    plan = req["plan"]
    require(preview(*req["args"]) == plan, "预览后站点发生变化")
    candidate = stage / "opsx"
    report = inspect(candidate, req)
    task = req["task"]
    folder = job_dir(task)
    repair = plan["kind"] == "repair"
    if repair:
        job = latest()
        job.update(operator=req["operator"], schema=report["Schema"])
        directory = folder / ("repair-" + secrets.token_hex(6))
    else:
        job = dict(plan, id=task, history=[], backups=[], sha=req["sha"], commit=req["commit"],
                   operator=req["operator"], version=report["Version"], target=report["TargetSchema"],
                   legacy=plan["kind"] == "adopt", unknown=req["unknown"],
                   tunnels_confirmed=plan["kind"] != "install")
        directory = folder
    ensure_dir(directory)
    if not repair:
        phase(job, "preparing")
        save(LATEST, task)
    try:
        if plan["kind"] == "install":
            phase(job, "installing")
            args = [candidate, "install", "--listen", plan["listen"], "--advertise", plan["advertise"]]
            if plan["agent"]:
                args.append("--co-located")
            run(*args)
            check_binary(BIN, job["sha"])
            sync(BIN)
            sync(BIN.parent)
            phase(job, "starting")
        else:
            replace(job, req, candidate, directory)
        phase(job, "verifying", started_ms=int(time.time() * 1000))
        run("systemctl", "start", "opsx", timeout=120)
        verify(job)
        finish(job)
    except Exception as exc:
        job["error"] = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        if job["phase"] == "preparing":
            phase(job, "aborted")
        elif job["phase"] == "stopping" and not repair:
            # Only this live executor can prove it never attempted a rename.
            stopped(job, plan["old"])
            inspect(candidate, req)
            phase(job, "restarting_old")
            unprotect(task)
            run("systemctl", "start", "opsx")
            verify(job, old=True)
            phase(job, "aborted")
        elif job["phase"] == "verifying":
            phase(job, "failed")
            protect(task)
            run("systemctl", "stop", "opsx", timeout=120)
        else:
            phase(job, job["phase"])
        raise


def status(task):
    job = latest() if task == "-" else read(job_dir(task) / "task.json")
    if not job:
        print("尚无部署任务")
        return
    folder = job_dir(job["id"])
    print("任务", job["id"], job["phase"], job["version"], job["commit"])
    info = service()
    pid = info["MainPID"]
    print("目标", job["sha"], "控制面 PID", pid, "启动保护", os.path.lexists(BLOCK))
    if int(pid):
        print("进程", digest(Path("/proc") / pid / "exe"))
    state = properties("opsx-deploy-" + job["id"] + ".service", ["ActiveState"])["ActiveState"]
    print("执行单元", state)
    if BIN.exists():
        print("磁盘", digest(BIN))
    print("维护记录", folder, run("du", "-sh", folder).split()[0])
    for entry in job["backups"]:
        print("备份", entry["path"], entry["sha"])
    if job.get("error"):
        print("上次异常", job["error"])
    if job["phase"] == "nodes_pending":
        print("控制面已就绪，节点待恢复", json.dumps(job["pending"]))
        print("重建反向隧道并核对回连后执行 --reconcile", job["id"])
    elif job["phase"] == "done":
        cfg = job["cfg"]
        print("本次验收通过 https://" + cfg["advertise"].split(",")[0], "CA", job["ca"], "TLS", job["leaf"])
        if (job["kind"] == "install" and info["ActiveState"] == "active"
                and job["id"] == read(LATEST) and not site_data(Path(cfg["data-dir"]))[0]["initialized"]):
            print("核对 TLS 指纹后在 SSH 终端生成一次性令牌，访问 /init：")
            print(f"sudo env -u OPSX_META_DSN -u OPSX_MASTER_KEY {BIN} init-token --data-dir {cfg['data-dir']}")
            print("初始化后在未占用的路径导出加密托管文件：")
            print(f"sudo env -u OPSX_MASTER_KEY {BIN} key-export --master-key-file {cfg['master-key-file']} "
                  "--output /root/opsx-master-key-custody.enc")
    elif state not in ("active", "activating") and job["phase"] in ("failed", "replacing", "starting", "verifying", "repairing"):
        print("请核对现场，禁止直接回退或覆盖数据库。")
        if "cfg" in job and "ca" in job:
            print("已确认的程序切换故障可向前修复 --repair", job["id"])
    return job


def reconcile(task, operator):
    with locked():
        job = latest()
        require(job and job["id"] == task, "请核对最近的任务号")
        require(not os.path.lexists(BLOCK) and not os.path.lexists(DROP), "不可在保护期间结案")
        require(job["phase"] in ("nodes_pending", "verifying", "starting"), "当前阶段不允许结案")
        if os.path.lexists(SITE):
            site = read(SITE)
            require(site["channel"] == "development" and site["ca"] == job["ca"]
                    and site["data"] == job["cfg"]["data-dir"]
                    and site["sha"] in (job.get("old"), job["sha"]), "渠道记录不一致")
        confirm("仅复核结果，不切换程序。输入 yes 确认")
        verify(job, timeout=15)
        job["operator"] = operator
        finish(job)
        status(task)
        require(job["phase"] == "done", "节点尚未全部回连")


def apply(task, listen, advertise, expected, history, commit, sha, size, upload):
    args = [task, listen, advertise]
    plan = preview(*args)
    require(fingerprint(plan) == expected, "预检后主机发生变化，请重新检查")
    kind = plan["kind"]
    require(re.fullmatch(r"/tmp/opsx\.[A-Za-z0-9]{12}", upload), "临时路径异常")
    if kind == "adopt":
        confirm("仅接管经原交付记录证实的开发站点，请从原站点独立核对并输入完整 CA 指纹",
                plan["ca"])
    if history == "unknown":
        confirm("无法确定 Git 先后关系，请核实来源，输入 yes 确认无降级")
    if kind == "update" and sha == plan["old"]:
        with locked():
            require(preview(*args) == plan, "主机状态已变更")
        print("已是目标版本，服务健康，不备份、不重启")
        return
    if kind != "install":
        confirm("已暂停写操作，已核对 /api/v1/ssh-tunnels、跳板路径和凭据，能按原端口重建。输入 yes 确认")
    confirm("将安装并启动控制面，输入 yes 确认" if kind == "install" else
            "升级会中断控制面，保留快照但不自动恢复数据库。输入 yes 确认")
    if task == "-":
        task = secrets.token_hex(8)
    req = dict(args=args, task=task, plan=plan, sha=sha, commit=commit,
               size=int(size), operator=os.environ.get("SUDO_USER", "root"))
    stage = None
    launched = False
    try:
        with locked():
            require(preview(*args) == plan, "确认后站点发生变化")
            space(ROOT, int(size) * 2)
            stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=ROOT))
            candidate = stage / "opsx"
            copy_checked(Path(upload), candidate, sha, req["size"], 0o700)
            inspect(candidate, req)
            if req["unknown"]:
                confirm("上述 Agent 版本未知，已核实兼容风险，输入 yes 继续")
            if kind == "adopt" and sha == plan["old"]:
                print("已是目标版本，不重启，未变更渠道记录")
                return
            save(stage / "request.json", req)
            atomic(stage / "worker.py", SOURCE)
        print("任务", task, "请用 --status", task, "查询", flush=True)
        # The system manager owns the worker. SSH disconnection can only
        # interrupt this waiter. Never delete a dispatched worker's files.
        unit = "opsx-deploy-" + task
        p = subprocess.Popen(["systemd-run", "--quiet", "--wait", "--collect", "--unit=" + unit,
                              "/usr/bin/python3", "-I", str(stage / "worker.py"), "worker"],
                             env=CLEAN)
        launched = True
        result = p.wait()
        if (job_dir(task) / "task.json").exists():
            job = status(task)
            require(result == 0 and job["phase"] == "done", "任务未全部完成，请核对上述状态")
        else:
            raise Refused("任务启动或最终准入失败，原服务未切换")
    finally:
        if stage and not launched:
            shutil.rmtree(stage)


def main(action, *args):
    os.umask(0o077)
    require(os.geteuid() == 0, "需要 root 或 sudo")
    if action == "worker":
        stage = Path(__file__).parent
        try:
            with locked():
                execute(read(stage / "request.json"), stage)
        finally:
            shutil.rmtree(stage)
    elif action == "check":
        plan = preview(*args)
        cfg = plan.get("cfg", plan)
        print("计划", plan["kind"], "· linux/" + plan["arch"], "· 监听", cfg["listen"],
              "· 通告", cfg["advertise"])
        if "cfg" in plan:
            print("当前版本", plan.get("version", "未知"), plan["current"], "PID", plan.get("pid", "-"))
            print("程序 SHA-256", plan["old"], "站点 CA", plan["ca"])
            print("SQLite", cfg["data-dir"], "结构版本", plan["schema"], "主密钥", cfg["master-key-file"])
        print("OPSX_PLAN", plan["arch"], fingerprint(plan), plan["current"], plan["kind"])
    elif action == "status":
        status(*args)
    elif action == "reconcile":
        reconcile(*args, operator=os.environ.get("SUDO_USER", "root"))
    elif action == "apply":
        apply(*args)
    else:
        raise Refused("未知操作")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (Refused, OSError, sqlite3.Error, ValueError, KeyError, subprocess.SubprocessError,
            http.client.HTTPException) as error:
        message = str(error) if isinstance(error, (Refused, OSError, sqlite3.Error)) else type(error).__name__
        sys.exit("OpsX: " + message)
