# Copyright 2026 The opsx Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Receive, preflight and restore a single restricted USTAR archive."""

import secrets
import select
import signal
import time
from contextlib import ExitStack
from typing import NamedTuple

BASE = "/var/lib/opsx-app-restores"
ROOT_UID = 0
OWNER = ".opsx-owner.json"
CONFIG_FILE = "config/default.conf"


class RestoreControl:
    """Fail closed on EOF, unsolicited input, silence, or an expired budget."""

    def __init__(self, inp, timeout_ms):
        check(0 < timeout_ms <= 3600000)
        self.inp = inp
        self.refresh = 0
        self.deadline = time.monotonic() + timeout_ms / 1000
        signal.signal(signal.SIGALRM, self.expired)
        signal.setitimer(signal.ITIMER_REAL, timeout_ms / 1000)

    @staticmethod
    def expired(*_):
        raise TimeoutError()

    def guard(self, fresh=False):
        # Unbuffered stdin is idle between replies. EOF is readable too.
        check(not select.select([self.inp], [], [], 0)[0])
        start = time.monotonic()
        check(start < self.deadline)
        if not fresh and start < self.refresh:
            return
        # Bound the entire round trip, not just the first byte. Start both
        # timers before sending so delayed replies cannot extend either one.
        nonce = secrets.token_bytes(16)
        limit = min(self.deadline, start + 2)
        signal.setitimer(signal.ITIMER_REAL, max(0.000001, limit - time.monotonic()))
        sys.stdout.buffer.write(b"?" + nonce)
        sys.stdout.buffer.flush()
        reply = b""
        while len(reply) < 20:
            chunk = self.inp.read(20 - len(reply))
            check(chunk)
            reply += chunk
        check(reply[:16] == nonce)
        self.deadline = min(self.deadline, start + int.from_bytes(reply[16:], "big") / 1000)
        now = time.monotonic()
        check(now < min(limit, self.deadline) and not select.select([self.inp], [], [], 0)[0])
        signal.setitimer(signal.ITIMER_REAL, self.deadline - now)
        self.refresh = start + 0.5


class Member(NamedTuple):
    kind: str
    mode: int
    uid: int
    gid: int
    mtime: int
    size: int
    link: str
    offset: int
    digest: str


def octal(field):
    check(field[-1] == 0 and all(48 <= b <= 55 for b in field[:-1]))
    return int(field[:-1], 8)


def text(field):
    value = field.rstrip(b"\0").decode("utf-8")
    check(not re.search(r"[\x00-\x1f\x7f-\x9f]", value))
    return value


def parse_header(h):
    check(len(h) == 512 and h[257:265] == b"ustar\x0000" and not any(h[345:]))
    check(h[155] == 32 and octal(h[148:155]) == sum(h[:148]) + 256 + sum(h[156:]))
    for dev in (h[329:337], h[337:345]):
        check(not any(dev) or octal(dev) == 0)
    text(h[265:297])
    text(h[297:329])
    name, link = text(h[:100]), text(h[157:257])
    mode, uid, gid = octal(h[100:108]), octal(h[108:116]), octal(h[116:124])
    size, mtime = octal(h[124:136]), octal(h[136:148])
    check_member_metadata(mode, uid, gid, mtime, size)
    kind = chr(h[156])
    check(kind in ("0", "5", "2") and (kind == "0" or not size))
    if kind == "5":
        check(name.endswith("/"))
        name = name[:-1]
    check_member_path(name, kind == "5")
    if kind == "2":
        check_member_path(link)
    else:
        check(not link)
    return name, kind, mode, uid, gid, mtime, size, link


def preflight(src, stream):
    # Raw headers and exact record padding, matching apparchive.Check. Use
    # only the validated offsets below, never an extractor's path handling.
    members = {}
    stream.seek(0)
    while (header := stream.read(512)) != bytes(512):
        name, kind, mode, uid, gid, mtime, size, link = parse_header(header)
        check(len(members) < MAX_MEMBERS and name not in members)
        offset = stream.tell()
        if not members:
            scope = src["Scope"].encode("ascii")
            check(name == "opsx.scope" and kind == "0" and size == len(scope))
            check(stream.read(size) == scope)
        elif len(members) == 1:
            check(name == CONFIG_FILE and kind == "0" and size <= MAX_CONFIG)
        elif len(members) == 2:
            check(name == "html" and kind == "5")
        else:
            parent = os.path.dirname(name)
            check(name.startswith("html/") and parent in members and members[parent].kind == "5")
        digest = ""
        if kind == "0" and members:
            reader = CheckedReader(stream)
            left = size
            while left:
                chunk = reader.read(min(left, 65536))
                check(chunk)
                left -= len(chunk)
            digest = reader.digest.hexdigest()
            if name == CONFIG_FILE and digest != src["ConfigSHA256"]:
                raise ConfigMismatch()
        members[name] = Member(kind, mode, uid, gid, mtime, size, link, offset, digest)
        pad = -size % 512
        check(stream.read(pad) == bytes(pad))

    check(len(members) >= 3 and stream.read(512) == bytes(512))
    pad = -stream.tell() % 10240
    check(stream.read(pad) == bytes(pad) and not stream.read(1))
    for name, m in members.items():
        if m.link:
            target = os.path.join(os.path.dirname(name), m.link)
            check(target in members and members[target].kind == "0")
    del members["opsx.scope"]
    return members


def capacity(fd, size, count):
    v = os.fstatvfs(fd)
    check(v.f_frsize > 0 and v.f_bavail > (size + v.f_frsize - 1) // v.f_frsize + count
          and v.f_favail > count)


def create_file(parent, name):
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    return os.fdopen(fd, "w+b")


def receive(parent, req, inp, stack):
    size = req["SizeBytes"]
    capacity(parent, size, 1)
    # Unlink our own inode before receiving any bytes. Closing the pinned
    # descriptor also reclaims the staging file on interruption.
    name = ".receive-" + secrets.token_hex(16)
    stream = stack.enter_context(create_file(parent, name))
    info = os.fstat(stream.fileno())
    check(info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
    check(os.path.samestat(info, os.stat(name, dir_fd=parent, follow_symlinks=False)))
    os.unlink(name, dir_fd=parent)
    left = size
    while left:
        chunk = inp.read(min(left, 65536))
        check(chunk and len(chunk) <= left)
        check(stream.write(chunk) == len(chunk))
        left -= len(chunk)
    stream.flush()
    check(os.fstat(stream.fileno()).st_size == size)
    return stream


def check_staged(stream, req):
    stream.seek(0)
    digest = hashlib.sha256()
    while chunk := stream.read(65536):
        digest.update(chunk)
    check(stream.tell() == req["SizeBytes"] and digest.hexdigest() == req["SHA256"].lower())


def keep(stack, fd):
    stack.callback(os.close, fd)
    return fd


def private_dir(fd):
    info = os.fstat(fd)
    check(info.st_uid == ROOT_UID and stat.S_IMODE(info.st_mode) == 0o700)


def new_dir(parent, name, stack, shared=False):
    try:
        os.mkdir(name, 0o700, dir_fd=parent)
    except FileExistsError:
        if not shared:
            raise
    fd = keep(stack, os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent))
    check(mount_id(fd) == mount_id(parent))
    private_dir(fd)
    if not shared:
        check(not os.listdir(fd))
    return fd


def check_pin(path, fd):
    current = open_path(path)
    try:
        check(os.path.samestat(os.fstat(current), os.fstat(fd)) and mount_id(current) == mount_id(fd))
    finally:
        os.close(current)


def unused(paths, sources):
    for path in paths:
        check(all(not overlaps(path, source) for source in sources))
    check_exclusive(None, check_mounts(*paths))


def check_volume(name, labels, docker_root):
    v = json.loads(docker("volume", "inspect", "--format", "{{json .}}", name))
    check(v["Name"] == name and v["Driver"] == "local" and v["Scope"] == "local" and
          v["Options"] in (None, {}) and v["CreatedAt"] and
          all(v["Labels"].get(k) == value for k, value in labels.items()))
    path = v["Mountpoint"]
    check(path.startswith(docker_root + "/") and os.path.normpath(path) == path)
    check(not docker("ps", "-aq", "--no-trunc", "--filter", "volume=" + name))
    return path, v["CreatedAt"]


def apply_metadata(fd, m):
    os.fchown(fd, m.uid, m.gid)
    os.fchmod(fd, m.mode)
    os.utime(fd, (m.mtime, m.mtime))


def restore_tree(stream, members, config, site, control):
    # Keep descriptors proportional to depth, not to the number of members.
    # Check each directory identity again on the links/metadata pass.
    children = {}
    pins = {"html": file_identity(os.fstat(site))}
    for name in members:
        children.setdefault(os.path.dirname(name), []).append(name)

    def populate(parent, prefix, finish):
        for path in children.get(prefix, ()):
            control.guard()
            name, m = os.path.basename(path), members[path]
            if m.kind == "5":
                with ExitStack() as stack:
                    if finish:
                        fd = keep(stack, os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                                 dir_fd=parent))
                        check(file_identity(os.fstat(fd)) == pins[path] and mount_id(fd) == mount_id(parent))
                    else:
                        fd = new_dir(parent, name, stack)
                        pins[path] = file_identity(os.fstat(fd))
                    populate(fd, path, finish)
                    if finish:
                        control.guard()
                        apply_metadata(fd, m)
            elif m.kind == "0" and not finish:
                stream.seek(m.offset)
                with create_file(parent, name) as out:
                    pins[path] = file_identity(os.fstat(out.fileno()))
                    left = m.size
                    while left:
                        chunk = stream.read(min(left, 65536))
                        control.guard()
                        check(chunk and out.write(chunk) == len(chunk))
                        left -= len(chunk)
                    out.flush()
                    control.guard()
                    apply_metadata(out.fileno(), m)
                    # Cached readback alone can hide delayed allocation errors.
                    os.fsync(out.fileno())
            elif m.kind == "2" and finish:
                os.symlink(m.link, name, dir_fd=parent)
                pins[path] = file_identity(os.stat(name, dir_fd=parent, follow_symlinks=False))
                os.chown(name, m.uid, m.gid, dir_fd=parent, follow_symlinks=False)
                os.utime(name, (m.mtime, m.mtime), dir_fd=parent, follow_symlinks=False)

    populate(config, "config", False)
    populate(site, "html", False)
    populate(site, "html", True)
    control.guard()
    apply_metadata(site, members["html"])
    return pins


def verify_restore(src, members, pins, conf, html):
    # Reuse the exporter's independent descriptor walk. It validates types,
    # links, limits and content, including unexpected or missing descendants.
    roots = {conf: pins[CONFIG_FILE], html: pins["html"]}
    actual = scan_app(src, conf, html, roots)
    check(actual.keys() == members.keys())
    kinds = {"0": stat.S_IFREG, "2": stat.S_IFLNK, "5": stat.S_IFDIR}
    for name, m in members.items():
        info, digest, link, _ = actual[name]
        check(info[:2] == pins[name] and info[2] == (kinds[m.kind] | m.mode))
        check(info[4:6] == (m.uid, m.gid) and info[7] == m.mtime * 1000000000)
        check((m.kind != "0" or info[6] == m.size) and digest == m.digest and link == m.link)
    scan_app(src, conf, html, roots, expected=actual)


def restore_app(src, req, inp):
    control = RestoreControl(inp, req["TimeoutMS"])
    target, size = req["Target"], req["SizeBytes"]
    check(src["Fingerprint"] and re.fullmatch("[a-z][a-z0-9-]{0,31}", target))
    check(0 < size <= MAX_ARCHIVE and size % 10240 == 0 and re.fullmatch("[0-9a-fA-F]{64}", req["SHA256"]))
    for value in (req["BackupID"], src["DeploymentID"]):
        check(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}", value))
    check(src["Scope"] in ("nginx_bind", "nginx_volume"))
    dest = BASE + "/" + target
    volume = "opsx-app-restore-" + target if src["Scope"] == "nginx_volume" else ""
    identity = inspect_app(src)
    sources = (src["Dir"], *identity[1:])
    check(all(not overlaps(BASE, path) for path in sources))
    check_mounts(BASE)
    unused([dest], sources)
    with ExitStack() as stack:
        parent = keep(stack, open_path(os.path.dirname(BASE)))
        base = new_dir(parent, os.path.basename(BASE), stack, shared=True)
        stream = receive(base, req, inp, stack)
        members = preflight(src, stream)
        check_staged(stream, req)
        check(inspect_app(src) == identity)
        check_mounts(BASE)
        unused([dest], sources)
        check_pin(BASE, base)
        private_dir(base)
        capacity(base, size, len(members) + 3)
        html = dest + "/html"
        if volume:
            check(not docker("volume", "ls", "-q", "--filter", "name=^" + volume + "$"))
            docker_root = docker("info", "--format", "{{.DockerRootDir}}")
            pool = keep(stack, open_path(docker_root))
            capacity(pool, size, len(members) + 2)

        control.guard(fresh=True)
        root = new_dir(base, target, stack)
        owner = dict(operation=secrets.token_hex(16), source=src["DeploymentID"],
                     backup=req["BackupID"], scope=src["Scope"], target=target)
        record = json.dumps(owner, sort_keys=True).encode()
        control.guard()
        with create_file(root, OWNER) as out:
            out.write(record)
            out.flush()
            os.fsync(out.fileno())
            owner_info = os.fstat(out.fileno())
            check(owner_info.st_uid == ROOT_UID and stat.S_IMODE(owner_info.st_mode) == 0o600)
        paths = [dest]
        if volume:
            labels = {"opsx.app." + key: owner[key] for key in ("operation", "backup", "source")}
            args = ["volume", "create", "--driver", "local"]
            for key, value in labels.items():
                args.extend(["--label", key + "=" + value])
            control.guard(fresh=True)
            check(docker(*args, volume) == volume)
            html, created = check_volume(volume, labels, docker_root)
            check(not overlaps(BASE, html))
            unused([html], sources)
            paths.append(html)
            site = keep(stack, open_path(html))
            check(os.fstat(site).st_uid == ROOT_UID and not os.listdir(site))
            capacity(site, size, len(members))
        else:
            control.guard()
            site = new_dir(root, "html", stack)
        control.guard()
        config = new_dir(root, "config", stack)

        def check_target():
            check(inspect_app(src) == identity)
            unused(paths, sources)
            if volume:
                check_pin(docker_root, pool)
                check(check_volume(volume, labels, docker_root) == (html, created))
            for path, fd in ((BASE, base), (dest, root), (dest + "/config", config), (html, site)):
                check_pin(path, fd)
            for fd in (base, root, config):
                private_dir(fd)
            check(snapshot(os.stat(OWNER, dir_fd=root, follow_symlinks=False)) == snapshot(owner_info))
            check(read_fixed(dest + "/" + OWNER) == (record, file_identity(owner_info)))

        check_target()
        check(not os.listdir(site))
        control.guard(fresh=True)
        pins = restore_tree(stream, members, config, site, control)
        check_target()
        check(set(os.listdir(root)) == ({OWNER, "config"} if volume else {OWNER, "config", "html"}))
        check(os.listdir(config) == ["default.conf"])
        verify_restore(src, members, pins, dest + "/" + CONFIG_FILE, html)
        check_target()
        control.guard(fresh=True)
