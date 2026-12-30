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

"""Fixed, read-only checks shared by the Nginx backup operations."""

import hashlib
import json
import os
import re
import stat
import subprocess
import sys


def require_platform():
    if (sys.version_info < (3, 10) or sys.platform != "linux" or
            not {os.open, os.stat, os.readlink} <= os.supports_dir_fd or
            os.scandir not in os.supports_fd or not hasattr(os, "listxattr") or
            not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_PATH")):
        sys.exit(80)
    try:
        with open("/proc/self/mountinfo", "rb") as stream:
            if not stream.readline():
                sys.exit(80)
            mount_id(stream.fileno())
    except (OSError, ValueError):
        sys.exit(80)


class ConfigMismatch(ValueError):
    pass


def check(condition):
    if not condition:
        raise ValueError("source mismatch")


def docker(*args):
    result = subprocess.run(["docker", *args], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=10, check=True)
    check(not result.stderr)
    return result.stdout.decode().strip()


def mount_table(pid="self"):
    def unescape(value):
        return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)

    with open(f"/proc/{pid}/mountinfo", encoding="utf-8", errors="surrogateescape") as stream:
        rows = [line.split() for line in stream]
    check(rows)
    return [(row[2], unescape(row[3]), unescape(row[4])) for row in rows]


def overlaps(a, b):
    return os.path.commonpath([a, b]) in (a, b)


def check_mounts(*paths):
    mounts = mount_table()
    roots = {}
    for path in paths:
        # No mount on/below a declared root. Walk through independent
        # filesystems (e.g. /data), never a bind alias in the ancestry.
        parents = []
        for device, root, point in mounts:
            if overlaps(path, point):
                check(point != path and not point.startswith(path + "/"))
                check(point == "/" or root == "/")
                parents.append((device, root, point))
        device, root, point = max(parents, key=lambda row: len(row[2]))
        # Reject the reverse alias too: a different path bound to this
        # tree or a subtree still exposes the same files to other users.
        physical = os.path.join(root, os.path.relpath(path, point))
        roots[path] = (device, physical)
        for dev, other, dest in mounts:
            if dev == device and dest != point:
                check(not overlaps(physical, other))
    return roots


def mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        for line in stream:
            if line.startswith("mnt_id:"):
                return int(line.split()[1])
    sys.exit(80)


def open_member(parent, name, info):
    # O_PATH identifies even a swapped-in device without opening it for I/O.
    # Reopen the pinned inode only after checking the type and mount.
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        check(snapshot(os.fstat(fd)) == snapshot(info) and mount_id(fd) == mount_id(parent))
        if stat.S_ISLNK(info.st_mode):
            return os.dup(fd)
        flags = os.O_DIRECTORY if stat.S_ISDIR(info.st_mode) else os.O_NONBLOCK
        return os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | flags)
    finally:
        os.close(fd)


def snapshot(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def open_path(path, directory=True, root="/"):
    """Return a caller-owned fd, never following a link below root."""
    check(path.startswith("/") and not path.startswith("//") and path != "/" and
          os.path.normpath(path) == path)
    flags = os.O_RDONLY | os.O_DIRECTORY
    fd = os.open(root, flags)
    try:
        parts = path[1:].split("/")
        for i, part in enumerate(parts):
            mode = flags if directory or i < len(parts) - 1 else os.O_RDONLY | os.O_NONBLOCK
            if mode != flags:
                info = os.stat(part, dir_fd=fd, follow_symlinks=False)
                check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            if mode != flags and root == "/" and hasattr(os, "O_PATH"):
                child = open_member(fd, part, info)
            else:
                child = os.open(part, mode | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        if not directory:
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        return fd
    except BaseException:
        os.close(fd)
        raise


CONFIG = "/etc/nginx/conf.d/default.conf"
SITE = "/usr/share/nginx/html"


def container_stat(pid, path):
    fd = open_path(path, path == SITE, f"/proc/{pid}/root")
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def file_identity(info):
    return info.st_dev, info.st_ino


def read_fixed(path):
    with os.fdopen(open_path(path, False), "rb") as stream:
        before = os.fstat(stream.fileno())
        check(before.st_size <= 4096)
        body = stream.read(4097)
        after = os.fstat(stream.fileno())
        check(len(body) == before.st_size and before.st_ctime_ns == after.st_ctime_ns)
        return body, file_identity(after)


# Do not request environment variables or commands from the engine.
CONTAINER = """{"Id":{{json .Id}},"Image":{{json .Image}},"ImageRef":{{json .Config.Image}},
"Project":{{json (index .Config.Labels "com.docker.compose.project")}},
"Service":{{json (index .Config.Labels "com.docker.compose.service")}},
"Status":{{json .State.Status}},"Pid":{{json .State.Pid}},"Mounts":{{json .Mounts}}}"""


def project_container(project, image):
    cid = docker("ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project=" + project)
    check(re.fullmatch("[a-f0-9]{64}", cid))
    c = json.loads(docker("inspect", "--type", "container", "--format", CONTAINER, cid))
    check(c["Id"] == cid and c["Project"] == project and c["Service"] == "nginx" and
          c["Status"] == "running" and c["Pid"] > 0 and c["ImageRef"] == image and
          re.fullmatch("sha256:[a-f0-9]{64}", c["Image"]) and len(c["Mounts"]) == 2)
    return c


def site_volume(project, cid, site):
    name = project + "_site_html"
    check(site["Name"] == name and site["Driver"] == "local")
    check(docker("ps", "-aq", "--no-trunc", "--filter", "volume=" + name) == cid)
    v = json.loads(docker("volume", "inspect", "--format", "{{json .}}", name))
    check(v["Name"] == name and v["Driver"] == "local" and v["Scope"] == "local" and
          v["Options"] in (None, {}) and v["CreatedAt"] and
          v["Labels"]["com.docker.compose.project"] == project and
          v["Labels"]["com.docker.compose.volume"] == "site_html" and
          v["Mountpoint"] == site["Source"])
    return name, v["CreatedAt"]


PEER = ('{"Id":{{json .Id}},"Pid":{{json .State.Pid}},'
        '"Status":{{json .State.Status}},"Mounts":{{json .Mounts}}}')


def check_consumer(peer, roots):
    targets = set()
    for mount in peer["Mounts"] or []:
        if mount["Type"] in ("bind", "volume"):
            source = os.path.realpath(mount["Source"])
            check(all(not overlaps(source, path) for path in roots))
            targets.add(mount["Destination"])
    if peer["Pid"] == 0:
        check(peer["Status"] in ("created", "exited", "dead"))
        return

    # Docker's recorded Source can be stale after a rename. Linux exposes
    # the current mount root relative to its filesystem in each namespace.
    check(peer["Pid"] > 0)
    for dev, root, point in mount_table(peer["Pid"]):
        targets.discard(point)
        for device, physical in roots.values():
            if dev == device:
                check(not overlaps(root, physical))
    check(not targets)


def check_exclusive(cid, roots):
    ids = docker("ps", "-aq", "--no-trunc").splitlines()
    check(all(re.fullmatch("[a-f0-9]{64}", value) for value in ids))
    if cid is not None:  # A restore target must be unused even by the source.
        ids.remove(cid)
    for i in range(0, len(ids), 64):
        batch = ids[i:i+64]
        lines = docker("inspect", "--type", "container", "--format", PEER, *batch).splitlines()
        check(len(lines) == len(batch))
        for expected, line in zip(batch, lines):
            peer = json.loads(line)
            check(peer["Id"] == expected)
            check_consumer(peer, roots)


def inspect_app(src, pins=None):
    release = src["Dir"]
    project = os.path.basename(release)
    expected = f"OPSX_COMPOSE_PROJECT={project}\nOPSX_COMPOSE_FILE=docker-compose.yml\n"
    metadata = release + "/.opsx-compose.env"
    check_mounts(metadata)
    check(read_fixed(metadata)[0] == expected.encode())
    c = project_container(project, src["Image"])
    mounts = {m["Destination"]: m for m in c["Mounts"]}
    config, site = mounts[CONFIG], mounts[SITE]
    conf = release + "/shared/default.conf"
    html = site["Source"]
    if config["Type"] != "bind" or config["Source"] != conf or config["RW"] is not False:
        raise ConfigMismatch()
    check(site["RW"] is True)
    name = created = ""
    if src["Scope"] == "nginx_bind":
        check(site["Type"] == "bind" and html == src["DataDir"] + "/html")
    else:
        check(src["Scope"] == "nginx_volume" and site["Type"] == "volume")
        name, created = site_volume(project, c["Id"], site)
    check(not overlaps(html, release) and not overlaps(html, "/var/lib/opsx-app-restores"))
    roots = check_mounts(conf, html)
    for _, _, point in mount_table(c["Pid"]):
        check(not point.startswith(SITE + "/"))
    check_exclusive(c["Id"], roots)
    try:
        body, conf_id = read_fixed(conf)
        check(hashlib.sha256(body).hexdigest() == src["ConfigSHA256"] and
              file_identity(container_stat(c["Pid"], CONFIG)) == conf_id)
    except (OSError, ValueError):
        raise ConfigMismatch() from None
    fd = open_path(html)
    try:
        site_id = file_identity(os.fstat(fd))
        check(file_identity(container_stat(c["Pid"], SITE)) == site_id)
    finally:
        os.close(fd)

    # Mutable content and timestamps are checked during a scan, not pinned
    # across intentional site updates between scheduled backups.
    fields = ["nginx.files.v1", src["DeploymentID"], project, c["Id"], c["Image"], c["ImageRef"],
              src["Scope"], site["Type"], html, SITE, site_id, name, created,
              "bind", conf, CONFIG, conf_id, src["ConfigSHA256"]]
    digest = hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()
    check(not src["Fingerprint"] or src["Fingerprint"] == digest)
    if pins is not None:
        pins.update({conf: conf_id, html: site_id})
    return digest, conf, html
