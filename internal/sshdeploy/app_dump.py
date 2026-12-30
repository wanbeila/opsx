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

"""Read each declared member through a pinned descriptor; never follow links."""

import io
import tarfile

MAX_MEMBERS = 10000
MAX_ARCHIVE = 256 << 20
MAX_FILE = 64 << 20
MAX_CONFIG = 64 << 10
FORBIDDEN = (".key", ".pem", ".p12", ".pfx", ".sqlite", ".db", ".ibd", ".rdb")


def check_member_path(name, directory=False):
    parts = name.split("/")
    check(len(name.encode()) + int(directory) <= 100 and len(parts) <= 32)
    check("\\" not in name and not re.search(r"[\x00-\x1f\x7f-\x9f]", name))
    for part in parts:
        check(part and not part.startswith(".") and part.lower() not in ("pg_version", "ibdata1")
              and not part.lower().endswith(FORBIDDEN))


def check_member_metadata(mode, uid, gid, mtime, size):
    check(0 <= mode <= 0o777 and 0 <= uid <= 2097151 and 0 <= gid <= 2097151 and
          0 <= mtime < 2**33 and 0 <= size <= MAX_FILE)


class CheckedReader:
    """Hash exactly what tarfile reads, retaining a split PEM marker."""
    tokens = re.compile(rb"-----BEGIN |PRIVATE KEY-----|[\r\n]")

    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()
        self.tail = b""
        self.in_header = False

    def read(self, n):
        data = self.stream.read(n)
        sample = self.tail + data
        if self.in_header or b"-----BEGIN " in sample:
            for match in self.tokens.finditer(sample):
                token = match.group()
                check(not (self.in_header and token == b"PRIVATE KEY-----"))
                self.in_header = token == b"-----BEGIN "
        self.tail = sample[-15:]  # One less than the longest token.
        self.digest.update(data)
        return data


def scan_app(src, conf, html, pins, archive=None, expected=None):
    entries = {}
    total = 1024  # scope header and data
    links = []

    def visit(parent, name, path, pin=None):
        nonlocal total
        check(len(entries) < MAX_MEMBERS - 1 and path not in entries)
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        directory = stat.S_ISDIR(info.st_mode)
        regular = stat.S_ISREG(info.st_mode)
        link = stat.S_ISLNK(info.st_mode)
        check(directory or ((regular or link) and info.st_nlink == 1))
        check(pin is None or file_identity(info) == pin)
        check_member_path(path, directory)
        member = tarfile.TarInfo(path)
        member.mode = stat.S_IMODE(info.st_mode)
        member.uid, member.gid = info.st_uid, info.st_gid
        member.mtime = info.st_mtime_ns // 1000000000
        member.size = info.st_size if regular else 0
        check_member_metadata(member.mode, member.uid, member.gid, member.mtime, member.size)
        if path == "config/default.conf":
            check(regular and member.size <= MAX_CONFIG)
        if path == "html":
            check(directory)
        total += 512 + (member.size + 511) // 512 * 512
        check((total + 1024 + 10239) // 10240 * 10240 <= MAX_ARCHIVE)
        before = snapshot(info)
        if expected is not None:
            check(path in expected and expected[path][0] == before)
        fd = open_member(parent, name, info)
        try:
            mount = mount_id(fd)
            check(snapshot(os.fstat(fd)) == before and mount == mount_id(parent))
            if expected is not None:
                check(mount == expected[path][3])
            if link:
                check(not os.listxattr(f"/proc/self/fd/{parent}/{name}", follow_symlinks=False))
                member.type = tarfile.SYMTYPE
                member.linkname = os.readlink(name, dir_fd=parent)
                check_member_path(member.linkname)
                links.append(os.path.join(os.path.dirname(path), member.linkname))
            else:
                check(not os.listxattr(fd))
            if directory:
                member.type = tarfile.DIRTYPE
            digest = ""
            if regular:
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    reader = CheckedReader(stream)
                    if archive is not None:
                        archive.addfile(member, reader)
                    else:
                        left = member.size
                        while left:
                            data = reader.read(min(left, 65536))
                            check(data)
                            left -= len(data)
                    check(not reader.read(1))
                    digest = reader.digest.hexdigest()
                    if path == "config/default.conf" and digest != src["ConfigSHA256"]:
                        raise ConfigMismatch()
            elif archive is not None:
                archive.addfile(member)
            entries[path] = (before, digest, member.linkname, mount)
            if directory:
                with os.scandir(fd) as listing:
                    for child in listing:
                        visit(fd, child.name, path + "/" + child.name)
            check(snapshot(os.fstat(fd)) == before and
                  snapshot(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before)
        finally:
            os.close(fd)

    for source, path in ((conf, "config/default.conf"), (html, "html")):
        fd = open_path(os.path.dirname(source))
        try:
            visit(fd, os.path.basename(source), path, pins[source])
        finally:
            os.close(fd)
    for target in links:
        check(target in entries and stat.S_ISREG(entries[target][0][2]))
    check(expected is None or entries == expected)
    return entries


def dump_app(src, out):
    check(src["Fingerprint"])
    pins = {}
    identity = inspect_app(src, pins)
    _, conf, html = identity
    initial = scan_app(src, conf, html, pins)
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.USTAR_FORMAT,
                      encoding="utf-8", errors="strict") as archive:
        scope = src["Scope"].encode("ascii")
        marker = tarfile.TarInfo("opsx.scope")
        marker.size = len(scope)
        archive.addfile(marker, io.BytesIO(scope))
        scan_app(src, conf, html, pins, archive, initial)
    scan_app(src, conf, html, pins, expected=initial)
    check(inspect_app(src) == identity)
