// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sshdeploy

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/suaniao-tech/opsx/internal/apparchive"
)

// Substitute Docker and Linux-only metadata on the local filesystem. Keep the
// traversal, races, binary writer and Go reader real on both macOS and Linux.
const dumpFixture = `
import tempfile
from pathlib import Path

temp = tempfile.TemporaryDirectory()
root = Path(temp.name).resolve()
scope, case = sys.argv[1:]
site = root / ("opaque" if scope == "nginx_volume" else "html")
site.mkdir()
conf = root / "default.conf"
conf.write_bytes(b"synthetic")
src = dict(Fingerprint="a"*64, Scope=scope, ConfigSHA256=hashlib.sha256(b"synthetic").hexdigest())
def inspect_app(src, pins=None):
    if pins is not None:
        pins.update({str(p): file_identity(p.stat()) for p in (site, conf)})
        if case == "root":
            site.rename(root/"old")
            site.mkdir()
            (site/"other").write_bytes(b"outside")
    elif case == "fingerprint":
        raise ValueError("changed")
    return src["Fingerprint"], str(conf), str(site)

def mount_id(fd):
    if case == "remount" and count > 1:
        return 2
    return 2 if case == "mount" and os.fstat(fd).st_ino == item.stat().st_ino else 1

os.listxattr = lambda *a, **kw: ["system.posix_acl_access"] if case == "acl" else []
if sys.platform != "linux":
    # Linux O_PATH and /proc/self/fd are unavailable here.
    def open_member(parent, name, info):
        if stat.S_ISLNK(info.st_mode):
            return os.open(name, os.O_SYMLINK, dir_fd=parent)
        return os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)

item = site / "文件"
if case not in ("empty", "public"):
    (site/"dir").mkdir()
    (site/"dir"/"zero").touch()
    item.write_bytes(b"\0\xfftest")
    item.chmod(0o641)
    os.utime(item, (12345678,12345678))
    (site/"alias").symlink_to("文件")
if case == "public":
    item.write_bytes(b"-----END PRIVATE KEY-----")
elif case == "config":
    conf.write_bytes(b"untrusted")
elif case == "hard":
    os.link(item,site/"copy")
elif case == "special":
    os.mkfifo(site/"pipe")
elif case == "privilege":
    item.chmod(0o4755)
elif case == "size":
    with item.open("wb") as f:
        f.truncate(67108865)
elif case == "pem":
    item.write_bytes(b"A"*65510+b"-----BEGIN OPENSSH PRIVATE KEY-----")
elif case == "socket":
    import socket
    sock = socket.socket(socket.AF_UNIX)
    os.chdir(site)
    sock.bind("test.sock")
elif case == "capacity":
    MAX_ARCHIVE = 10239
elif case == "members":
    MAX_MEMBERS = 6
elif case == "depth":
    (site / ("x/" * 32)).mkdir(parents=True)
elif case == "nested":
    (site / "dir" / ".ssh").mkdir()
elif case.startswith("unsafe:"):
    (site / case[7:]).touch()
elif case.startswith("link:"):
    (site/"bad").symlink_to(case[5:])
elif case == "long":
    (site/("x"*96)).touch()

original_scan = scan_app
count = 0
def scan_app(*args, **kw):
    global count
    count += 1
    if case == "rewrite"+str(count):
        item.write_bytes(b"secret")
        os.utime(item, (12345678,12345678))
    if count == 2 and case == "replace":
        item.rename(root/"old")
        item.write_bytes(b"outside")
    if count == 3 and case == "added":
        (site/"extra").touch()
    return original_scan(*args, **kw)

if case == "platform":
    sys.platform = "linux"
    os.supports_dir_fd = {os.open}
else:
    require_platform = lambda: None
sys.argv[1] = json.dumps(src)
`

func TestAppDumpRoundTrip(t *testing.T) {
	for _, scope := range []string{apparchive.ScopeBind, apparchive.ScopeVolume} {
		for _, tc := range []string{"empty", "tree", "public"} {
			t.Run(scope+"/"+tc, func(t *testing.T) {
				cmd := exec.Command("python3", "-I", "-c", appProbe+appDump+dumpFixture+appExport, scope, tc)
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
				require.NoError(t, apparchive.Check(t.Context(), scope, bytes.NewReader(out)))
				tr := tar.NewReader(bytes.NewReader(out))
				data := map[string]string{}
				for {
					h, err := tr.Next()
					if err == io.EOF {
						break
					}
					require.NoError(t, err)
					body, err := io.ReadAll(tr)
					require.NoError(t, err)
					data[h.Name] = string(body)
					if h.Name == "html/文件" && tc == "tree" {
						require.Equal(t, os.Getuid(), h.Uid)
						require.EqualValues(t, 0641, h.Mode)
						require.EqualValues(t, 12345678, h.ModTime.Unix())
					}
					if h.Name == "html/alias" {
						require.Equal(t, "文件", h.Linkname)
					}
				}
				want := map[string]string{"opsx.scope": scope, "config/default.conf": "synthetic", "html/": ""}
				if tc == "public" {
					want["html/文件"] = "-----END PRIVATE KEY-----"
				}
				if tc == "tree" {
					want["html/文件"] = "\x00\xfftest"
					want["html/dir/"], want["html/dir/zero"], want["html/alias"] = "", "", ""
				}
				require.Equal(t, want, data)
			})
		}
	}
}

func TestAppDumpRace(t *testing.T) {
	for _, scope := range []string{apparchive.ScopeBind, apparchive.ScopeVolume} {
		for _, tc := range []string{
			"platform", "config", "root", "mount", "remount", "fingerprint", "rewrite2", "rewrite3", "replace", "added",
			"special", "socket", "acl", "hard", "privilege", "size", "long", "pem", "capacity", "members", "depth", "nested",
			"link:alias", "link:dir", "link:gone", "link:../default.conf", "link:/etc",
			"unsafe:.env", "unsafe:a.KEY", "unsafe:a.pem", "unsafe:a.p12", "unsafe:a.pfx",
			"unsafe:a.sqlite", "unsafe:a.db", "unsafe:a.ibd", "unsafe:a.rdb", "unsafe:PG_VERSION", "unsafe:ibdata1",
		} {
			t.Run(scope+"/"+tc, func(t *testing.T) {
				cmd := exec.Command("python3", "-I", "-c", appProbe+appDump+dumpFixture+appExport, scope, tc)
				out, err := cmd.Output()
				var exit *exec.ExitError
				require.ErrorAs(t, err, &exit)
				code := 83
				if tc == "config" {
					code = 82
				}
				if tc == "platform" {
					code = 80
				}
				require.Equal(t, code, exit.ExitCode(), "%s", exit.Stderr)
				require.Empty(t, exit.Stderr)
				for _, bad := range []string{"outside", "secret", "PRIVATE KEY"} {
					require.NotContains(t, string(out), bad)
				}
			})
		}
	}
}

type appShortWriter struct{}

func (appShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestAppDumpInterrupted(t *testing.T) {
	sum := strings.Repeat("a", 64)
	src := AppSource{DeploymentID: "d", Dir: "/srv/apps/site", DataDir: "/data/opsx-sites/site", Image: "nginx:1.27-alpine", Scope: apparchive.ScopeBind, ConfigSHA256: sum, Fingerprint: sum}
	for _, tc := range []string{"success", "exit", "stderr", "cancel", "disconnect", "short", "disk", "truncated", "missing", "closed", "sudo", "invalid", "canceled-before-setup"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := make(chan *Client, 1)
			body := strings.Repeat("test", 2560)
			c, srv := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
				switch tc {
				case "exit":
					return body, "private", 83
				case "stderr":
					return body, "private", 0
				case "cancel":
					cancel()
				case "disconnect":
					_ = (<-client).Close()
				case "truncated":
					return body[:10239], "", 0
				}
				return body, "", 0
			})
			client <- c
			var buf bytes.Buffer
			var out io.Writer = &buf
			source := src
			switch tc {
			case "short":
				out = appShortWriter{}
			case "disk":
				out = redisFullDisk{}
			case "missing":
				source.Fingerprint = ""
			case "closed":
				require.NoError(t, c.Close())
			case "sudo":
				c.password = ""
			case "invalid":
				c = nil
			case "canceled-before-setup":
				cancel()
				c = nil
			}
			err := c.DumpApp(ctx, source, out)
			if tc == "success" {
				require.NoError(t, err)
				require.Equal(t, body, buf.String())
				require.Equal(t, "test\n", string(srv.recordedCalls()[1].Stdin))
				return
			}
			if tc == "missing" {
				require.Empty(t, srv.recordedCalls())
			}
			switch tc {
			case "cancel", "canceled-before-setup":
				require.ErrorIs(t, err, context.Canceled)
			case "closed", "sudo", "invalid":
				require.EqualError(t, err, "Nginx 传输准备失败，请检查 SSH 连接和 sudo 权限")
				require.Empty(t, buf.Bytes())
			}
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private")
		})
	}
	c, _ := redisSSH(t, func(string, []byte) (string, string, uint32) { return sum + "\n", "", 0 })
	c.password = "a"
	got, err := c.InspectApp(t.Context(), src)
	require.NoError(t, err)
	require.Equal(t, sum, got)
	c, _ = redisSSH(t, func(string, []byte) (string, string, uint32) { return sum + "\nprivate", "", 0 })
	got, err = c.InspectApp(t.Context(), src)
	require.Error(t, err)
	require.Empty(t, got)
	require.NotContains(t, err.Error(), "private")
}
