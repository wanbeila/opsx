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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/suaniao-tech/opsx/internal/apparchive"
)

func restoreSample(t *testing.T, scope string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, item := range []struct {
		name, body, link string
		mode             int64
		kind             byte
	}{
		{"opsx.scope", scope, "", 0600, tar.TypeReg},
		{"config/default.conf", "config", "", 0644, tar.TypeReg},
		{"html/", "", "", 0750, tar.TypeDir},
		{"html/alias", "", "dir/binary", 0777, tar.TypeSymlink},
		{"html/dir/", "", "", 0751, tar.TypeDir},
		{"html/dir/binary", "\xff\x00test", "", 0641, tar.TypeReg},
		{"html/empty", "", "", 0600, tar.TypeReg},
	} {
		require.NoError(t, w.WriteHeader(&tar.Header{Name: item.name, Mode: item.mode, Typeflag: item.kind, Linkname: item.link, Uid: os.Getuid(), Gid: os.Getgid(), Size: int64(len(item.body)), ModTime: time.Unix(1700000000, 0), Format: tar.FormatUSTAR}))
		_, err := io.WriteString(w, item.body)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	buf.Write(make([]byte, 10240-buf.Len()))
	return buf.Bytes()
}

// Use a real filesystem and a Docker CLI stand-in. Only replace host-specific
// ownership, mount probes, and Linux O_PATH where the runner lacks it.
const appRestoreFixture = `
from pathlib import Path
root = Path(sys.argv[3]).resolve()
case = sys.argv[4]
src, req = map(json.loads,sys.argv[1:3])
BASE = str(root / "restores")
ROOT_UID = os.getuid()
os.umask(0)  # macOS applies umask to symlinks, Linux always uses 0777.
if case == "overlap": src["Dir"] = BASE
volumes = root / "docker" / "volumes"
volumes.mkdir(parents=True,exist_ok=True)
volume = volumes / "opsx-app-restore-demo-a" / "_data"
if case == "opaque":
    volume = root / "docker" / "other-layout" / "store"
source = root / "source"
def inspect_app(src, pins=None):
    return src["Fingerprint"], str(source/"default.conf"), str(source/"html")
mount_table = lambda *args: [("0:1", "/", "/")]
if case == "mount":
    mount_table = lambda *args: [("0:1","/","/"), ("0:2","/",BASE)]
mount_id = lambda fd: 1
os.listxattr = lambda *a, **kw: []
if sys.platform != "linux":
    def open_member(parent, name, info):
        if stat.S_ISLNK(info.st_mode):
            return os.open(name, os.O_SYMLINK, dir_fd=parent)
        return os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)

labels = {}
def docker(*args):
    name = "opsx-app-restore-demo-a"
    if args[0] == "ps":
        if case == "sibling" and "--filter" not in args:
            return "a"*64
        return "e"*64 if case == "consumer" and volume.exists() else ""
    if case == "sibling" and args[0] == "inspect":
        return json.dumps(dict(Id="a"*64,Pid=0,Status="exited",
                               Mounts=[dict(Type="bind",Source=BASE+"/other/html",Destination="/html")]))
    if args[0] == "info":
        return str(root / "docker")
    if args[:2] == ("volume","ls"):
        return name if case == "old-volume" else ""
    if args[:2] == ("volume","create"):
        volume.mkdir(parents=True)
        for i,arg in enumerate(args):
            if arg == "--label" and case != "taken":
                k,v = args[i+1].split("=",1)
                labels[k] = v
        if case == "nonempty":
            (volume / "existing").touch()
        return name
    if args[:2] == ("volume","inspect"):
        if case == "changed" and (volume/"alias").is_symlink():
            labels.clear()
        return json.dumps(dict(Name=name, Driver="local", Scope="local", Options=None, CreatedAt="1",
                               Mountpoint=str(source/"html" if case == "alias" else volume), Labels=labels))
    raise AssertionError(args)

if case == "chown":
    def fail(*args):
        raise PermissionError()
    os.fchown = fail
if case in ("disk","inodes"):
    import types
    os.fstatvfs = lambda fd: types.SimpleNamespace(f_frsize=4096,f_bavail=0 if case=="disk" else 999999,f_favail=0 if case=="inodes" else 999999)
if case.startswith("sync-"):
    import errno
    target = Path(BASE)/req["Target"]
    site = volume if src["Scope"] == "nginx_volume" else target/"html"
    full = {"sync-owner": target/".opsx-owner.json", "sync-config": target/"config"/"default.conf",
            "sync-file": site/"dir"/"binary", "sync-empty": site/"empty"}[case]
    real_sync = os.fsync
    def fail_sync(fd):
        if full.exists() and os.path.samestat(full.stat(), os.fstat(fd)):
            if case != "sync-owner":
                assert os.fstat(fd).st_mtime == 1700000000
            raise OSError(errno.ENOSPC, "delayed allocation failed")
        real_sync(fd)
    os.fsync = fail_sync
if case == "parent":
    Path(BASE).symlink_to(source)
if case == "switch":
    original = preflight
    def preflight(*a):
        members = original(*a)
        Path(BASE).rename(root/"old")
        Path(BASE).symlink_to(source)
        return members
if case == "staging":
    original = preflight
    def preflight(src,stream):
        stream.seek(8*512)
        stream.write(b"foobar")
        return original(src,stream)

if case == "late":
    original_scan = scan_app
    def scan_app(*args, **kwargs):
        result = original_scan(*args, **kwargs)
        (Path(BASE)/req["Target"]/"html"/"dir"/"binary").write_bytes(b"foobar")
        return result
original_verify = verify_restore
def verify_restore(*args):
    site = volume if src["Scope"] == "nginx_volume" else Path(BASE)/req["Target"]/"html"
    p = site/"dir"/"binary"
    if case == "content":
        p.write_bytes(b"foobar")
        os.utime(p,(1700000000,1700000000))
    if case == "permissions":
        p.chmod(0o600)
    if case == "mtime":
        os.utime(p,(12345,12345))
    if case == "link":
        (site/"alias").unlink()
        (site/"alias").symlink_to("empty")
    if case == "extra":
        (site/"extra").touch()
    if case == "missing":
        p.unlink()
    if case == "owner":
        (site.parent/".opsx-owner.json").chmod(0o644)
    if case == "replacement":
        site.rename(site.with_name("old"))
        site.symlink_to(source/"html")
    return original_verify(*args)

try:
    restore_app(src,req,sys.stdin.buffer)
except (OSError, ValueError, KeyError):
    if case == "ok": raise
    sys.exit(84)
`

func restoreRoot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "source", "html"), 0700))
	p := filepath.Join(dir, "source", "html", "index")
	require.NoError(t, os.WriteFile(p, []byte("untouched"), 0600))
	info, err := os.Stat(p)
	require.NoError(t, err)
	t.Cleanup(func() {
		raw, err := os.ReadFile(p)
		require.NoError(t, err)
		require.Equal(t, "untouched", string(raw))
		after, err := os.Stat(p)
		require.NoError(t, err)
		require.True(t, os.SameFile(info, after))
		require.Equal(t, info.ModTime(), after.ModTime())
		list, err := os.ReadDir(filepath.Dir(p))
		require.NoError(t, err)
		require.Len(t, list, 1)
	})
	return dir
}

func restoreRequest(scope, target string, raw []byte) (AppSource, AppRestore) {
	src := AppSource{DeploymentID: "d", Dir: "/srv/apps/site", DataDir: "/data/opsx-sites/site", Scope: scope, Image: "nginx:1.27-alpine", Fingerprint: strings.Repeat("a", 64), ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("config")))}
	req := AppRestore{BackupID: "01234567-0123-7123-8123-012345678901", Target: target, SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), SizeBytes: int64(len(raw))}
	return src, req
}

func restoreCommand(t *testing.T, root, scope, target, tc string, raw []byte) *exec.Cmd {
	t.Helper()
	src, req := restoreRequest(scope, target, raw)
	switch tc {
	case "hash":
		req.SHA256 = strings.Repeat("0", 64)
	case "short":
		raw = raw[:len(raw)-1]
	case "long":
		raw = append(bytes.Clone(raw), 0)
	case "config":
		src.ConfigSHA256 = strings.Repeat("0", 64)
	}
	a, _ := json.Marshal(src)
	b, _ := json.Marshal(req)
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-c", appProbe+appDump+appRestore+appRestoreFixture, string(a), string(b), root, tc)
	cmd.Stdin = bytes.NewReader(raw)
	return cmd
}

func runRestore(t *testing.T, root, scope, tc string, raw []byte, success bool) {
	t.Helper()
	out, err := restoreCommand(t, root, scope, "demo-a", tc, raw).CombinedOutput()
	if success {
		require.NoError(t, err, "%s", out)
	} else {
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		require.Equal(t, 84, exit.ExitCode(), "%s", out)
	}
	require.Empty(t, out)
}

func TestAppRestoreIsolation(t *testing.T) {
	for _, tc := range []string{"opaque", "sibling"} {
		t.Run(tc, func(t *testing.T) {
			root := restoreRoot(t)
			runRestore(t, root, apparchive.ScopeVolume, tc, restoreSample(t, apparchive.ScopeVolume), true)
			if tc == "opaque" {
				require.FileExists(t, filepath.Join(root, "docker", "other-layout", "store", "dir", "binary"))
			}
		})
	}
	for _, scope := range []string{apparchive.ScopeBind, apparchive.ScopeVolume} {
		t.Run(scope, func(t *testing.T) {
			root := restoreRoot(t)
			raw := restoreSample(t, scope)
			require.NoError(t, apparchive.Check(t.Context(), scope, bytes.NewReader(raw)))
			runRestore(t, root, scope, "ok", raw, true)
			dest := filepath.Join(root, "restores", "demo-a")
			owner := filepath.Join(dest, ".opsx-owner.json")
			b, err := os.ReadFile(owner)
			require.NoError(t, err)
			var data map[string]string
			require.NoError(t, json.Unmarshal(b, &data))
			require.Regexp(t, "^[a-f0-9]{32}$", data["operation"])
			require.Equal(t, "d", data["source"])
			require.Equal(t, scope, data["scope"])
			require.Equal(t, "demo-a", data["target"])
			require.Equal(t, "01234567-0123-7123-8123-012345678901", data["backup"])
			for path, mode := range map[string]os.FileMode{filepath.Dir(dest): 0700, dest: 0700, owner: 0600} {
				info, err := os.Stat(path)
				require.NoError(t, err)
				require.Equal(t, mode, info.Mode().Perm())
			}
			body, err := os.ReadFile(filepath.Join(dest, "config", "default.conf"))
			require.NoError(t, err)
			require.Equal(t, "config", string(body))
			site := filepath.Join(dest, "html")
			if scope == apparchive.ScopeVolume {
				require.NoDirExists(t, site)
				site = filepath.Join(root, "docker", "volumes", "opsx-app-restore-demo-a", "_data")
			}
			body, err = os.ReadFile(filepath.Join(site, "alias"))
			require.NoError(t, err)
			require.Equal(t, "\xff\x00test", string(body))
			for path, mode := range map[string]os.FileMode{"": 0750, "dir": 0751, "dir/binary": 0641, "empty": 0600} {
				info, err := os.Stat(filepath.Join(site, path))
				require.NoError(t, err)
				require.Equal(t, mode, info.Mode().Perm())
				require.EqualValues(t, 1700000000, info.ModTime().Unix())
			}
		})
	}
}

func TestAppRestoreCollision(t *testing.T) {
	for _, tc := range []string{"empty", "old-volume", "taken", "nonempty", "consumer", "alias", "changed", "parent", "switch"} {
		t.Run(tc, func(t *testing.T) {
			root := restoreRoot(t)
			target := filepath.Join(root, "restores", "demo-a")
			volume := filepath.Join(root, "docker", "volumes", "opsx-app-restore-demo-a", "_data")
			if tc == "empty" {
				require.NoError(t, os.MkdirAll(target, 0700))
			}
			if tc == "old-volume" {
				require.NoError(t, os.MkdirAll(volume, 0700))
			}
			runRestore(t, root, apparchive.ScopeVolume, tc, restoreSample(t, apparchive.ScopeVolume), false)
			if tc == "empty" || tc == "old-volume" {
				if tc == "old-volume" {
					target = volume
				}
				list, err := os.ReadDir(target)
				require.NoError(t, err)
				require.Empty(t, list)
			}
			if tc == "taken" || tc == "nonempty" || tc == "consumer" {
				require.NoFileExists(t, filepath.Join(volume, "empty"))
				require.DirExists(t, volume)
			}
			if tc == "changed" {
				require.FileExists(t, filepath.Join(volume, "empty"))
			}
			if tc == "switch" {
				require.NoDirExists(t, filepath.Join(root, "old", "demo-a"))
			}
		})
	}
	for _, other := range []string{"demo-a", "demo-b"} {
		root := restoreRoot(t)
		raw := restoreSample(t, apparchive.ScopeBind)
		var commands []*exec.Cmd
		for _, target := range []string{"demo-a", other} {
			cmd := restoreCommand(t, root, apparchive.ScopeBind, target, "parallel", raw)
			require.NoError(t, cmd.Start())
			commands = append(commands, cmd)
		}
		success := 0
		for _, cmd := range commands {
			if cmd.Wait() == nil {
				success++
			} else {
				require.Equal(t, 84, cmd.ProcessState.ExitCode())
			}
		}
		if other == "demo-a" {
			require.Equal(t, 1, success)
		} else {
			require.Equal(t, 2, success)
		}
	}
}

func TestAppRestoreTamper(t *testing.T) {
	raw := restoreSample(t, apparchive.ScopeBind)
	for _, tc := range []string{"hash", "short", "long", "config", "overlap", "mount", "staging", "disk", "inodes", "scope", "checksum", "concat", "padding", "eof", "escape", "link", "duplicate", "type", "prefix", "device", "octal", "encoding", "order", "parent-order", "depth"} {
		t.Run(tc, func(t *testing.T) {
			root := restoreRoot(t)
			b := bytes.Clone(raw)
			edit := func(block, offset int, value string) {
				h := b[block*512 : (block+1)*512]
				if offset == 0 {
					clear(h[:100])
				}
				if offset == 157 {
					clear(h[157:257])
				}
				copy(h[offset:], value)
				copy(h[148:], "        ")
				sum := 0
				for _, v := range h {
					sum += int(v)
				}
				copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
			}
			switch tc {
			case "scope":
				b[512]++
			case "checksum":
				b[100]++
			case "concat":
				b = bytes.Repeat(b, 2)
			case "padding":
				b[513+len(apparchive.ScopeBind)]++
			case "eof":
				b[len(b)-1]++
			case "escape":
				edit(9, 0, "html/../outside")
			case "link":
				edit(5, 157, "../config/default.conf")
			case "duplicate":
				edit(9, 0, "html/dir/binary")
			case "type":
				edit(9, 156, "x")
			case "prefix":
				edit(9, 345, "prefix")
			case "device":
				edit(9, 329, "0000001")
			case "octal":
				edit(9, 100, "0004777")
			case "encoding":
				edit(9, 0, "html/\xff")
			case "order":
				edit(2, 0, "html/x")
			case "parent-order":
				edit(9, 0, "html/alias/x")
			case "depth":
				edit(9, 0, "html/"+strings.Repeat("x/", 32)+"y")
			}
			if !bytes.Equal(b, raw) {
				require.Error(t, apparchive.Check(t.Context(), apparchive.ScopeBind, bytes.NewReader(b)))
			}
			runRestore(t, root, apparchive.ScopeBind, tc, b, false)
			list, err := os.ReadDir(filepath.Join(root, "restores"))
			if !os.IsNotExist(err) {
				require.NoError(t, err)
				require.Empty(t, list)
			}
		})
	}
}

func TestAppRestoreReadback(t *testing.T) {
	for _, tc := range []string{"chown", "content", "permissions", "mtime", "link", "extra", "missing", "replacement", "owner", "late"} {
		t.Run(tc, func(t *testing.T) {
			root := restoreRoot(t)
			runRestore(t, root, apparchive.ScopeBind, tc, restoreSample(t, apparchive.ScopeBind), false)
			require.FileExists(t, filepath.Join(root, "restores", "demo-a", ".opsx-owner.json"))
		})
	}
}

func TestAppRestoreDiskFullDuringWrite(t *testing.T) {
	for _, scope := range []string{apparchive.ScopeBind, apparchive.ScopeVolume} {
		for _, tc := range []string{"sync-owner", "sync-config", "sync-file", "sync-empty"} {
			t.Run(scope+"/"+tc, func(t *testing.T) {
				root := restoreRoot(t)
				runRestore(t, root, scope, tc, restoreSample(t, scope), false)
				target := filepath.Join(root, "restores", "demo-a")
				require.FileExists(t, filepath.Join(target, ".opsx-owner.json"))
				site := filepath.Join(target, "html")
				if scope == apparchive.ScopeVolume {
					site = filepath.Join(root, "docker", "volumes", "opsx-app-restore-demo-a", "_data")
				}
				if tc == "sync-owner" {
					require.NoDirExists(t, site)
					return
				}
				require.FileExists(t, filepath.Join(target, "config", "default.conf"))
				require.DirExists(t, site)
				if tc != "sync-config" {
					require.FileExists(t, filepath.Join(site, "dir", "binary"))
				}
				if tc == "sync-empty" {
					require.FileExists(t, filepath.Join(site, "empty"))
				}
				_, err := os.Lstat(filepath.Join(site, "alias"))
				require.ErrorIs(t, err, os.ErrNotExist)
			})
		}
	}
}

func TestAppRestoreInputFailure(t *testing.T) {
	raw := restoreSample(t, apparchive.ScopeBind)
	src, req := restoreRequest(apparchive.ScopeBind, "demo-a", raw)
	c, srv := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) { return "", "", 0 })
	in := io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF))
	require.Error(t, c.RestoreApp(t.Context(), src, req, in))
	// Even if the read failed after the last payload byte, the remote
	// receiver must not see a complete archive followed by a clean EOF.
	require.Less(t, len(srv.recordedCalls()[1].Stdin), len("test\n")+len(raw))
}

func TestAppRestoreSSH(t *testing.T) {
	raw := restoreSample(t, apparchive.ScopeBind)
	for _, tc := range []string{"success", "target", "fingerprint", "size", "cancel", "diagnostic", "exit", "stdout", "overlong"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			src, req := restoreRequest(apparchive.ScopeBind, "demo-a", raw)
			c, srv := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
				switch tc {
				case "cancel":
					cancel()
				case "diagnostic":
					return "", "private", 0
				case "exit":
					return "", "private", 84
				case "stdout":
					return "private", "", 0
				}
				return "", "", 0
			})
			body := bytes.Clone(raw)
			switch tc {
			case "target":
				req.Target = "../bad"
			case "fingerprint":
				src.Fingerprint = ""
			case "size":
				req.SizeBytes = apparchive.MaxArchiveBytes + 1
			case "overlong":
				body = append(body, 1, 2, 3)
			}
			err := c.RestoreApp(ctx, src, req, bytes.NewReader(body))
			if tc == "success" {
				require.NoError(t, err)
				require.Equal(t, append([]byte("test\n"), raw...), srv.recordedCalls()[1].Stdin)
				return
			}
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private")
			switch tc {
			case "target", "fingerprint", "size":
				require.Empty(t, srv.recordedCalls())
			case "cancel":
				require.ErrorIs(t, err, context.Canceled)
			default:
				require.Contains(t, err.Error(), "/var/lib/opsx-app-restores/demo-a")
			}
		})
	}
}
