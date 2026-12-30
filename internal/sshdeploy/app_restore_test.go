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
	"encoding/binary"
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
	"golang.org/x/crypto/ssh"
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
req["TimeoutMS"] = 300 if case == "deadline" else 30000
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

def pause():
    import time
    (root / "paused").touch()
    while not (root / "resume").exists():
        time.sleep(0.01)
if case in ("pause-preflight", "deadline"):
    real_staged = check_staged
    def check_staged(stream, req):
        real_staged(stream, req)
        pause()
if case in ("pause-extract", "pause-owner"):
    real_sync = os.fsync
    def pause_sync(fd):
        real_sync(fd)
        path = ".opsx-owner.json" if case == "pause-owner" else "config/default.conf"
        target = Path(BASE) / req["Target"] / path
        if target.exists() and os.path.samestat(target.stat(), os.fstat(fd)):
            pause()
    os.fsync = pause_sync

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
    restore_app(src,req,sys.stdin.buffer.raw)
    sys.stdout.buffer.write(b"!")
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
	cmd := restoreCommand(t, root, scope, "demo-a", tc, raw)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := <-startRestore(t, cmd)
	out := stderr.String()
	if success {
		require.NoError(t, err, "%s", out)
	} else {
		var exit *exec.ExitError
		require.ErrorAs(t, err, &exit)
		require.Equal(t, 84, exit.ExitCode(), "%s", out)
	}
	require.Empty(t, out)
}

// Drive the same post-upload exchange as the SSH client. Send the fixture
// input verbatim, including any deliberately injected trailing bytes.
func startRestore(t *testing.T, cmd *exec.Cmd) <-chan error {
	t.Helper()
	raw := cmd.Stdin
	cmd.Stdin = nil
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		n, sendErr := io.Copy(stdin, raw)
		if sendErr == nil && n >= 10240 {
			sendErr = (&appRestoreInput{ctx: ctx}).confirm(stdin, stdout)
		}
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil {
			result <- err
		} else {
			result <- sendErr
		}
	}()
	return result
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
		var commands []<-chan error
		for _, target := range []string{"demo-a", other} {
			cmd := restoreCommand(t, root, apparchive.ScopeBind, target, "parallel", raw)
			commands = append(commands, startRestore(t, cmd))
		}
		success := 0
		for _, cmd := range commands {
			if err := <-cmd; err == nil {
				success++
			} else {
				var exit *exec.ExitError
				require.ErrorAs(t, err, &exit)
				require.Equal(t, 84, exit.ExitCode())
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

func TestAppRestoreRemoteDeadline(t *testing.T) {
	root := restoreRoot(t)
	cmd := restoreCommand(t, root, apparchive.ScopeBind, "demo-a", "deadline", restoreSample(t, apparchive.ScopeBind))
	require.NoError(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		require.Error(t, err)
		require.Equal(t, 84, cmd.ProcessState.ExitCode())
		require.FileExists(t, filepath.Join(root, "paused"))
		require.NoDirExists(t, filepath.Join(root, "restores", "demo-a"))
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("remote process exceeded its budget during preflight")
	}
}

func TestAppRestoreRefusesUnconfirmedWrites(t *testing.T) {
	for _, tc := range []string{"silent", "partial", "wrong-nonce", "expired", "stale"} {
		t.Run(tc, func(t *testing.T) {
			root := restoreRoot(t)
			raw := restoreSample(t, apparchive.ScopeVolume)
			cmd := restoreCommand(t, root, apparchive.ScopeVolume, "demo-a", tc, raw)
			cmd.Stdin = nil
			in, err := cmd.StdinPipe()
			require.NoError(t, err)
			defer in.Close()
			out, err := cmd.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			_, err = in.Write(raw)
			require.NoError(t, err)
			var challenge [17]byte
			_, err = io.ReadFull(out, challenge[:])
			require.NoError(t, err)
			ack := binary.BigEndian.AppendUint32(challenge[1:], 30000)
			switch tc {
			case "silent":
				ack = nil
			case "partial":
				ack = ack[:10]
			case "wrong-nonce":
				ack[0] ^= 1
			case "expired":
				clear(ack[16:])
			case "stale":
				_, err = in.Write(ack)
				require.NoError(t, err)
				_, err = io.ReadFull(out, challenge[:])
				require.NoError(t, err)
				require.NotEqual(t, ack[:16], challenge[1:])
			}
			_, err = in.Write(ack)
			require.NoError(t, err)
			// Keep stdin open. The peer may have vanished without delivering EOF.
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				require.Error(t, err)
				require.Equal(t, 84, cmd.ProcessState.ExitCode())
			case <-time.After(4 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Fatal("waiting for an acknowledgement exceeded the control timeout")
			}
			dest := filepath.Join(root, "restores", "demo-a")
			if tc == "stale" {
				require.FileExists(t, filepath.Join(dest, ".opsx-owner.json"))
			} else {
				require.NoDirExists(t, dest)
			}
			require.NoDirExists(t, filepath.Join(root, "docker", "volumes", "opsx-app-restore-demo-a"))
		})
	}
}

// Closing the SSH channel must not stand in for stopping the remote command.
// Let the real Python process resume after cancellation and wait for it to exit.
func TestAppRestoreCancelAfterUpload(t *testing.T) {
	for _, scope := range []string{apparchive.ScopeBind, apparchive.ScopeVolume} {
		for _, tc := range []string{"pause-preflight", "pause-owner", "pause-extract"} {
			t.Run(scope+"/"+tc, func(t *testing.T) {
				root := restoreRoot(t)
				raw := restoreSample(t, scope)
				src, req := restoreRequest(scope, "demo-a", raw)
				cmd := restoreCommand(t, root, scope, req.Target, tc, raw)
				remote := make(chan error, 1)
				srv := startMockSSHServerStream(t, "root", "test", nil, func(_ string, ch ssh.Channel) uint32 {
					cmd.Stdin, cmd.Stdout = ch, ch
					err := cmd.Run()
					remote <- err
					if err != nil {
						return 84
					}
					return 0
				})
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				c, _, err := Dial(ctx, ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
				require.NoError(t, err)
				defer c.Close()
				local := make(chan error, 1)
				go func() { local <- c.RestoreApp(ctx, src, req, bytes.NewReader(raw)) }()
				require.Eventually(t, func() bool {
					_, err := os.Stat(filepath.Join(root, "paused"))
					return err == nil
				}, 5*time.Second, 10*time.Millisecond)
				cancel()
				err = <-local
				require.ErrorIs(t, err, context.Canceled)
				require.Contains(t, err.Error(), "/var/lib/opsx-app-restores/demo-a")
				require.NoError(t, os.WriteFile(filepath.Join(root, "resume"), nil, 0600))
				select {
				case err = <-remote:
				case <-time.After(5 * time.Second):
					t.Fatal("remote process still running")
				}
				target := filepath.Join(root, "restores", req.Target)
				volume := filepath.Join(root, "docker", "volumes", "opsx-app-restore-demo-a")
				site := filepath.Join(target, "html")
				if scope == apparchive.ScopeVolume {
					site = filepath.Join(volume, "_data")
				}
				switch tc {
				case "pause-preflight":
					require.NoDirExists(t, target)
					require.NoDirExists(t, volume)
				case "pause-owner":
					require.FileExists(t, filepath.Join(target, ".opsx-owner.json"))
					require.NoDirExists(t, site)
					require.NoDirExists(t, filepath.Join(target, "config"))
				case "pause-extract":
					require.FileExists(t, filepath.Join(target, "config", "default.conf"))
					list, readErr := os.ReadDir(site)
					require.NoError(t, readErr)
					require.Empty(t, list)
				}
				require.Error(t, err)
			})
		}
	}
}

func TestAppRestoreSSH(t *testing.T) {
	raw := restoreSample(t, apparchive.ScopeBind)
	for _, tc := range []string{"success", "target", "fingerprint", "size", "cancel", "diagnostic", "exit", "stdout", "noisy", "overlong", "silent", "premature"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			src, req := restoreRequest(apparchive.ScopeBind, "demo-a", raw)
			uploads := make(chan []byte, 1)
			srv := startMockSSHServerStream(t, "ops", "test", nil, func(cmd string, ch ssh.Channel) uint32 {
				if cmd == "sudo -n true" {
					return 1
				}
				in := make([]byte, len("test\n")+len(raw))
				n, err := io.ReadFull(ch, in)
				uploads <- in[:n]
				if err != nil {
					return 84
				}
				switch tc {
				case "cancel":
					cancel()
					return 0
				case "diagnostic":
					_, _ = io.WriteString(ch.Stderr(), "private")
				case "exit":
					_, _ = io.WriteString(ch.Stderr(), "private")
					return 84
				case "stdout":
					_, _ = io.WriteString(ch, "private")
					return 0
				case "noisy":
					// Exceed the SSH receive window with a protocol violation.
					_, _ = io.WriteString(ch, strings.Repeat("private", 500000))
					return 0
				case "silent":
					return 0
				case "premature":
					_, _ = io.WriteString(ch, "!")
					return 0
				}
				const nonce = "0123456789abcdef"
				_, _ = io.WriteString(ch, "?"+nonce)
				var ack [20]byte
				if _, err := io.ReadFull(ch, ack[:]); err != nil || string(ack[:16]) != nonce ||
					binary.BigEndian.Uint32(ack[16:]) > 5000 || binary.BigEndian.Uint32(ack[16:]) == 0 {
					return 84
				}
				_, _ = io.WriteString(ch, "!")
				return 0
			})
			c, _, err := Dial(ctx, ConnParams{Host: srv.host, Port: srv.port, User: "ops", Password: "test", HostKeyFP: srv.hostFP})
			require.NoError(t, err)
			defer c.Close()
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
			err = c.RestoreApp(ctx, src, req, bytes.NewReader(body))
			if tc == "success" {
				require.NoError(t, err)
				require.Equal(t, append([]byte("test\n"), raw...), <-uploads)
				return
			}
			require.Error(t, err)
			require.NotErrorIs(t, err, context.DeadlineExceeded)
			require.NotContains(t, err.Error(), "private")
			switch tc {
			case "target", "fingerprint", "size":
				require.Empty(t, uploads)
			case "cancel":
				require.ErrorIs(t, err, context.Canceled)
			default:
				require.Contains(t, err.Error(), "/var/lib/opsx-app-restores/demo-a")
			}
		})
	}
}
