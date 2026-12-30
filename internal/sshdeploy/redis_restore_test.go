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
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func redisRestoreRequest() RedisRestore {
	return RedisRestore{Target: "audit", BackupID: "backup-1", SizeBytes: int64(len(redisBody)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(redisBody)))}
}

func TestRedisRestoreDisconnect(t *testing.T) {
	for _, scenario := range []string{"cancel", "disconnect", "stderr", "identity"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := make(chan *Client, 1)
			c, server := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
				if string(in) == "test\n"+redisTestPassword {
					if scenario == "identity" {
						return "", "private data", 71
					}
					return fmt.Sprintf("%064d sha256:%064d %040d\n", 1, 3, 1), "", 0
				}
				if scenario == "cancel" {
					cancel()
				}
				if scenario == "disconnect" {
					_ = (<-client).Close()
				}
				return "private data", "private data", 0
			})
			client <- c
			err := c.RestoreRedis(ctx, redisTestSource("/srv/cache"), redisRestoreRequest(), strings.NewReader(redisBody))
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private data")
			require.NotContains(t, err.Error(), "$word")
			calls := server.recordedCalls()
			if scenario == "identity" {
				require.Len(t, calls, 2)
				return
			}
			require.ErrorContains(t, err, "opsx-redis-restore-audit")
			require.ErrorContains(t, err, "/var/lib/opsx-redis-restores/audit")
			require.Equal(t, "test\n"+redisBody, string(calls[3].Stdin))
			require.NotContains(t, calls[3].Cmd, "$word")
			if scenario == "cancel" {
				require.ErrorIs(t, err, context.Canceled)
			}
		})
	}
}

func TestRedisRestoreExclusive(t *testing.T) {
	for _, target := range []string{"", "../x", "A", "-a", "a b", strings.Repeat("x", 33), "a\n"} {
		req := redisRestoreRequest()
		req.Target = target
		require.ErrorContains(t, (*Client)(nil).RestoreRedis(t.Context(), RedisSource{}, req, strings.NewReader(redisBody)), "参数")
	}
	for _, change := range []string{"race", "stopped", "empty", "old", "symlink", "rootlink", "unsafe", "overlap", "alias", "bind", "deployment", "disk", "memory", "short", "long", "digest", "checker"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			c, src, dir := restoreFixture(t, change)
			root := filepath.Dir(dir)
			body := redisBody
			switch change {
			case "empty", "old", "symlink", "rootlink", "overlap", "alias", "deployment":
				require.NoError(t, os.Mkdir(root, 0700))
			}
			switch change {
			case "empty", "old":
				require.NoError(t, os.Mkdir(dir, 0700))
				if change == "old" {
					require.NoError(t, os.WriteFile(filepath.Join(dir, "appendonly.aof"), []byte("old"), 0600))
				}
			case "symlink":
				require.NoError(t, os.Symlink(src.DataDir, dir))
			case "rootlink":
				require.NoError(t, os.Remove(root))
				require.NoError(t, os.Symlink(src.DataDir, root))
			case "overlap":
				src.DataDir = filepath.Dir(root)
			case "deployment":
				src.Dir = root
			case "alias":
				src.DataDir = src.Dir + "/linked"
				require.NoError(t, os.Symlink(root, src.DataDir))
			case "bind":
				src.DataDir = src.Dir + "/bound dir"
				require.NoError(t, os.Mkdir(src.DataDir, 0700))
				mounts := "1 0 0:1 / / rw - ext4 /dev/root rw\n2 0 0:1 /var/lib/opsx-redis-restores " +
					strings.ReplaceAll(src.DataDir, " ", `\040`) + " rw - ext4 /dev/root rw\n"
				require.NoError(t, os.WriteFile(filepath.Dir(src.Dir)+"/mountinfo", []byte(mounts), 0600))
			case "short":
				body = body[1:]
			case "long":
				body += "x"
			case "digest":
				body = "X" + body[1:]
			case "race":
				results := make(chan error, 2)
				for _, name := range []string{"cache", "cache2"} {
					src2 := src
					src2.Dir = filepath.Join(filepath.Dir(src.Dir), name)
					go func() { results <- c.RestoreRedis(t.Context(), src2, redisRestoreRequest(), strings.NewReader(body)) }()
				}
				e1, e2 := <-results, <-results
				require.NotEqual(t, e1 == nil, e2 == nil, "expected one winner, got %v / %v", e1, e2)
				return
			}
			err := c.RestoreRedis(t.Context(), src, redisRestoreRequest(), strings.NewReader(body))
			require.Error(t, err)
			require.NoFileExists(t, dir+"/dump.rdb")
			if change == "old" {
				b, e := os.ReadFile(dir + "/appendonly.aof")
				require.NoError(t, e)
				require.Equal(t, "old", string(b))
			}
		})
	}
}

func TestRedisRestoreConcurrentRoot(t *testing.T) {
	c, src, dir := restoreFixture(t, "concurrent_root")
	// Another target wins the first-use race just as mkdir is invoked.
	script := `#!/bin/sh
set -eu
for path do :; done
if [ "$path" = "${D%/*}" ]; then
  /bin/mkdir -m 700 "$path"
  /bin/mkdir -m 700 "$path/other"
fi
exec /bin/mkdir "$@"
`
	require.NoError(t, os.WriteFile(filepath.Dir(src.Dir)+"/mkdir", []byte(script), 0700))
	require.NoError(t, c.RestoreRedis(t.Context(), src, redisRestoreRequest(), strings.NewReader(redisBody)))
	require.DirExists(t, filepath.Dir(dir)+"/other")
	require.FileExists(t, dir+".restarted")
}

func TestRedisRestoreAOF(t *testing.T) {
	for _, change := range []string{"ok", "zero", "expired", "missing", "load", "fields", "collision", "rewrite", "rewrite_failed", "scheduled", "write_error", "manifest", "bad_label", "bad_probe", "lost_first", "lost_restart", "same_run", "resurrected", "missing_keyspace", "fork_memory"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			c, src, dir := restoreFixture(t, change)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			if change == "rewrite" || change == "scheduled" {
				go func() {
					for ctx.Err() == nil {
						if _, err := os.Stat(dir + ".polling"); err == nil {
							cancel()
							return
						}
						time.Sleep(20 * time.Millisecond)
					}
				}()
			}
			err := c.RestoreRedis(ctx, src, redisRestoreRequest(), strings.NewReader(redisBody))
			require.FileExists(t, dir+"/dump.rdb")
			if change == "ok" || change == "zero" || change == "expired" {
				require.NoError(t, err)
				require.FileExists(t, dir+".restarted")
				require.NoFileExists(t, dir+".probe")
				return
			}
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private data")
			if change == "rewrite" || change == "scheduled" {
				require.ErrorIs(t, err, context.Canceled)
			}
			if change == "bad_label" {
				require.NoFileExists(t, dir+".removed")
			}
			if change == "fork_memory" {
				require.NoFileExists(t, dir+".aof")
			}
		})
	}
}

func TestRedisRestoreRewriteDeadline(t *testing.T) {
	c, _ := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
		return fmt.Sprintf("# Server\nrun_id:%040d\n# Persistence\nloading:0\naof_enabled:1\naof_rewrite_in_progress:1\naof_rewrite_scheduled:0\naof_last_bgrewrite_status:ok\naof_last_write_status:ok\n# Keyspace\n", 1), "", 0
	})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := (redisRecovery{client: c}).wait(ctx, false, true)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// Run the privileged host script against a real, private filesystem. Only
// Docker, Linux-specific host metadata and privilege changes are simulated.
func restoreFixture(t *testing.T, change string) (*Client, RedisSource, string) {
	t.Helper()
	bin, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	for _, name := range []string{"cache", "cache2", "source", "var/lib"} {
		require.NoError(t, os.MkdirAll(filepath.Join(bin, name), 0700))
	}
	dir := bin + "/var/lib/opsx-redis-restores/audit"
	for name, script := range map[string]string{
		"sudo":      "read -r password; shift 4; exec \"$@\"",
		"meminfo":   "MemAvailable: 102400 kB\n",
		"mountinfo": "1 0 0:1 / / rw - ext4 /dev/root rw\n",
		"stat":      `if [ "$CHANGE" = unsafe ]; then echo 1000:777; else echo 0:700; fi`,
		"chown":     `[ "$1" = 999:1000 ]`,
		"df":        `echo header; if [ "$CHANGE" = disk ]; then echo 'fs 2 2 0'; else echo 'fs 102400 0 102400'; fi`,
		"docker":    restoreDocker,
	} {
		if name == "meminfo" && change == "memory" {
			script = "MemAvailable: 0 kB\n"
		}
		if name != "meminfo" && name != "mountinfo" {
			script = "#!/bin/sh\nset -eu\n" + script + "\n"
		}
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0700))
	}
	c, _ := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
		if string(in) == "test\n"+redisTestPassword {
			return fmt.Sprintf("%064d sha256:%064d %040d\n", 1, 3, 1), "", 0
		}
		cmd = strings.NewReplacer("=/var/lib/opsx-redis-restores", "="+filepath.Dir(dir), "'/var/lib/opsx-redis-restores", "'"+filepath.Dir(dir), "/proc/meminfo", bin+"/meminfo", "/proc/self/mountinfo", bin+"/mountinfo", "mv -nT ", "mv -n ").Replace(cmd)
		shell := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd)
		shell.Env = []string{"PATH=" + bin + ":/usr/bin:/bin:/sbin", "CHANGE=" + change, "D=" + dir}
		shell.Stdin = bytes.NewReader(in)
		var stderr bytes.Buffer
		shell.Stderr = &stderr
		out, _ := shell.Output()
		if stderr.Len() > 0 {
			t.Log(stderr.String())
		}
		return string(out), stderr.String(), uint32(shell.ProcessState.ExitCode())
	})
	src := redisTestSource(bin + "/cache")
	src.DataDir = bin + "/source"
	return c, src, dir
}

const restoreDocker = `image=$(printf 'sha256:%064d' 3)
target=$(printf '%064d' 4)
loader=$(printf '%064d' 5)
case "$1" in
 ps) if [ "$CHANGE" = stopped ]; then echo "$target"; fi;;
 create)
  case "$*" in *"--network none"*"--port 0"*"--unixsocket /tmp/opsx-redis.sock"*"--unixsocketperm 700"*) ;; *) exit 1;; esac
  case "$*" in *"--pull never"*"$image"*) ;; *) exit 1;; esac
  case "$*" in *"--restart no"*) ;; *) exit 1;; esac
  while [ $# -gt 0 ]; do
   case "$1" in
    --name) name=$2;;
    opsx.redis.operation=*) op=${1#*=};;
    opsx.redis.source=*) source=${1#*=};;
    opsx.redis.backup=*) [ "${1#*=}" = backup-1 ];;
    --appendonly) aof=$2;;
    --aof-load-truncated) [ "$2" = no ];;
   esac
   shift
  done
  if [ "$name" = opsx-redis-restore-audit ]; then id=$target; [ "$aof" = yes ]; else id=$loader; [ "$name" = opsx-redis-loader-"$op" ]; [ "$aof" = no ]; fi
  echo "$id|$image|/$name|$source|backup-1|$op|none|no|0|1|bind|$D|/data|true" >"$D.$id"
  echo "$id";;
 inspect)
  for id do :; done
  if [ "$id" = "$loader" ] && [ "$CHANGE" = bad_label ] && [ -e "$D.probe" ]; then echo different; else cat "$D.$id"; fi;;
 run)
  case "$*" in
   *redis-check-rdb*)
    [ "$CHANGE" != checker ] || exit 1
    echo '999:1000'
    case "$CHANGE" in zero) n=0;; expired) n=1;; *) n=4;; esac
    echo "[info] $n keys read";;
   *redis-check-aof*)
    case "$*" in *readonly*|*--fix*) exit 1;; *"--user redis"*) ;; *) exit 1;; esac
    [ "$CHANGE" != manifest ];;
   *) exit 1;;
  esac;;
 start)
  if [ "$2" = "$target" ]; then [ -e "$D.removed" ]; fi
  echo "$2";;
 stop) echo "$loader";;
 rm) [ "$2" = "$loader" ]; touch "$D.removed"; echo "$loader";;
 restart) [ ! -e "$D.probe" ]; touch "$D.restarted"; echo "$target";;
 exec)
  id=$2
  case "$*" in
   *"INFO server memory persistence keyspace"*)
    [ "$CHANGE" != missing ] || exit 1
    run=1; loaded=3; expired=1; aof=0; writing=0; scheduled=0; status=ok; write=ok
    if [ -e "$D.aof" ]; then
     aof=1
     case "$CHANGE" in
      rewrite) writing=1; touch "$D.polling";;
      scheduled) scheduled=1; touch "$D.polling";;
      rewrite_failed) status=err;;
      write_error) write=err;;
     esac
    fi
    if [ "$id" = "$target" ]; then run=2; fi
    if [ -e "$D.restarted" ] && [ "$CHANGE" != same_run ]; then run=3; fi
    case "$CHANGE" in load) loaded=2;; zero) loaded=0;expired=0;; expired) loaded=0;; esac
    printf '# Server\r\nrun_id:%040d\r\n# Memory\r\n' "$run"
    if [ "$CHANGE" = fork_memory ]; then echo used_memory:104857600; else echo used_memory:1024; fi
    echo '# Persistence'
    printf '%s\r\n' loading:0 rdb_last_load_keys_loaded:$loaded aof_enabled:$aof aof_rewrite_in_progress:$writing aof_rewrite_scheduled:$scheduled aof_last_bgrewrite_status:$status aof_last_write_status:$write
    if [ "$CHANGE" != fields ]; then echo rdb_last_load_keys_expired:$expired; fi
    [ "$CHANGE" != missing_keyspace ] || exit 0
    echo '# Keyspace'
    if [ "$CHANGE" != zero ] && [ "$CHANGE" != expired ]; then
     if [ -e "$D.restarted" ]; then echo 'db0:keys=1,expires=0,avg_ttl=0,subexpiry=0'; else echo 'db0:keys=2,expires=1,avg_ttl=700,subexpiry=0'; fi
     if [ "$CHANGE" = lost_first ] && [ "$id" = "$target" ]; then exit 0; fi
     if [ "$CHANGE" = lost_restart ] && [ -e "$D.restarted" ]; then exit 0; fi
     echo 'db7:keys=1,expires=0,avg_ttl=0,subexpiry=0'
    fi;;
   *"SET "*" NX") [ "$CHANGE" != collision ] || exit 0; shift $(($#-2)); echo "$1" > "$D.probe"; echo OK;;
   *"CONFIG SET appendonly yes") [ "$id" = "$loader" ]; touch "$D.aof"; echo OK;;
   *" GET "*) if [ "$CHANGE" = bad_probe ]; then echo 'private data'; else cat "$D.probe"; fi;;
   *" DEL "*) [ "$id" = "$target" ]; rm "$D.probe"; echo 1;;
   *" EXISTS "*) if [ -f "$D.probe" ] || [ "$CHANGE" = resurrected ]; then echo 1; else echo 0; fi;;
   *) exit 1;;
  esac;;
 *) exit 1;;
esac`
