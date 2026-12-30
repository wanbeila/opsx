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
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const redisBody = "REDIS0012\x00\n\xff12345678"
const redisTestPassword = " test'\" \\ $word \n"

func redisTestSource(dir string) RedisSource {
	return RedisSource{Dir: dir, DataDir: "/srv/data", Image: "mirror/library/redis:7.4-alpine", Password: redisTestPassword}
}

func redisSSH(t *testing.T, handler execSplitHandler) (*Client, *mockSSHServer) {
	t.Helper()
	srv := startMockSSHServerSplit(t, "ops", "test", func(cmd string, in []byte) (string, string, uint32) {
		if cmd == "sudo -n true" {
			return "", "", 1
		}
		return handler(cmd, in)
	})
	c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "ops", Password: "test", HostKeyFP: srv.hostFP})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c, srv
}

func redisTestFrame(body string) string {
	return fmt.Sprintf("%020d %x\n%s", len(body), sha256.Sum256([]byte(body)), body)
}

func TestRedisDumpStream(t *testing.T) {
	c, srv := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
		return redisTestFrame(redisBody), "", 0
	})
	var out bytes.Buffer
	require.NoError(t, c.DumpRedis(t.Context(), redisTestSource("/srv/cache"), &out))
	require.Equal(t, redisBody, out.String())
	calls := srv.recordedCalls()
	require.Len(t, calls, 2)
	require.Equal(t, "test\n"+redisTestPassword, string(calls[1].Stdin))
	for _, bad := range []string{"$word", "--requirepass", "redis-cli -a", ".Config.Cmd", "dump.rdb"} {
		require.NotContains(t, calls[1].Cmd, bad)
	}
}

type redisFullDisk struct{}

func (redisFullDisk) Write([]byte) (int, error) { return 0, errors.New("private data") }

func TestRedisDumpFailure(t *testing.T) {
	frame := redisTestFrame(redisBody)
	for _, tc := range []struct {
		name, body, diagnostic string
		code                   uint32
	}{
		{"exit", frame, "private data", 87}, {"stderr", frame, "private data", 0},
		{"short", frame[:len(frame)-1], "", 0}, {"long", frame + "private data", "", 0},
		{"prefix", "private data" + frame, "", 0}, {"length", strings.Repeat("9", 20) + frame[20:], "", 0},
		{"sha", frame[:len(frame)-1] + "x", "", 0}, {"empty", "", "", 0}, {"disk", frame, "", 0},
		{"disconnect", frame, "", 0}, {"cancel", frame, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := make(chan *Client, 1)
			c, _ := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
				switch tc.name {
				case "cancel":
					cancel()
				case "disconnect":
					_ = (<-client).Close()
				}
				return tc.body, tc.diagnostic, tc.code
			})
			client <- c
			dest := io.Discard
			if tc.name == "disk" {
				dest = redisFullDisk{}
			}
			err := c.DumpRedis(ctx, redisTestSource("/srv/cache"), dest)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private data")
			require.NotContains(t, err.Error(), "$word")
			require.NotContains(t, err.Error(), "MySQL")
			if tc.name == "disconnect" {
				require.ErrorContains(t, err, "/tmp/opsx-redis-")
			}
			if tc.name == "cancel" {
				require.ErrorIs(t, err, context.Canceled)
			}
		})
	}
}

// Execute both host and Alpine-style scripts with local command doubles.
func TestRedisRuntimeMismatch(t *testing.T) {
	for _, change := range []string{"", "password", "anonymous", "query", "image", "mount", "duplicate", "replaced", "restart", "version", "replica",
		"post_role", "post_replica", "post_role_command", "transient_replicaof", "transient_slaveof", "late_replicaof", "sync_disconnect",
		"module", "function", "post_module", "post_function", "transient_function", "transient_module", "reset", "missing_stats", "aof", "checksum", "rewrite", "loading", "save", "persistence", "memory", "cgroup", "disk", "client", "checker", "signal"} {
		t.Run("change_"+change, func(t *testing.T) {
			t.Parallel()
			bin := t.TempDir()
			dir := filepath.Join(bin, "cache")
			require.NoError(t, os.Mkdir(dir, 0700))
			for name, body := range map[string]string{
				"cache/.opsx-compose.env": "OPSX_COMPOSE_PROJECT=cache\nOPSX_COMPOSE_FILE=docker-compose.yml\n",
				"cache/dump.rdb":          "stale",
				"meminfo":                 "MemAvailable: 1024 kB\n",
				"sudo":                    "#!/bin/sh\nread -r password; shift 4; exec \"$@\"\n",
				"docker":                  redisFakeDocker,
				"redis-cli":               redisFakeCLI,
				"redis-check-rdb":         "#!/bin/sh\n[ \"$CHANGE\" != checker ] && [ -s \"$1\" ]\n",
				"df":                      "#!/bin/sh\necho header; if [ \"$CHANGE\" = disk ]; then echo 'fs 2 2 0'; else echo 'fs 1024 0 1024'; fi\n",
			} {
				require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(body), 0700))
			}
			if change == "cgroup" {
				require.NoError(t, os.WriteFile(filepath.Join(bin, "memory.max"), []byte("2048"), 0600))
				require.NoError(t, os.WriteFile(filepath.Join(bin, "memory.current"), []byte("1900"), 0600))
			}
			src := redisTestSource(dir)
			if change == "password" {
				src.Password = "wrong"
			}
			c, _ := redisSSH(t, func(cmd string, in []byte) (string, string, uint32) {
				cmd = strings.ReplaceAll(cmd, "/proc/meminfo", bin+"/meminfo")
				cmd = strings.ReplaceAll(cmd, "/sys/fs/cgroup/", bin+"/")
				cmd = strings.ReplaceAll(cmd, "/tmp/opsx-redis-", bin+"/opsx-redis-")
				shell := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd)
				shell.Env = []string{"PATH=" + bin + ":/usr/bin:/bin:/sbin", "CHANGE=" + change, "EXPECTED=" + redisTestPassword}
				shell.Stdin = bytes.NewReader(in)
				var stderr bytes.Buffer
				shell.Stderr = &stderr
				out, _ := shell.Output()
				return string(out), stderr.String(), uint32(shell.ProcessState.ExitCode())
			})
			var out bytes.Buffer
			err := c.DumpRedis(t.Context(), src, &out)
			if change == "" || change == "sync_disconnect" {
				require.NoError(t, err)
				require.Equal(t, redisBody, out.String())
				if change == "sync_disconnect" {
					require.FileExists(t, filepath.Join(dir, "disconnected"))
				}
				runtime, err := c.redisRuntime(t.Context(), src)
				require.NoError(t, err)
				require.Equal(t, fmt.Sprintf("%064d", 1), runtime.ContainerID)
				require.Equal(t, fmt.Sprintf("sha256:%064d", 3), runtime.ImageID)
				require.Equal(t, fmt.Sprintf("%040d", 1), runtime.RunID)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "private data")
				require.NotContains(t, err.Error(), "$word")
				switch change {
				case "replaced", "restart", "post_role", "post_replica", "post_role_command", "late_replicaof":
					require.Equal(t, redisBody, out.String())
				case "client", "checker", "signal", "post_module", "post_function", "transient_function", "transient_module", "reset", "transient_replicaof", "transient_slaveof":
					require.FileExists(t, filepath.Join(dir, "exported"))
					require.Empty(t, out.Bytes())
				default:
					require.NoFileExists(t, filepath.Join(dir, "exported"))
					require.Empty(t, out.Bytes())
				}
			}
			leftovers, err := filepath.Glob(filepath.Join(bin, "opsx-redis-*"))
			require.NoError(t, err)
			require.Empty(t, leftovers)
		})
	}
}

const redisFakeDocker = `#!/bin/sh
id=$(printf '%064d' 1)
case "$1" in
 compose)
   [ "$*" = "compose -p cache -f docker-compose.yml ps -a -q redis" ] || exit 1
   if [ "$CHANGE" = replaced ] && [ -f exported ]; then printf '%064d\n' 2; else echo "$id"; fi
   if [ "$CHANGE" = duplicate ]; then echo "$id"; fi;;
 inspect)
   image=mirror/library/redis:7.4-alpine; mount=/srv/data
   if [ "$CHANGE" = image ]; then image=other/redis:7.4-alpine; fi
   if [ "$CHANGE" = mount ]; then mount=/other; fi
   printf '%s|sha256:%064d|running|cache|redis|1|bind|%s|/data|true|%s\n' "$id" 3 "$mount" "$image";;
 exec)
   [ "$2 $3 $4" = "-i $id sh" ] || exit 1
   shift 3; exec "$@";;
 *) exit 1;;
esac`

const redisFakeCLI = `#!/bin/sh
if [ -z "$REDISCLI_AUTH" ]; then
  if [ "$CHANGE" = anonymous ]; then echo PONG; else echo 'NOAUTH Authentication required.'; fi
  exit
fi
[ "$REDISCLI_AUTH" = "$EXPECTED" ] || { echo 'private data' >&2; exit 1; }
[ "$1" = -e ] || exit 1
shift
case "$*" in
  *PING)
    echo PONG
    if [ "$CHANGE" = query ]; then exit 1; fi
    if [ "$CHANGE" = late_replicaof ] && [ -f exported ]; then touch transferred; fi;;
  *"INFO commandstats")
    [ "$CHANGE" != missing_stats ] || exit 0
    printf '%s\r\n' '# Commandstats' 'cmdstat_ping:calls=2,usec=7' 'cmdstat_function|load:calls=1,usec=4'
    # A round trip to replica and back after the first INFO role sample
    # must be detected even if ROLE already sees a standalone master.
    if [ "$CHANGE" = transient_replicaof ] && [ -f sampled ]; then echo 'cmdstat_replicaof:calls=2,usec=4'; fi
    if [ -f exported ]; then
      echo 'cmdstat_sync:calls=1,usec=5'
      case "$CHANGE" in
        transient_slaveof) echo 'cmdstat_slaveof:calls=2,usec=4';;
        late_replicaof) if [ -f transferred ]; then echo 'cmdstat_replicaof:calls=2,usec=4'; fi;;
        transient_function) echo 'cmdstat_function|restore:calls=1,usec=4'; echo 'cmdstat_function|delete:calls=1,usec=1';;
        transient_module) echo 'cmdstat_module|loadex:calls=1,usec=4'; echo 'cmdstat_module|unload:calls=1,usec=1';;
        reset) echo 'cmdstat_config|resetstat:calls=1,usec=4';;
        *) echo 'cmdstat_function|list:calls=2,usec=8'; echo 'cmdstat_get:calls=2,usec=3';;
      esac
    fi;;
  *INFO*)
    touch sampled
    run=1
    if [ "$CHANGE" = restart ] && [ -f exported ]; then run=2; fi
    printf 'run_id:%040d\r\n' "$run"
    case "$CHANGE" in
      version) edit='s/7.4.12/7.40.12/';;
      memory) edit='s/used_memory:1024/used_memory:10485760/';;
      aof) edit='s/aof_enabled:1/aof_enabled:0/';;
      replica) edit='s/connected_slaves:0/connected_slaves:1/';;
      post_role) edit=''; if [ -f exported ]; then edit='s/role:master/role:slave/'; fi;;
      post_replica) edit=''; if [ -f exported ]; then edit='s/connected_slaves:0/connected_slaves:1/'; fi;;
      sync_disconnect)
        edit=''
        if [ -f exported ] && [ ! -f disconnected ]; then
          edit='s/connected_slaves:0/connected_slaves:1/'
          touch disconnected
        fi;;
      loading) edit='s/loading:0/loading:1/';;
      rewrite) edit='s/aof_rewrite_in_progress:0/aof_rewrite_in_progress:1/';;
      save) edit='s/rdb_bgsave_in_progress:0/rdb_bgsave_in_progress:1/';;
      persistence) edit='s/aof_last_write_status:ok/aof_last_write_status:err/';;
      *) edit='';;
    esac
    printf '%s\r\n' redis_mode:standalone redis_version:7.4.12 role:master connected_slaves:0 loading:0 async_loading:0 rdb_bgsave_in_progress:0 rdb_last_bgsave_status:ok aof_enabled:1 aof_rewrite_in_progress:0 aof_rewrite_scheduled:0 aof_last_bgrewrite_status:ok aof_last_write_status:ok used_memory:1024 |
      sed "$edit"
    ;;
  *ROLE)
    if [ "$CHANGE" = post_role_command ] && [ -f exported ]; then echo '["slave"]'; else echo '["master",0,[]]'; fi;;
  *"MODULE LIST") if [ "$CHANGE" = module ] || { [ "$CHANGE" = post_module ] && [ -f exported ]; }; then echo '[{}]'; else echo '[]'; fi;;
  *"FUNCTION LIST") if [ "$CHANGE" = function ] || { [ "$CHANGE" = post_function ] && [ -f exported ]; }; then echo '[{}]'; else echo '[]'; fi;;
  *"CONFIG GET dir") printf 'dir\n/data\n';;
  *"CONFIG GET appendonly") printf 'appendonly\nyes\n';;
  *"CONFIG GET rdbchecksum") printf 'rdbchecksum\n'; if [ "$CHANGE" = checksum ]; then echo no; else echo yes; fi;;
  --rdb*)
    [ ! -e "$2" ] || exit 1
    touch exported
    printf 'REDIS0012\000\n\37712345678' >"$2"
    echo 'private data' >&2
    if [ "$CHANGE" = client ]; then exit 1; fi
    if [ "$CHANGE" = signal ]; then kill -TERM "$PPID"; fi;;
  *) exit 1;;
esac`

func TestRedisFrameBounded(t *testing.T) {
	// Fragment the entire header and repeatedly send the same 64 KiB chunk.
	// The write count must advance with each chunk, independently of EOF.
	const chunks = 512
	block := make([]byte, 64<<10)
	digest := sha256.New()
	for range chunks {
		digest.Write(block)
	}
	var dest redisCountWriter
	frame := &redisFrame{out: &dest, h: sha256.New()}
	header := fmt.Sprintf("%020d %x\n", chunks*len(block), digest.Sum(nil))
	for i := range len(header) {
		_, err := frame.Write([]byte{header[i]})
		require.NoError(t, err)
	}
	for i := range chunks {
		_, err := frame.Write(block)
		require.NoError(t, err)
		require.Equal(t, (i+1)*len(block), int(dest))
	}
	require.NoError(t, frame.verify())
}

type redisCountWriter int

func (w *redisCountWriter) Write(p []byte) (int, error) {
	*w += redisCountWriter(len(p))
	return len(p), nil
}
