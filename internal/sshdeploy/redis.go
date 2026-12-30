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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// RedisSource is a single operation's credential. Never log or retain it.
type RedisSource struct {
	Dir, DataDir, Image, Password string
}

type redisExit int

func (e redisExit) Error() string {
	switch e {
	case 71:
		return "Redis 容器、镜像、挂载或来源不匹配"
	case 72:
		return "Redis 托管密码失效或实例允许匿名访问"
	case 73:
		return "Redis 版本、配置或拓扑不符合单机备份要求"
	case 74:
		return "Redis 加载、快照或 AOF 重写中，或上次持久化异常"
	case 75:
		return "Redis 可用内存或磁盘不足，或无法确认余量"
	case 76:
		return "Redis RDB 快照生成或校验失败"
	case 77:
		return "Redis 导出期间来源已变更"
	}
	return "Redis 远程操作失败"
}

var redisImageTag = regexp.MustCompile(`^redis:7\.4(\.[0-9]+)?-alpine$`)

// Run by full ID, never by a mutable service or container name. Only read
// specific inspect fields since Config.Cmd can contain the deployed password.
func redisCommand(src RedisSource, action string) (string, error) {
	for _, dir := range []string{src.Dir, src.DataDir} {
		if validateRemotePath(dir) != nil || !path.IsAbs(dir) || path.Clean(dir) != dir || dir == "/" || strings.Contains(dir, "|") {
			return "", redisExit(71)
		}
	}
	project := path.Base(src.Dir)
	tag := path.Base(src.Image)
	if !composeProjectRe.MatchString(project) || !redisImageTag.MatchString(tag) || strings.ContainsAny(src.Image, "|\x00\r\n") {
		return "", redisExit(71)
	}
	if src.Password == "" || strings.ContainsRune(src.Password, 0) {
		return "", redisExit(72)
	}
	version := strings.TrimSuffix(strings.TrimPrefix(tag, "redis:"), "-alpine")
	const inspect = `{{.Id}}|{{.Image}}|{{.State.Status}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{len .Mounts}}{{range .Mounts}}|{{.Type}}|{{.Source}}|{{.Destination}}|{{.RW}}{{end}}|{{.Config.Image}}`
	expected := "|running|" + project + "|redis|1|bind|" + src.DataDir + "|/data|true|" + src.Image
	return `set +x
set -eu
cd ` + shellQuote(src.Dir) + ` || exit 71
identity() {
  [ "$(cat .opsx-compose.env)" = ` + shellQuote("OPSX_COMPOSE_PROJECT="+project+"\nOPSX_COMPOSE_FILE=docker-compose.yml") + ` ] || exit 71
  cid=$(docker compose -p ` + shellQuote(project) + ` -f docker-compose.yml ps -a -q redis </dev/null) || exit 71
  case "$cid" in *[!0-9a-f]*) exit 71;; esac
  [ "${#cid}" = 64 ] || exit 71
  actual=$(docker inspect --type container --format ` + shellQuote(inspect) + ` "$cid" </dev/null) || exit 71
  digest=${actual#*|sha256:}
  digest=${digest%%|*}
  case "$digest" in *[!0-9a-f]*) exit 71;; esac
  [ "${#digest}" = 64 ] || exit 71
  [ "$actual" = "$cid|sha256:$digest"` + shellQuote(expected) + ` ] || exit 71
}
identity
before=$actual
docker exec -i "$cid" sh -c ` + shellQuote(redisSetup+action) + ` sh ` + shellQuote(version) + ` "$cid" "sha256:$digest"
identity
[ "$before" = "$actual" ] || exit 77`, nil
}

// Preserve whitespace (including trailing newlines) with a sentinel. Only
// authenticated CLI children inherit the credential, never the checker.
const redisSetup = `set +x
set -eu
umask 077
unset REDISCLI_AUTH password
password=$(cat && printf .) || exit 72
password=${password%.}
[ -n "$password" ] || exit 72
cli() { REDISCLI_AUTH="$password" redis-cli -e "$@"; }
authenticate() {
  anonymous=$(redis-cli --raw PING) || exit 72
  [ "$anonymous" = "NOAUTH Authentication required." ] || exit 72
  pong=$(cli --raw PING) || exit 72
  [ "$pong" = PONG ] || exit 72
}
field() { printf '%s\n' "$info" | awk -F: -v key="$1" '$1 == key { sub(/\r$/, "", $2); print $2 }'; }
# Bracket role and extension checks with counters so even a temporary
# switch to replica or a library loaded only during SYNC invalidates the
# snapshot. Require the authenticated PING and ignore SYNC itself.
mutation_stats() {
  stats=$(cli --raw INFO commandstats) || return 1
  printf '%s\n' "$stats" | awk '
    /^cmdstat_ping:calls=[1-9]/ { ping = 1 }
    /^cmdstat_(replicaof|slaveof):/ ||
    /^cmdstat_function[|](load|restore|delete|flush):/ ||
    /^cmdstat_module[|](load|loadex|unload):/ ||
    /^cmdstat_config[|]resetstat:/ { print }
    END { if (!ping) exit 1 }
  '
}
standalone() {
  [ "$(field role)" = master ] && [ "$(field connected_slaves)" = 0 ] || return 1
  role=$(cli --json ROLE) || return 1
  printf '%s\n' "$role" | grep -Eq '^\["master",[0-9]+,\[\]\]$'
}
authenticate
baseline=$(mutation_stats) || exit 73
info=$(cli --raw INFO server replication persistence memory) || exit 73
run_id=$(field run_id)
case "$run_id" in *[!0-9a-f]*) exit 73;; esac
[ "${#run_id}" = 40 ] || exit 73
version=$(field redis_version)
printf '%s\n' "$version" | grep -Eq '^7\.4\.[0-9]+$' || exit 73
[ "$1" = 7.4 ] || [ "$version" = "$1" ] || exit 73
[ "$(field redis_mode)" = standalone ] && standalone || exit 73
for key in loading async_loading rdb_bgsave_in_progress aof_rewrite_in_progress aof_rewrite_scheduled; do
  [ "$(field "$key")" = 0 ] || exit 74
done
for key in rdb_last_bgsave_status aof_last_bgrewrite_status aof_last_write_status; do
  [ "$(field "$key")" = ok ] || exit 74
done
[ "$(field aof_enabled)" = 1 ] || exit 73
check_extensions() {
  for command in MODULE FUNCTION; do
    items=$(cli --json "$command" LIST) || exit 73
    [ "$items" = '[]' ] || exit 73
  done
}
check_extensions
config() {
  result=$(cli --raw CONFIG GET "$1") || exit 73
  [ "$result" = "$1
$2" ] || exit 73
}
config dir /data
config appendonly yes
config rdbchecksum yes
`

// Budget a full copy-on-write of used memory plus space for the CLI
// snapshot and a potential disk-based SYNC. The check is a point-in-time estimate.
const redisHeadroom = `used=$(field used_memory)
case "$used" in ''|*[!0-9]*) exit 75;; esac
[ "$used" -gt 0 ] || exit 75
available=$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo) || exit 75
[ "$available" -gt "$((used / 1024))" ] || exit 75
if [ -f /sys/fs/cgroup/memory.max ]; then
  limit=$(cat /sys/fs/cgroup/memory.max) || exit 75
  current=$(cat /sys/fs/cgroup/memory.current) || exit 75
elif [ -f /sys/fs/cgroup/memory/memory.limit_in_bytes ]; then
  limit=$(cat /sys/fs/cgroup/memory/memory.limit_in_bytes) || exit 75
  current=$(cat /sys/fs/cgroup/memory/memory.usage_in_bytes) || exit 75
else
  limit=max
fi
[ "$limit" = max ] || [ "$((limit - current))" -gt "$used" ] || exit 75
for dir in /tmp /data; do
  space=$(df -Pk "$dir") || exit 75
  free=$(printf '%s\n' "$space" | awk 'NR == 2 { print $4 }')
  [ "$free" -gt "$((used / 1024))" ] || exit 75
done
`

const redisExport = redisHeadroom + `tmp=$(mktemp -d /tmp/opsx-redis-XXXXXX) || exit 76
file=$tmp/snapshot.rdb
cleanup() { rm -f "$file" && rmdir "$tmp" || exit 76; }
trap cleanup EXIT
trap 'exit 76' HUP INT TERM PIPE
cli --rdb "$file" >/dev/null 2>&1 || exit 76
check_extensions
after=$(mutation_stats) || exit 77
[ "$baseline" = "$after" ] || exit 77
redis-check-rdb "$file" >/dev/null 2>&1 || exit 76
size=$(wc -c <"$file") || exit 76
[ "$size" -ge 18 ] || exit 76
sum=$(sha256sum "$file") || exit 76
printf '%020d %s\n' "$size" "${sum%% *}"
cat "$file" || exit 76
authenticate
info=$(cli --raw INFO server replication) || exit 77
# The RDB client's SYNC connection may still be draining. Allow a single
# bounded recheck for that connection, never for a changed role or run ID.
if [ "$(field connected_slaves)" = 1 ]; then
  [ "$(field run_id)" = "$run_id" ] && [ "$(field role)" = master ] || exit 77
  sleep 1
  info=$(cli --raw INFO server replication) || exit 77
fi
[ "$(field run_id)" = "$run_id" ] && standalone || exit 77
after=$(mutation_stats) || exit 77
[ "$baseline" = "$after" ] || exit 77
`

func (c *Client) DumpRedis(ctx context.Context, src RedisSource, out io.Writer) error {
	if out == nil {
		return errors.New("Redis 归档输出无效")
	}
	cmd, err := redisCommand(src, redisExport)
	if err != nil {
		return err
	}
	frame := &redisFrame{out: out, h: sha256.New()}
	if err := c.runPrivStreamChecked(ctx, cmd, strings.NewReader(src.Password), frame, streamRedis); err != nil {
		var code redisExit
		if errors.As(err, &code) && code >= 71 && code <= 75 {
			return err
		}
		return fmt.Errorf("%w，请核查源容器 /tmp/opsx-redis-*/snapshot.rdb 是否残留", err)
	}
	return frame.verify()
}

var errRedisFrame = errors.New("Redis RDB 传输长度或摘要不符")

// Fixed header: 20 decimal digits, a space, 64 lowercase hex digits, LF.
// The SSH copier may split the header anywhere. Only payload goes to out.
type redisFrame struct {
	out       io.Writer
	h         hash.Hash
	header    [86]byte
	n         int
	remaining int64
}

func (f *redisFrame) Write(p []byte) (int, error) {
	n := copy(f.header[f.n:], p)
	f.n += n
	if f.n < len(f.header) {
		return n, nil
	}
	if n > 0 {
		size, err := strconv.ParseInt(string(f.header[:20]), 10, 64)
		if err != nil || size < 18 || f.header[0] != '0' || f.header[20] != ' ' || f.header[85] != '\n' || !isHexSHA256(string(f.header[21:85])) {
			return n, errRedisFrame
		}
		f.remaining = size
	}
	body := p[n:]
	if int64(len(body)) > f.remaining {
		return n, errRedisFrame
	}
	if len(body) == 0 {
		return n, nil
	}
	written, err := f.out.Write(body)
	if err != nil || written != len(body) {
		return n + written, errors.New("Redis RDB 归档写入失败")
	}
	f.h.Write(body)
	f.remaining -= int64(written)
	return len(p), nil
}

func (f *redisFrame) verify() error {
	if f.n != len(f.header) || f.remaining != 0 || hex.EncodeToString(f.h.Sum(nil)) != string(f.header[21:85]) {
		return errRedisFrame
	}
	return nil
}

// redisRuntime rechecks the same source before an isolated restore. The
// image ID comes from the inspected container, never a tag lookup or pull.
type redisRuntime struct {
	ContainerID, ImageID, RunID string
}

type redisIdentity struct{ strings.Builder }

func (b *redisIdentity) Write(p []byte) (int, error) {
	if len(p) > 178-b.Len() {
		return 0, redisExit(71)
	}
	return b.Builder.Write(p)
}

var redisIdentityPattern = regexp.MustCompile(`^([a-f0-9]{64}) (sha256:[a-f0-9]{64}) ([a-f0-9]{40})\n$`)

func (c *Client) redisRuntime(ctx context.Context, src RedisSource) (redisRuntime, error) {
	cmd, err := redisCommand(src, `printf '%s %s %s\n' "$2" "$3" "$run_id"`)
	if err != nil {
		return redisRuntime{}, err
	}
	var identity redisIdentity
	if err := c.runPrivStreamChecked(ctx, cmd, strings.NewReader(src.Password), &identity, streamRedis); err != nil {
		return redisRuntime{}, err
	}
	parts := redisIdentityPattern.FindStringSubmatch(identity.String())
	if parts == nil {
		return redisRuntime{}, redisExit(71)
	}
	return redisRuntime{ContainerID: parts[1], ImageID: parts[2], RunID: parts[3]}, nil
}
