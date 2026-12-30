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
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type RedisRestore struct {
	Target, BackupID, SHA256 string
	SizeBytes                int64
}

const redisRestoreRoot = "/var/lib/opsx-redis-restores"

var (
	redisTarget      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	redisBackupLabel = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	redisReservation = regexp.MustCompile(`^([a-f0-9]{64}) ([a-f0-9]{64}) ([0-9]+)\n$`)
	redisRunID       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	redisDB          = regexp.MustCompile(`^(db[0-9]+):keys=([0-9]+),expires=([0-9]+),avg_ttl=[0-9]+,subexpiry=[0-9]+$`)
)

// RestoreRedis creates a new inspection target. After a failed SSH command
// there is no safe way to infer how far Docker got from the name alone.
func (c *Client) RestoreRedis(ctx context.Context, src RedisSource, req RedisRestore, in io.Reader) error {
	if !redisTarget.MatchString(req.Target) || !redisBackupLabel.MatchString(req.BackupID) || !isHexSHA256(req.SHA256) || req.SizeBytes < 18 || req.SizeBytes == 1<<63-1 || in == nil {
		return errors.New("Redis 恢复参数无效")
	}
	rt, err := c.redisRuntime(ctx, src)
	if err != nil {
		return err
	}
	op := randomHex(16)
	name := "opsx-redis-restore-" + req.Target
	dir := redisRestoreRoot + "/" + req.Target
	r := redisRecovery{client: c, header: fmt.Sprintf(`set +x
set -eu
umask 077
root=%s
dir=%s
name=%s
op=%s
loader=opsx-redis-loader-$op
image=%s
project=%s
backup=%s
`, shellQuote(redisRestoreRoot), shellQuote(dir), name, op, rt.ImageID, path.Base(src.Dir), req.BackupID)}
	if err := r.restore(ctx, src, req, io.LimitReader(in, req.SizeBytes+1)); err != nil {
		return fmt.Errorf("%w，请人工核对目标 %s、临时容器 opsx-redis-loader-%s 及目录 %s 是否残留", err, name, op, dir)
	}
	return nil
}

type redisRecovery struct {
	client *Client
	header string
}

type redisRestoreReply struct{ strings.Builder }

func (b *redisRestoreReply) Write(p []byte) (int, error) {
	if len(p) > 65536-b.Len() {
		return 0, errors.New("Redis 恢复响应过长")
	}
	return b.Builder.Write(p)
}

func (r redisRecovery) run(ctx context.Context, phase, cmd string, in io.Reader) (string, error) {
	var reply redisRestoreReply
	err := r.client.runPrivStreamChecked(ctx, r.header+cmd, in, &reply, streamRedis)
	if err != nil {
		var code redisExit
		if errors.As(err, &code) {
			switch code {
			case 75:
				return "", code
			case 81:
				return "", errors.New("Redis 目标目录或容器名冲突，或路径不安全")
			case 82:
				phase = "RDB 导入校验"
			case 83:
				phase = "容器身份校验"
			case 84:
				phase = "AOF 文件校验"
			}
		}
		if ctx.Err() != nil {
			return "", fmt.Errorf("Redis %s失败: %w", phase, ctx.Err())
		}
		return "", fmt.Errorf("Redis %s失败", phase)
	}
	return reply.String(), nil
}

func (r redisRecovery) restore(ctx context.Context, src RedisSource, req RedisRestore, in io.Reader) error {
	cmd := fmt.Sprintf("deployment=%s\nsource=%s\nsize=%d\nsum=%s\n", shellQuote(src.Dir), shellQuote(src.DataDir), req.SizeBytes, strings.ToLower(req.SHA256))
	// Linux mountinfo escapes whitespace and backslashes. Use ENVIRON
	// below to avoid a second round of backslash processing by awk -v.
	escape := strings.NewReplacer(" ", `\040`, "\t", `\011`, "\\", `\134`)
	cmd += "export dep_mount=" + shellQuote(escape.Replace(src.Dir)) + " src_mount=" + shellQuote(escape.Replace(src.DataDir)) + "\n"
	out, err := r.run(ctx, "隔离容器准备", cmd+redisReserve, in)
	if err != nil {
		return err
	}
	match := redisReservation.FindStringSubmatch(out)
	if match == nil || match[1] == match[2] {
		return errors.New("Redis 隔离容器标识无效")
	}
	count, err := strconv.ParseUint(match[3], 10, 63)
	if err != nil {
		return errors.New("Redis RDB 键数无效")
	}
	r.header += "target=" + match[1] + "\ntmp=" + match[2] + "\n" + redisOwnership
	loaded, err := r.wait(ctx, false, false)
	if err != nil {
		return err
	}
	n, e1 := strconv.ParseUint(loaded.fields["rdb_last_load_keys_loaded"], 10, 63)
	expired, e2 := strconv.ParseUint(loaded.fields["rdb_last_load_keys_expired"], 10, 63)
	if e1 != nil || e2 != nil || n+expired != count {
		return errors.New("Redis RDB 加载键数不符")
	}
	used, err := strconv.ParseUint(loaded.fields["used_memory"], 10, 63)
	if err != nil || used == 0 {
		return redisExit(75)
	}
	r.header += fmt.Sprintf("used=%d\n", used)

	// The marker is independent of all labels. NX prevents clobbering an
	// existing key. Even a completely expired snapshot must replay it.
	r.header += "probe=opsx-restore-" + randomHex(16) + "\nvalue=" + randomHex(32) + "\n"
	rewrite, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if _, err = r.run(rewrite, "AOF 转换", redisEnableAOF, nil); err != nil {
		return err
	}
	ready, err := r.wait(rewrite, false, true)
	if err != nil {
		return err
	}
	if ready.fields["run_id"] != loaded.fields["run_id"] {
		return errors.New("Redis 临时容器已重启")
	}
	if _, err = r.run(ctx, "AOF 切换", redisStartAOF, nil); err != nil {
		return err
	}
	if _, err = r.wait(ctx, true, true); err != nil {
		return err
	}
	if _, err = r.run(ctx, "AOF 探针读取或删除", redisRemoveProbe, nil); err != nil {
		return err
	}
	before, err := r.wait(ctx, true, true)
	if err != nil {
		return err
	}
	if !maps.Equal(loaded.permanent, before.permanent) {
		return errors.New("Redis AOF 转换后永久键数不符")
	}
	if _, err = r.run(ctx, "隔离实例重启", `owned "$target" "$name"
docker restart --timeout -1 "$target" >/dev/null`, nil); err != nil {
		return err
	}
	after, err := r.wait(ctx, true, true)
	if err != nil {
		return err
	}
	if before.fields["run_id"] == after.fields["run_id"] || !maps.Equal(before.permanent, after.permanent) {
		return errors.New("Redis 重启标识或各库永久键数不符")
	}
	_, err = r.run(ctx, "重启后探针复核", `owned "$target" "$name"
exists=$(cli "$target" EXISTS "$probe")
[ "$exists" = 0 ]`, nil)
	return err
}

// The restore root and its parents remain under root's control. Fail closed
// on symlinks, overlapping source paths and bind aliases of those paths.
const redisReserve = `parent=${root%/*}
for p in "${parent%/*}" "$parent"; do
  [ -d "$p" ] && [ ! -L "$p" ] || exit 81
  mode=$(stat -c '%u:%a' "$p") || exit 81
  case "$mode" in 0:[0-7][0145][0145]) ;; *) exit 81;; esac
done
for p in "$source" "$deployment"; do
  [ -d "$p" ] && [ "$(realpath "$p")" = "$p" ] || exit 81
  case "$p/" in "$root/"*) exit 81;; esac
  case "$root/" in "$p/"*) exit 81;; esac
  for ancestor in "$root" "$parent" "${parent%/*}" /; do
    [ ! "$p" -ef "$ancestor" ] || exit 81
  done
  while [ -n "$p" ]; do
    [ ! "$p" -ef "$root" ] || exit 81
    p=${p%/*}
  done
done
awk -v root="$root" '
  BEGIN { src=ENVIRON["src_mount"]; dep=ENVIRON["dep_mount"] }
  $5 == "/" { found=1 }
  $5 == root || ($4 != "/" && (index(root"/",$5"/")==1 || index(src"/",$5"/")==1 || index(dep"/",$5"/")==1)) { bad=1 }
  END { if (!found || bad) exit 1 }
' /proc/self/mountinfo || exit 81
existing=$(docker ps -a -q --filter "name=^/${name}$" </dev/null)
[ -z "$existing" ] || exit 81
[ -d "$root" ] || mkdir -m 700 "$root" || exit 81
[ ! -L "$root" ] && [ "$(realpath "$root")" = "$root" ] && [ "$(stat -c '%u:%a' "$root")" = 0:700 ] || exit 81
# Allow for both RDB and AOF, and copy-on-write while rewriting.
available=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
space=$(df -Pk "$root") || exit 75
free=$(printf '%s\n' "$space" | awk 'NR==2 {print $4}')
need=$((2 * (size / 1024 + 1)))
[ "$available" -gt "$need" ] && [ "$free" -gt "$need" ] || exit 75
mkdir -m 700 "$dir" || exit 81
create() {
  docker create --name "$1" --pull never --network none --restart no \
    --label "opsx.redis.source=$project" --label "opsx.redis.backup=$backup" --label "opsx.redis.operation=$op" \
    --mount "type=bind,src=$dir,dst=/data" --user redis --entrypoint redis-server "$image" \
    --port 0 --unixsocket /tmp/opsx-redis.sock --unixsocketperm 700 --save "" --dir /data \
    --dbfilename dump.rdb --appendonly "$2" --aof-load-truncated no --appendfsync always </dev/null
}
# Reserve the final name, even while the loader is being prepared.
target=$(create "$name" yes) || exit 81
file="$dir/.incoming-$op"
set -C
cat >"$file" || exit 82
set +C
[ "$(wc -c <"$file")" -eq "$size" ] || exit 82
actual=$(sha256sum "$file") || exit 82
[ "${actual%% *}" = "$sum" ] || exit 82
checked=$(docker run --rm --pull never --network none --mount "type=bind,src=$dir,dst=/data,readonly" \
  --entrypoint sh "$image" -ec '
    uid=$(id -u redis)
    gid=$(id -g redis)
    echo "$uid:$gid"
    redis-check-rdb "$1"
  ' sh "/data/.incoming-$op" </dev/null) || exit 82
owner=$(printf '%s\n' "$checked" | head -1)
printf '%s\n' "$owner" | grep -Eq '^[1-9][0-9]*:[1-9][0-9]*$' || exit 82
keys=$(printf '%s\n' "$checked" | awk '/^\[info\] [0-9]+ keys read$/ {print $2; n++} END {if (n!=1) exit 1}') || exit 82
[ ! -e "$dir/dump.rdb" ] && [ ! -L "$dir/dump.rdb" ] || exit 81
mv -nT "$file" "$dir/dump.rdb"
[ ! -e "$file" ] && [ -s "$dir/dump.rdb" ] || exit 82
chown "$owner" "$dir/dump.rdb" "$dir"
tmp=$(create "$loader" no)
for id in "$tmp" "$target"; do
  case "$id" in *[!0-9a-f]*) exit 83;; esac
  [ "${#id}" = 64 ] || exit 83
done
[ -s "$dir/dump.rdb" ] && [ ! -L "$dir/dump.rdb" ] || exit 82
docker start "$tmp" >/dev/null
printf '%s %s %s\n' "$target" "$tmp" "$keys"
`

const redisOwnership = `owned() {
  actual=$(docker inspect --type container --format '{{.Id}}|{{.Image}}|{{.Name}}|{{index .Config.Labels "opsx.redis.source"}}|{{index .Config.Labels "opsx.redis.backup"}}|{{index .Config.Labels "opsx.redis.operation"}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.RestartPolicy.Name}}|{{len .HostConfig.PortBindings}}|{{len .Mounts}}{{range .Mounts}}|{{.Type}}|{{.Source}}|{{.Destination}}|{{.RW}}{{end}}' "$1") || exit 83
  [ "$actual" = "$1|$image|/$2|$project|$backup|$op|none|no|0|1|bind|$dir|/data|true" ] || exit 83
}
cli() {
  id=$1
  shift
  docker exec "$id" redis-cli -s /tmp/opsx-redis.sock -e --raw "$@"
}
`

const redisEnableAOF = `owned "$tmp" "$loader"
# Compressed RDB size may be much smaller than the loaded instance.
available=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) || exit 75
[ "$available" -gt "$((used / 1024))" ] || exit 75
result=$(cli "$tmp" SET "$probe" "$value" NX)
[ "$result" = OK ]
result=$(cli "$tmp" CONFIG SET appendonly yes)
[ "$result" = OK ]`

// Redis 7.4's checker opens even the base file read/write without --fix.
// Only expose the stopped loader's directory, as its unprivileged user.
const redisStartAOF = `owned "$tmp" "$loader"
docker stop --timeout -1 "$tmp" >/dev/null
docker run --rm --pull never --network none --user redis --mount "type=bind,src=$dir,dst=/data" \
  --entrypoint sh "$image" -ec '
    cd /data/appendonlydir
    manifest=appendonly.aof.manifest
    test -s "$manifest"
    grep -Eq "^file appendonly\.aof\.[0-9]+\.base\.rdb seq [0-9]+ type b$" "$manifest"
    grep -Eq "^file appendonly\.aof\.[0-9]+\.incr\.aof seq [0-9]+ type i$" "$manifest"
    redis-check-aof "$manifest"
  ' >/dev/null || exit 84
owned "$tmp" "$loader"
docker rm "$tmp" >/dev/null
owned "$target" "$name"
docker start "$target" >/dev/null`

const redisRemoveProbe = `owned "$target" "$name"
stored=$(cli "$target" GET "$probe")
[ "$stored" = "$value" ]
removed=$(cli "$target" DEL "$probe")
[ "$removed" = 1 ]`

type redisState struct {
	fields    map[string]string
	permanent map[string]uint64
}

func (r redisRecovery) wait(ctx context.Context, final, aof bool) (redisState, error) {
	var zero redisState
	cmd := "id=$tmp\nowned \"$id\" \"$loader\"\n"
	if final {
		cmd = "id=$target\nowned \"$id\" \"$name\"\n"
	}
	cmd += `docker exec "$id" sh -ec '
  test -s /data/dump.rdb
  if [ ! -S /tmp/opsx-redis.sock ]; then echo waiting; exit; fi
  exec redis-cli -s /tmp/opsx-redis.sock -e --raw INFO server memory persistence keyspace
'`
	for {
		out, err := r.run(ctx, "加载与持久化状态检查", cmd, nil)
		if err != nil {
			return zero, err
		}
		if out != "waiting\n" {
			state, busy, err := parseRedisState(out, aof)
			if err != nil || !busy {
				return state, err
			}
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func parseRedisState(out string, aof bool) (redisState, bool, error) {
	bad := errors.New("Redis 加载、AOF 或逻辑库状态异常")
	var zero redisState
	fields := make(map[string]string)
	keys := make(map[string]uint64)
	keyspace := false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# ") {
			if keyspace {
				return zero, false, bad
			}
			keyspace = line == "# Keyspace"
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if _, dup := fields[name]; !ok || dup {
			return zero, false, bad
		}
		fields[name] = value
		if keyspace {
			m := redisDB.FindStringSubmatch(line)
			if m == nil {
				return zero, false, bad
			}
			n, e1 := strconv.ParseUint(m[2], 10, 63)
			expires, e2 := strconv.ParseUint(m[3], 10, 63)
			if e1 != nil || e2 != nil || expires > n {
				return zero, false, bad
			}
			if n > expires {
				keys[name] = n - expires
			}
		}
	}
	if fields["loading"] == "1" {
		return zero, true, nil
	}
	if !keyspace || !redisRunID.MatchString(fields["run_id"]) || fields["loading"] != "0" ||
		fields["aof_enabled"] != map[bool]string{true: "1", false: "0"}[aof] ||
		fields["aof_last_bgrewrite_status"] != "ok" || fields["aof_last_write_status"] != "ok" {
		return zero, false, bad
	}
	for _, key := range []string{"aof_rewrite_in_progress", "aof_rewrite_scheduled"} {
		if fields[key] == "1" && aof {
			return zero, true, nil
		}
		if fields[key] != "0" {
			return zero, false, bad
		}
	}
	return redisState{fields: fields, permanent: keys}, false, nil
}
