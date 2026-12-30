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
	"encoding/hex"
	"errors"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/suaniao-tech/opsx/internal/mysqlarchive"
)

type mysqlExit int

func (e mysqlExit) Error() string {
	switch e {
	case 61:
		return "MySQL 容器、镜像、挂载或来源不匹配"
	case 62:
		return "MySQL 8.0.40 未就绪或本地凭据失效"
	case 63:
		return "MySQL 对象清单读取失败"
	case 64:
		return "MySQL 导出失败"
	}
	return "MySQL 远程操作失败"
}

var mysqlShortID = regexp.MustCompile(`^[0-9a-f]{12}$`)

// ForMySQL pins the exact registry and repository stored by the deployment.
func (c *Client) ForMySQL(image string) *Client {
	bound := *c
	bound.mysqlImage = image
	return &bound
}

// Keep the trusted script (including fixed SQL) off command lines. A NUL
// separates it from the optional binary input. Source via a separate fd,
// so mysql can read the archive only from stdin.
func (c *Client) mysqlCommand(dir, dataDir, database, id string) (string, error) {
	if !mysqlarchive.ValidDatabase(database) || !composeProjectRe.MatchString(path.Base(dir)) || (id != "" && !mysqlShortID.MatchString(id)) {
		return "", errors.New("MySQL 来源无效")
	}
	for _, p := range []string{dir, dataDir} {
		if validateRemotePath(p) != nil || !path.IsAbs(p) || path.Clean(p) != p || p == "/" || strings.Contains(p, "|") {
			return "", errors.New("MySQL 来源目录无效")
		}
	}
	const inspect = `{{.State.Running}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{range .Mounts}}{{if eq .Destination "/var/lib/mysql"}}{{.Type}}|{{.Source}}{{end}}{{end}}|{{.Config.Image}}`
	expected := "true|" + path.Base(dir) + "|mysql|bind|" + dataDir + "|"
	const run = `set +x; IFS= read -r -d "" program || exit 61; source /dev/fd/3 3<<<"$program"`
	return `set -eu
cd ` + shellQuote(dir) + `
[ "$(cat .opsx-compose.env)" = ` + shellQuote("OPSX_COMPOSE_PROJECT="+path.Base(dir)+"\nOPSX_COMPOSE_FILE=docker-compose.yml") + ` ] || exit 61
cid=$(` + composeMetaCommand(dir, "ps -a -q mysql </dev/null") + `)
case "$cid" in ''|*[!0-9a-f]*) exit 61 ;; esac
[ "${#cid}" -ge 12 ] || exit 61
short=$(printf '%.12s' "$cid")
pin=` + shellQuote(id) + `
[ -z "$pin" ] || [ "$short" = "$pin" ] || exit 61
actual=$(docker inspect --type container --format ` + shellQuote(inspect) + ` "$cid" </dev/null)
image=${actual##*|}
[ "$actual" = ` + shellQuote(expected) + `"$image" ] || exit 61
case "$image" in mysql:8.0.40|*/mysql:8.0.40) ;; *) exit 61 ;; esac
expected_image=` + shellQuote(c.mysqlImage) + `
[ -z "$expected_image" ] || [ "$image" = "$expected_image" ] || exit 61
` + composeMetaCommand(dir, `exec -T mysql bash -c `+shellQuote(run)+` bash "$short" `+shellQuote(database)), nil
}

const mysqlSetup = `set +x
set -euo pipefail
umask 077
export MYSQL_HISTFILE=/dev/null
unset MYSQL_PWD MYSQL_HOST MYSQL_TCP_PORT MYSQL_UNIX_PORT
[[ "$HOSTNAME" = "$1" && "$MYSQL_DATABASE" = "$2" ]] || exit 61
[[ -n "${MYSQL_ROOT_PASSWORD:-}" ]] || exit 62
cfg=$(mktemp)
cleanup() { rm -f -- "$cfg"; }
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
password=${MYSQL_ROOT_PASSWORD//\\/\\\\}
password=${password//\"/\\\"}
password=${password//$'\n'/\\n}
password=${password//$'\r'/\\r}
password=${password//$'\t'/\\t}
printf '[client]\nuser=root\npassword="%s"\n' "$password" >"$cfg"
unset password MYSQL_ROOT_PASSWORD
opts=(--defaults-file="$cfg" --protocol=SOCKET --socket=/var/run/mysqld/mysqld.sock --default-character-set=utf8mb4)
query() { mysql "${opts[@]}" --batch --skip-column-names --local-infile=0 --binary-mode "$@"; }
live=$(query "$MYSQL_DATABASE" <<'SQL'
SELECT CONCAT_WS('|',DATABASE(),VERSION(),@@datadir);
SQL
) || exit 62
[[ "$live" = "$MYSQL_DATABASE|8.0.40|/var/lib/mysql/" ]] || exit 62
`

func (c *Client) runMySQL(ctx context.Context, dir, dataDir, database, id, script string, in io.Reader, out io.Writer) error {
	if c == nil {
		return errors.New("MySQL 连接无效")
	}
	cmd, err := c.mysqlCommand(dir, dataDir, database, id)
	if err != nil {
		return err
	}
	var input io.Reader = strings.NewReader(mysqlSetup + script + "\n\x00")
	if in != nil {
		input = io.MultiReader(input, in)
	}
	return c.runPrivStreamChecked(ctx, cmd, input, out, true)
}

// Use escaped batch fields for identifiers and hex for arbitrary view SQL.
// Only stable metadata belongs in this comparison (not row counts, index
// cardinality, or AUTO_INCREMENT counters, which may change during DML).
const mysqlInventory = `printf '%s\n' "$1"
query "$MYSQL_DATABASE" <<'SQL' || exit 63
SELECT 'D',SCHEMA_NAME,DEFAULT_CHARACTER_SET_NAME,DEFAULT_COLLATION_NAME
 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME=DATABASE();
SELECT 'X','trigger' FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE() LIMIT 1;
SELECT 'X','routine' FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE() LIMIT 1;
SELECT 'X','view routine' FROM information_schema.VIEW_ROUTINE_USAGE WHERE TABLE_SCHEMA=DATABASE() LIMIT 1;
SELECT 'X','event' FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE() LIMIT 1;
SELECT 'X','foreign key' FROM information_schema.KEY_COLUMN_USAGE
 WHERE TABLE_SCHEMA=DATABASE() AND REFERENCED_TABLE_SCHEMA<>DATABASE() LIMIT 1;
SELECT 'T',TABLE_NAME,ENGINE FROM information_schema.TABLES
 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE<>'VIEW' ORDER BY BINARY TABLE_NAME;
SELECT 'C',SHA2(JSON_ARRAY(TABLE_NAME,ORDINAL_POSITION,COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE,
 COLUMN_DEFAULT,CHARACTER_SET_NAME,COLLATION_NAME,EXTRA,GENERATION_EXPRESSION,COLUMN_COMMENT),256)
 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,ORDINAL_POSITION;
SELECT 'I',TABLE_NAME,INDEX_NAME,SEQ_IN_INDEX,IF(EXPRESSION IS NULL AND COLUMN_NAME IS NOT NULL,COLUMN_NAME,''),NON_UNIQUE FROM information_schema.STATISTICS
 WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,BINARY INDEX_NAME,SEQ_IN_INDEX;
SELECT 'V',TABLE_NAME,CHARACTER_SET_CLIENT,COLLATION_CONNECTION,CHECK_OPTION,HEX(VIEW_DEFINITION)
 FROM information_schema.VIEWS WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME;
SELECT 'U',VIEW_NAME,TABLE_SCHEMA,TABLE_NAME FROM information_schema.VIEW_TABLE_USAGE
 WHERE VIEW_SCHEMA=DATABASE() ORDER BY BINARY VIEW_NAME,BINARY TABLE_SCHEMA,BINARY TABLE_NAME;
SQL
`

type mysqlMetadata struct{ strings.Builder }

func (b *mysqlMetadata) Write(p []byte) (int, error) {
	if len(p) > mysqlarchive.MaxManifest-b.Len() {
		return 0, errors.New("MySQL 对象清单过大")
	}
	return b.Builder.Write(p)
}

func (c *Client) DumpMySQL(ctx context.Context, dir, dataDir, database string, out io.Writer) error {
	if out == nil {
		return errors.New("MySQL 归档输出无效")
	}
	var before, after mysqlMetadata
	if err := c.runMySQL(ctx, dir, dataDir, database, "", mysqlInventory, nil, &before); err != nil {
		return err
	}
	m, id, err := parseMySQLInventory(before.String(), database)
	if err != nil {
		return err
	}
	dump := `mysqldump "${opts[@]}" --single-transaction --quick --hex-blob --no-tablespaces --set-gtid-purged=OFF --skip-triggers --skip-add-drop-table --skip-lock-tables --skip-add-locks --skip-disable-keys --skip-dump-date "$MYSQL_DATABASE" ` + strings.Join(m.Tables, " ") + " || exit 64"
	return mysqlarchive.Write(m, out, func(w io.Writer) error {
		if err := c.runMySQL(ctx, dir, dataDir, database, id, dump, nil, w); err != nil {
			return err
		}
		if err := c.runMySQL(ctx, dir, dataDir, database, id, mysqlInventory, nil, &after); err != nil {
			return err
		}
		if before.String() != after.String() {
			return errors.New("MySQL 导出期间对象清单已变更")
		}
		return nil
	})
}

func parseMySQLInventory(raw, database string) (mysqlarchive.Manifest, string, error) {
	var m mysqlarchive.Manifest
	invalid := errors.New("MySQL 对象清单无效")
	id, rows, ok := strings.Cut(raw, "\n")
	if !ok || !mysqlShortID.MatchString(id) || !strings.HasSuffix(rows, "\n") {
		return m, "", invalid
	}
	views := map[string]int{}
	for row := range strings.SplitSeq(strings.TrimSuffix(rows, "\n"), "\n") {
		f := strings.SplitN(row, "\t", 7)
		switch {
		case f[0] == "D" && len(f) == 4 && m.Database == "" && f[1] == database:
			m.Database, m.Charset, m.Collation = f[1], f[2], f[3]
		case f[0] == "X":
			return m, "", errors.New("不支持触发器、存储过程、函数、事件或跨库外键")
		case f[0] == "T" && len(f) == 3:
			if f[2] != "InnoDB" {
				return m, "", errors.New("仅支持 InnoDB 基表")
			}
			m.Tables = append(m.Tables, f[1])
		case f[0] == "C" && len(f) == 2 && isHexSHA256(f[1]):
			// Compared byte-for-byte before and after the dump, never sent as SQL.
			continue
		case f[0] == "I" && len(f) == 6:
			seq, err := strconv.Atoi(f[3])
			if err != nil || f[4] == "" || (f[5] != "0" && f[5] != "1") {
				return m, "", errors.New("不支持表达式索引或索引信息无效")
			}
			m.Indexes = append(m.Indexes, mysqlarchive.Index{Table: f[1], Name: f[2], Sequence: seq, Column: f[4], NonUnique: f[5] == "1"})
		case f[0] == "V" && len(f) == 6:
			sql, err := hex.DecodeString(f[5])
			if err != nil {
				return m, "", invalid
			}
			views[f[1]] = len(m.Views)
			m.Views = append(m.Views, mysqlarchive.View{Name: f[1], Charset: f[2], Collation: f[3], Check: f[4], Definition: string(sql)})
		case f[0] == "U" && len(f) == 4:
			i, ok := views[f[1]]
			if !ok || f[2] != database {
				return m, "", errors.New("不支持跨库视图依赖")
			}
			v := &m.Views[i]
			v.Tables = append(v.Tables, f[3])
		default:
			return m, "", invalid
		}
	}
	for i := range m.Views {
		v := &m.Views[i]
		sql, err := v.LocalSQL(database)
		if err != nil {
			return m, "", err
		}
		v.Definition = sql
	}
	return m, id, m.Validate()
}
