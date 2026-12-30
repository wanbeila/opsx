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
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/suaniao-tech/opsx/internal/mysqlarchive"
)

const inventory = "0123456789ab\nD\tapp\tutf8mb4\tutf8mb4_bin\nT\titems\tInnoDB\nI\titems\tPRIMARY\t1\tid\t0\n"
const tableDump = "-- MySQL dump 10.13\nCREATE TABLE `items` (\n  `id` int\n) ENGINE=InnoDB;\n-- Dumping data for table `items`\n-- Dump completed\n"

func TestMySQLDumpStream(t *testing.T) {
	for _, scenario := range []string{"ok", "disk", "stderr", "exit", "empty", "truncated", "drift", "column"} {
		t.Run(scenario, func(t *testing.T) {
			metadata := inventory + fmt.Sprintf("V\tq\tutf8mb4\tutf8mb4_bin\tNONE\tYES\t%x\nU\tq\tapp\titems\n", "select `app`.`items`.`id` AS `id`, '`app`.`items`' AS `literal` from `app`.`items`")
			var seen atomic.Bool
			srv := startMockSSHServerSplit(t, "root", "test", func(cmd string, in []byte) (string, string, uint32) {
				if !bytes.Contains(in, []byte("mysqldump ")) {
					if seen.Load() && scenario == "column" {
						return metadata + "C\t" + strings.Repeat("0", 64) + "\n", "", 0
					}
					if seen.Load() && scenario == "drift" {
						return metadata + "T\tother\tInnoDB\n", "", 0
					}
					return metadata, "", 0
				}
				seen.Store(true)
				switch scenario {
				case "exit":
					return tableDump, "secret", 1
				case "stderr":
					return tableDump, "secret", 0
				case "empty":
					return "", "", 0
				case "truncated":
					return tableDump[:len(tableDump)-5], "", 0
				}
				return tableDump, "", 0
			})
			c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
			require.NoError(t, err)
			defer c.Close()
			var out bytes.Buffer
			var dest io.Writer = &out
			if scenario == "disk" {
				dest = interruptedWriter{}
			}
			err = c.DumpMySQL(t.Context(), "/srv/app", "/data/mysql", "app", dest)
			if scenario != "ok" {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "secret")
				require.NotContains(t, out.String(), "-- OPSX MYSQL END")
				return
			}
			require.NoError(t, err)
			calls := srv.recordedCalls()
			require.Len(t, calls, 3)
			for _, call := range calls {
				require.NotContains(t, call.Cmd, "SELECT")
				require.NotContains(t, call.Cmd, "PASSWORD")
			}
			for _, fragment := range []string{"information_schema.COLUMNS", "VIEW_ROUTINE_USAGE WHERE TABLE_SCHEMA=DATABASE()", "EXPRESSION", "VIEW_TABLE_USAGE", "IS_UPDATABLE"} {
				require.Contains(t, string(calls[0].Stdin), fragment)
			}
			for _, flag := range strings.Fields("--single-transaction --quick --hex-blob --no-tablespaces --set-gtid-purged=OFF --skip-triggers --skip-add-drop-table --skip-lock-tables --skip-add-locks --skip-disable-keys --skip-dump-date") {
				require.Contains(t, string(calls[1].Stdin), flag)
			}
			m, r, err := mysqlarchive.Open(&out, "app")
			require.NoError(t, err)
			require.Equal(t, "select `items`.`id` AS `id`, '`app`.`items`' AS `literal` from `items`", m.Views[0].Definition)
			body, err := io.ReadAll(r)
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(string(body), tableDump+"-- OPSX MYSQL END"))
		})
	}
}

func TestMySQLUnsupportedObjects(t *testing.T) {
	for _, bad := range []string{"I\titems\tf\t1\t\t1", "X\ttrigger", "X\troutine", "X\tevent", "X\tforeign key", "T\tj\tMyISAM", "T\t-bad\tInnoDB", "V\tv\tutf8mb4\tutf8mb4_bin\tNONE\t00", "U\tv\telsewhere\titems", "U\tv\tapp\tmissing"} {
		_, _, err := parseMySQLInventory(inventory+bad+"\n", "app")
		require.Error(t, err)
	}
}

// Run the real host and container scripts against local command doubles.
func TestMySQLRuntimeMismatch(t *testing.T) {
	bin := t.TempDir()
	dir := filepath.Join(bin, "app")
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".opsx-compose.env"), []byte("OPSX_COMPOSE_PROJECT=app\nOPSX_COMPOSE_FILE=docker-compose.yml\n"), 0600))
	for name, script := range map[string]string{
		"docker": `case "$1" in
 inspect) echo "true|app|mysql|bind|$MOUNT|$IMAGE";;
 compose) shift 5
  case "$1" in
    ps) echo 0123456789abcdef;;
    exec) [ "$2 $3" = "-T mysql" ] || exit 2; shift 3; exec "$@";;
    *) exit 1;;
  esac;;
 *) exit 1;;
 esac`,
		"mysql": `case "$1" in
 --defaults-file=*) cfg=${1#*=}; test -f "$cfg" || exit 7
  ls -l "$cfg" | grep -q '^-rw-------' || exit 8
  grep -Fq 'password="pa\\ss\"word# "' "$cfg" || exit 9
  echo "$cfg" >config;;
 *) exit 6;;
 esac
 if [ "$AUTH" != ok ]; then cat "$cfg" >&2; exit 1; fi
 case "$(cat)" in
 *information_schema*|*INFORMATION_SCHEMA*) printf 'D\tapp\tutf8mb4\tutf8mb4_bin\nT\titems\tInnoDB\n';;
 *) echo "$LIVE";;
 esac`,
		"mysqldump": "touch exported\nprintf '%s' " + shellQuote(tableDump),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700))
	}
	for _, key := range []string{"MOUNT", "IMAGE", "HOSTNAME", "MYSQL_DATABASE", "AUTH", "LIVE", ""} {
		t.Run("change_"+key, func(t *testing.T) {
			const secret = `pa\ss"word# `
			env := map[string]string{"MOUNT": "/data/mysql", "IMAGE": "mirror/library/mysql:8.0.40", "HOSTNAME": "0123456789ab", "MYSQL_DATABASE": "app", "MYSQL_ROOT_PASSWORD": secret, "AUTH": "ok", "LIVE": "app|8.0.40|/var/lib/mysql/"}
			if key != "" {
				env[key] = "other"
				if key == "IMAGE" {
					env[key] = "other/mysql:8.0.40"
				}
			}
			srv := startMockSSHServerSplit(t, "root", "test", func(cmd string, in []byte) (string, string, uint32) {
				shell := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd)
				shell.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
				for k, v := range env {
					shell.Env = append(shell.Env, k+"="+v)
				}
				shell.Stdin = bytes.NewReader(in)
				var stderr bytes.Buffer
				shell.Stderr = &stderr
				out, err := shell.Output()
				if err != nil {
					return string(out), stderr.String(), uint32(shell.ProcessState.ExitCode())
				}
				return string(out), stderr.String(), 0
			})
			c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
			require.NoError(t, err)
			defer c.Close()
			var out bytes.Buffer
			err = c.ForMySQL("mirror/library/mysql:8.0.40").DumpMySQL(t.Context(), dir, "/data/mysql", "app", &out)
			if key == "" {
				require.NoError(t, err)
				require.FileExists(t, filepath.Join(dir, "exported"))
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), secret)
				require.NoFileExists(t, filepath.Join(dir, "exported"))
				require.Empty(t, out.String())
			}
			if config, e := os.ReadFile(filepath.Join(dir, "config")); e == nil {
				require.NoFileExists(t, strings.TrimSpace(string(config)))
			}
		})
	}
}

func TestMySQLViewDefinition(t *testing.T) {
	view := func(sql string) (mysqlarchive.Manifest, error) {
		raw := inventory + fmt.Sprintf("V\tv\tutf8mb4\tutf8mb4_bin\tNONE\tYES\t%x\nU\tv\tapp\titems\n", sql)
		m, _, err := parseMySQLInventory(raw, "app")
		return m, err
	}
	for _, sql := range []string{
		"select * from `different`.`items`",
		"select `different`.`items`.`id` from `app`.`items`",
		"select '`app`.`items`' from `different`.`items`",
		"select `app`.`other`.`id` from `app`.`items`",
		"select `app`.`items`.`id` from `app`.`items`; USE app",
		"select 'x from `app`.`items`",
		"select * from `app`.`items` /* bad */",
		"select * from `app`.`items` -- bad",
		"select * from `app`.`items` where id in (select * from `other`.`items`)",
	} {
		_, err := view(sql)
		require.Error(t, err)
	}
	const literal = "'a\\'`app`.`items`''x\\\\' AS `literal`"
	m, err := view("select " + literal + " from `app`.`items`")
	require.NoError(t, err)
	require.Equal(t, "select "+literal+" from `items`", m.Views[0].Definition)
}

// MySQL uses the same two-part spelling for a database.table reference
// and for alias.column when the alias is also the database name.
func TestMySQLViewAliasMatchesDatabase(t *testing.T) {
	const join = " from (`app`.`items` `app` join `app`.`other` `o`)"
	view := func(expr string) (mysqlarchive.Manifest, error) {
		sql := "select " + expr + " AS `x`" + join
		raw := inventory + "T\tother\tInnoDB\n" + fmt.Sprintf("V\tv\tutf8mb4\tutf8mb4_bin\tNONE\tYES\t%x\nU\tv\tapp\titems\nU\tv\tapp\tother\n", sql)
		m, _, err := parseMySQLInventory(raw, "app")
		return m, err
	}
	for _, expr := range []string{
		"abs(`app`.`items`)",
		"cast(`app`.`items` as signed)",
		"((`app`.`items`))",
		"extract(day from `app`.`items`)",
		"trim(both 'x' from (`app`.`items`))",
	} {
		_, err := view(expr)
		require.Error(t, err)
	}
	m, err := view("abs(`o`.`items`)")
	require.NoError(t, err)
	require.Equal(t, "select abs(`o`.`items`) AS `x` from (`items` `app` join `other` `o`)", m.Views[0].Definition)
}

func TestMySQLTableInventory(t *testing.T) {
	m, _, err := parseMySQLInventory(inventory+"T\tunpopulated\tInnoDB\n", "app")
	require.NoError(t, err)
	second := strings.ReplaceAll(strings.TrimPrefix(tableDump, "-- MySQL dump 10.13\n"), "items", "unpopulated")
	both := strings.TrimSuffix(tableDump, "-- Dump completed\n") + second
	for _, sql := range []string{both, tableDump, strings.Replace(both, "-- Dump completed\n", "USE app;\n-- Dump completed\n", 1), strings.Replace(both, "-- Dump completed\n", "CREATE DATABASE app;\n-- Dump completed\n", 1), strings.Replace(both, "-- Dump completed\n", "DROP DATABASE app;\n-- Dump completed\n", 1)} {
		var out bytes.Buffer
		err := mysqlarchive.Write(m, &out, func(w io.Writer) error { _, err := io.WriteString(w, sql); return err })
		if sql == both {
			require.NoError(t, err)
			require.NoError(t, mysqlarchive.Check(&out, "app"))
		} else {
			require.Error(t, err)
		}
	}
}

func mysqlViewInventory(db, updatable, sql string) string {
	return strings.Replace(inventory, "app", db, 1) + fmt.Sprintf("V\tq\tutf8mb4\tutf8mb4_bin\tNONE\t%s\t%x\nU\tq\t%s\titems\n", updatable, strings.ReplaceAll(sql, "`app`", "`"+db+"`"), db)
}

func TestMySQLRestoreViewTargetConflict(t *testing.T) {
	sql := "select `i`.`id` AS `id`, '`copy1`.`id`' AS `literal` from `app`.`items` `i`"
	m, _, err := parseMySQLInventory(mysqlViewInventory("app", "YES", sql), "app")
	require.NoError(t, err)
	var archive bytes.Buffer
	require.NoError(t, mysqlarchive.Write(m, &archive, func(w io.Writer) error { _, err := io.WriteString(w, tableDump); return err }))
	srv := startMockSSHServerSplit(t, "root", "test", func(cmd string, in []byte) (string, string, uint32) {
		return mysqlViewInventory("copy1", "YES", sql), "", 0
	})
	c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
	require.NoError(t, err)
	defer c.Close()
	err = c.RestoreMySQL(t.Context(), "/srv/app", "/data/mysql", "app", "i", bytes.NewReader(archive.Bytes()))
	require.Error(t, err)
	require.Len(t, srv.recordedCalls(), 0, "ambiguous alias must stop before CREATE DATABASE")
	require.NoError(t, c.RestoreMySQL(t.Context(), "/srv/app", "/data/mysql", "app", "copy1", &archive))
}

func TestMySQLViewUpdatability(t *testing.T) {
	sql := "select `app`.`items`.`id` AS `id` from `app`.`items`"
	m, _, err := parseMySQLInventory(mysqlViewInventory("app", "NO", sql), "app")
	require.NoError(t, err)
	var archive bytes.Buffer
	require.NoError(t, mysqlarchive.Write(m, &archive, func(w io.Writer) error { _, err := io.WriteString(w, tableDump); return err }))
	for _, updatable := range []string{"NO", "YES"} {
		t.Run(updatable, func(t *testing.T) {
			srv := startMockSSHServerSplit(t, "root", "test", func(cmd string, in []byte) (string, string, uint32) {
				return mysqlViewInventory("copy1", updatable, sql), "", 0
			})
			c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
			require.NoError(t, err)
			defer c.Close()
			err = c.RestoreMySQL(t.Context(), "/srv/app", "/data/mysql", "app", "copy1", bytes.NewReader(archive.Bytes()))
			if updatable == "NO" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			calls := srv.recordedCalls()
			require.Len(t, calls, 1)
			require.Contains(t, string(calls[0].Stdin), "CREATE ALGORITHM=TEMPTABLE SQL SECURITY INVOKER VIEW `q`")
		})
	}
}

func TestMySQLViewMissingUpdatability(t *testing.T) {
	const draft = "-- OPSX MYSQL 1 " + `{"Database":"app","Charset":"utf8mb4","Collation":"utf8mb4_bin","Tables":["items"],"Indexes":null,"Views":[{"Name":"q","Charset":"utf8mb4","Collation":"utf8mb4_bin","Check":"NONE","Definition":"select * from items","Tables":["items"]}]}` + "\n"
	_, _, err := mysqlarchive.Open(strings.NewReader(draft), "app")
	require.Error(t, err)
	for _, flag := range []string{"", "UNKNOWN"} {
		_, _, err := parseMySQLInventory(mysqlViewInventory("app", flag, "select * from `app`.`items`"), "app")
		require.Error(t, err)
	}
}

func TestMySQLViewIsolation(t *testing.T) {
	meta := func(db string) string {
		return strings.Replace(inventory, "app", db, 1) + fmt.Sprintf("V\tq\tutf8mb4\tutf8mb4_bin\tLOCAL\tYES\t%x\nU\tq\t%s\titems\n", strings.ReplaceAll("select `app`.`items`.`id` AS `id` from `app`.`items`", "app", db), db)
	}
	m, _, err := parseMySQLInventory(meta("app"), "app")
	require.NoError(t, err)
	var archive bytes.Buffer
	require.NoError(t, mysqlarchive.Write(m, &archive, func(w io.Writer) error { _, err := io.WriteString(w, tableDump); return err }))
	target := meta("sales_1")
	for name, result := range map[string]string{
		"ok":        target,
		"collation": strings.Replace(target, "utf8mb4_bin", "utf8mb4_unicode_ci", 1),
		"security":  target + "X\tview security\n",
		"index":     strings.Replace(target, "I\titems\tPRIMARY\t1\tid\t0\n", "", 1),
		"view":      strings.Split(target, "V\t")[0],
		"table":     strings.Replace(target, "T\titems\tInnoDB\n", "", 1),
		"source":    strings.Replace(target, "U\tq\tsales_1", "U\tq\tapp", 1),
		"existing":  "",
	} {
		t.Run(name, func(t *testing.T) {
			srv := startMockSSHServerSplit(t, "root", "test", func(cmd string, in []byte) (string, string, uint32) {
				if name == "existing" {
					return "", "private sql", 65
				}
				return result, "", 0
			})
			c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
			require.NoError(t, err)
			defer c.Close()
			err = c.RestoreMySQL(t.Context(), "/srv/app", "/data/mysql", "app", "sales_1", bytes.NewReader(archive.Bytes()))
			if name == "ok" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "private sql")
			}
			calls := srv.recordedCalls()
			require.NotEmpty(t, calls)
			for _, call := range calls {
				require.NotContains(t, call.Cmd, "CREATE")
				require.NotContains(t, call.Cmd, "SELECT")
				require.NotContains(t, string(call.Stdin), "DROP DATABASE")
				require.NotContains(t, string(call.Stdin), "IF NOT EXISTS")
			}
		})
	}
}

// Exercise the container script with real shell redirections and a fake
// mysql. A TERM sent to the parent emulates the remote cancellation path.
func TestMySQLGrantScope(t *testing.T) {
	meta := inventory + fmt.Sprintf("V\tq\tutf8mb4\tutf8mb4_bin\tCASCADED\tYES\t%x\nU\tq\tapp\titems\n", "select `app`.`items`.`id` AS `id` from `app`.`items`")
	m, _, err := parseMySQLInventory(meta, "app")
	require.NoError(t, err)
	script, views := mysqlRestoreScript(m, "sales_1", "opsx_i_example", "opsx_v_example")
	require.NotContains(t, script, "--force")
	require.NotContains(t, script, "DROP DATABASE")
	require.NotContains(t, script, "IF NOT EXISTS")
	require.NotContains(t, script, "CREATE SQL SECURITY")
	require.Contains(t, views, "CREATE SQL SECURITY INVOKER VIEW `q` AS select `items`.`id` AS `id` from `items` WITH CASCADED CHECK OPTION;")
	require.NotContains(t, views, "`app`.")
	bin := t.TempDir()
	const mysql = `#!/bin/sh
set -eu
sql=$(cat)
cfg=${1#*=}
[ -f "$cfg" ]
echo "$cfg" >> configs
user=$(sed -n 's/^user=//p' "$cfg")
case "$*" in
 *password*|*SELECT*|*CREATE*|*INSERT*) exit 10;;
 *--batch*--local-infile=0*--binary-mode*) ;;
 *) exit 11;;
esac
case "$user" in
 root)
  case "$sql" in
   *'MySQL dump'*|*'CREATE SQL SECURITY'*) exit 12;;
   *VERSION*) echo 'app|8.0.40|/var/lib/mysql/';;
   *mandatory_roles*) if [ "$SCENARIO" = roles ]; then echo 0; else echo 1; fi;;
   'CREATE DATABASE '*) echo "$sql" >> db; [ "$SCENARIO" != existing ] || exit 1;;
   'CREATE USER '*)
     echo create >> actions
     if [ "$SCENARIO" = cancel_create ]; then kill -TERM "$PPID"; fi;;
   'GRANT '*) echo "$sql" >> grants; [ "$SCENARIO" != grant ] || exit 1;;
   'DROP USER '*) echo "$sql" >> actions; [ "$SCENARIO" != cleanup ] || exit 1;;
   *information_schema*) ;;
   *) exit 13;;
  esac;;
 opsx_i_example)
  echo import >> actions
  printf '%s\n' "$sql" > imported
  [ "$SCENARIO" != import ] || exit 1
  if [ "$SCENARIO" = cancel ]; then kill -TERM "$PPID"; fi;;
 opsx_v_example)
  echo verify >> actions
  printf '%s\n' "$sql" > verified
  [ "$SCENARIO" != verify ] || exit 1;;
 *) exit 14;;
esac
`
	require.NoError(t, os.WriteFile(filepath.Join(bin, "mysql"), []byte(mysql), 0700))
	for _, scenario := range []string{"ok", "roles", "existing", "grant", "import", "cancel_create", "cancel", "cleanup", "verify"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			shell := exec.CommandContext(t.Context(), "bash", "-c", `IFS= read -r -d "" program || exit 61; source /dev/fd/3 3<<<"$program"`, "bash", "0123456789ab", "app")
			shell.Dir = dir
			shell.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOSTNAME=0123456789ab", "MYSQL_DATABASE=app", "MYSQL_ROOT_PASSWORD=test", "SCENARIO=" + scenario}
			shell.Stdin = strings.NewReader(mysqlSetup + script + "\n\x00" + tableDump + views)
			_, err := shell.Output()
			if scenario == "ok" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			read := func(name string) string {
				buf, err := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err)
				return string(buf)
			}
			for _, cfg := range strings.Fields(read("configs")) {
				require.NoFileExists(t, cfg)
			}
			if scenario == "roles" {
				require.NoFileExists(t, filepath.Join(dir, "db"))
				return
			}
			require.Equal(t, "CREATE DATABASE `sales_1` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;\n", read("db"))
			if scenario == "existing" {
				require.NoFileExists(t, filepath.Join(dir, "actions"))
				return
			}
			actions := read("actions")
			require.Contains(t, actions, "DROP USER 'opsx_i_example'@'localhost';")
			if scenario == "cancel_create" {
				return
			}
			grants := read("grants")
			// Database-level wildcard expansion can never include salesX1.
			require.NotContains(t, grants, ".*")
			require.NotContains(t, grants, "salesX1")
			require.Contains(t, grants, "GRANT SELECT, INSERT, CREATE, REFERENCES ON `sales_1`.`items` TO 'opsx_i_example'@'localhost';")
			if scenario == "grant" {
				require.NotContains(t, actions, "import")
				return
			}
			require.Equal(t, tableDump+views, read("imported"))
			if scenario == "ok" || scenario == "verify" {
				require.Equal(t, "create\nimport\nDROP USER 'opsx_i_example'@'localhost';\ncreate\nverify\nDROP USER 'opsx_v_example'@'localhost';\n", actions)
				require.Equal(t, "SELECT * FROM `q` LIMIT 0;\n", read("verified"))
				require.Contains(t, grants, "GRANT SELECT ON `sales_1`.`q` TO 'opsx_v_example'@'localhost';")
			} else {
				require.NotContains(t, actions, "verify")
			}
		})
	}
}

func TestMySQLRestoreDisconnect(t *testing.T) {
	m, _, err := parseMySQLInventory(inventory, "app")
	require.NoError(t, err)
	var archive bytes.Buffer
	require.NoError(t, mysqlarchive.Write(m, &archive, func(w io.Writer) error { _, err := io.WriteString(w, tableDump); return err }))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := startMockSSHServerSplit(t, "root", "test", func(_ string, _ []byte) (string, string, uint32) {
		cancel()
		return "", "private sql", 1
	})
	c, _, err := Dial(ctx, ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
	require.NoError(t, err)
	defer c.Close()
	err = c.RestoreMySQL(ctx, "/srv/app", "/data/mysql", "app", "sales_1", &archive)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorContains(t, err, "opsx_i_")
	require.NotContains(t, err.Error(), "private sql")
	require.NotContains(t, err.Error(), tableDump)
}
