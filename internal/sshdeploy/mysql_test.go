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
			metadata := inventory + fmt.Sprintf("V\tq\tutf8mb4\tutf8mb4_bin\tNONE\t%x\nU\tq\tapp\titems\n", "select `app`.`items`.`id` AS `id`, '`app`.`items`' AS `literal` from `app`.`items`")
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
			for _, fragment := range []string{"information_schema.COLUMNS", "VIEW_ROUTINE_USAGE WHERE TABLE_SCHEMA=DATABASE()", "EXPRESSION", "VIEW_TABLE_USAGE"} {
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
		raw := inventory + fmt.Sprintf("V\tv\tutf8mb4\tutf8mb4_bin\tNONE\t%x\nU\tv\tapp\titems\n", sql)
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
		raw := inventory + "T\tother\tInnoDB\n" + fmt.Sprintf("V\tv\tutf8mb4\tutf8mb4_bin\tNONE\t%x\nU\tv\tapp\titems\nU\tv\tapp\tother\n", sql)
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
