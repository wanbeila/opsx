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
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type interruptedWriter struct{}

func (interruptedWriter) Write(p []byte) (int, error) { return 0, io.ErrShortWrite }

func TestPostgresStream(t *testing.T) {
	const password = "synthetic-password"
	dump := "PGDMP\x01\x0f\x00\x04\x08\x01\x00\xff"
	for _, tt := range []struct {
		name string
		code uint32
		out  string
	}{
		{"binary", 0, dump},
		{"exit", 1, dump},
		{"disk", 0, strings.Repeat(dump, 300000)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := startMockSSHServerSplit(t, "ops", password, func(cmd string, _ []byte) (string, string, uint32) {
				if cmd == "sudo -n true" {
					return "", "", 1
				}
				return tt.out, strings.Repeat("warning "+password+" db-password\n", 10000), tt.code
			})
			c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "ops", Password: password, HostKeyFP: srv.hostFP})
			require.NoError(t, err)
			defer c.Close()
			var out bytes.Buffer
			var dest io.Writer = &out
			if tt.name == "disk" {
				dest = interruptedWriter{}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err = c.ForPostgres("app", "/data/pg").DumpPostgres(ctx, "/srv/apps/pg-main", "app", dest)
			if tt.name == "binary" {
				require.NoError(t, err)
				require.Equal(t, []byte(dump), out.Bytes())
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), password)
				require.NotContains(t, err.Error(), "db-password")
				require.NoError(t, ctx.Err())
			}
			calls := srv.recordedCalls()
			require.Len(t, calls, 2)
			require.Equal(t, password+"\n", string(calls[1].Stdin))
			require.NotContains(t, calls[1].Cmd, password)
			for _, part := range []string{"exec -T postgres", "pg_dump -Fc", "POSTGRES_USER", "POSTGRES_DB", "current_database()", "server_version_num", "docker inspect", "com.docker.compose.project", "com.docker.compose.service", "/data/pg", "/var/lib/postgresql/data"} {
				require.Contains(t, calls[1].Cmd, part)
			}
		})
	}
}

func TestPostgresStreamCancellation(t *testing.T) {
	cancelled := make(chan struct{})
	defer close(cancelled)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srv := startMockSSHServerSplit(t, "root", "test", func(string, []byte) (string, string, uint32) {
		cancel()
		<-cancelled
		return "", "", 0
	})
	c, _, err := Dial(ctx, ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
	require.NoError(t, err)
	defer c.Close()
	require.ErrorIs(t, c.ForPostgres("app", "/data/pg").DumpPostgres(ctx, "/srv/apps/pg-main", "app", io.Discard), context.Canceled)
}

// Exercise both shells with local test doubles. Never invoke the host's
// Docker daemon or a real database.
func TestPostgresStreamChecksLiveSource(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs POSIX sh")
	}
	bin := t.TempDir()
	dir := filepath.Join(bin, "pg-main")
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".opsx-compose.env"), []byte("OPSX_COMPOSE_PROJECT=pg-main\nOPSX_COMPOSE_FILE=docker-compose.yml\n"), 0600))
	for name, script := range map[string]string{
		"docker": `case "$1" in
inspect) echo "true|$PROJECT|$SERVICE|bind|$MOUNT" ;;
compose)
  [ "$2 $3 $4 $5" = "-p pg-main -f docker-compose.yml" ] || exit 2
  shift 5
  case "$1" in
  ps) echo 0123456789abcdef ;;
  exec) [ "$2 $3" = "-T postgres" ] || exit 3
        shift 3
        exec "$@" ;;
  *) exit 4 ;;
  esac ;;
*) exit 5 ;;
esac`,
		"hostname": `echo "$HOSTID"`,
		"psql":     `echo "$LIVE|$MAJOR|/var/lib/postgresql/data"`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700))
	}
	cmd, err := (&Client{}).ForPostgres("app", "/data/pg").postgresCommand(dir, "echo dump")
	require.NoError(t, err)
	for _, key := range []string{"", "PROJECT", "SERVICE", "MOUNT", "POSTGRES_DB", "MAJOR", "HOSTID", "LIVE"} {
		t.Run("change_"+key, func(t *testing.T) {
			env := map[string]string{"PROJECT": "pg-main", "SERVICE": "postgres", "MOUNT": "/data/pg", "POSTGRES_USER": "test", "POSTGRES_DB": "app", "MAJOR": "16", "HOSTID": "0123456789ab", "LIVE": "app"}
			if key != "" {
				env[key] = "other"
			}
			c := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd)
			c.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
			for k, v := range env {
				c.Env = append(c.Env, k+"="+v)
			}
			out, err := c.Output()
			if key == "" {
				require.NoError(t, err)
				require.Equal(t, "dump\n", string(out))
			} else {
				require.Error(t, err)
				require.Empty(t, out)
			}
		})
	}
}
