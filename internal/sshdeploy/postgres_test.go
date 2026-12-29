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
	"golang.org/x/crypto/ssh"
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
func postgresShell(t *testing.T) (string, string) {
	t.Helper()
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs POSIX sh")
	}
	bin := t.TempDir()
	dir := filepath.Join(bin, "pg-main")
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".opsx-compose.env"), []byte("OPSX_COMPOSE_PROJECT=pg-main\nOPSX_COMPOSE_FILE=docker-compose.yml\n"), 0600))
	for name, script := range map[string]string{
		"docker": `case "$1" in
inspect) cat >/dev/null; echo "true|$PROJECT|$SERVICE|bind|$MOUNT" ;;
compose)
  [ "$2 $3 $4 $5" = "-p pg-main -f docker-compose.yml" ] || exit 2
  shift 5
  case "$1" in
  ps) cat >/dev/null; echo 0123456789abcdef ;;
  exec) [ "$2 $3" = "-T postgres" ] || exit 3
        shift 3
        exec "$@" ;;
  *) exit 4 ;;
  esac ;;
*) exit 5 ;;
esac`,
		"hostname": `echo "$HOSTID"`,
		"psql":     `cat >/dev/null; echo "$LIVE|$MAJOR|/var/lib/postgresql/data"`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700))
	}
	return bin, dir
}

func TestPostgresStreamChecksLiveSource(t *testing.T) {
	bin, dir := postgresShell(t)
	cmd, err := (&Client{}).ForPostgres("app", "/data/pg").postgresCommand(dir, "exec cat")
	require.NoError(t, err)
	for _, key := range []string{"", "PROJECT", "SERVICE", "MOUNT", "POSTGRES_DB", "MAJOR", "HOSTID", "LIVE"} {
		t.Run("change_"+key, func(t *testing.T) {
			env := map[string]string{"PROJECT": "pg-main", "SERVICE": "postgres", "MOUNT": "/data/pg", "POSTGRES_USER": "test", "POSTGRES_DB": "app", "MAJOR": "16", "HOSTID": "0123456789ab", "LIVE": "app"}
			if key != "" {
				env[key] = "other"
			}
			c := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd)
			c.Stdin = strings.NewReader("dump\x00binary")
			c.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
			for k, v := range env {
				c.Env = append(c.Env, k+"="+v)
			}
			out, err := c.Output()
			if key == "" {
				require.NoError(t, err)
				require.Equal(t, "dump\x00binary", string(out))
			} else {
				require.Error(t, err)
				require.Empty(t, out)
			}
		})
	}
}

// The remote side sends data but never responds to session close. Only
// closing the underlying transport releases Wait.
type stuckTransport struct {
	ssh.Conn
	requests chan *ssh.Request
}

func (c *stuckTransport) Close() error { close(c.requests); return nil }
func (c *stuckTransport) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	return &stuckChannel{r: strings.NewReader("bytes")}, c.requests, nil
}

type stuckChannel struct {
	ssh.Channel
	r *strings.Reader
}

func (c *stuckChannel) Read(b []byte) (int, error)                   { return c.r.Read(b) }
func (*stuckChannel) Write(b []byte) (int, error)                    { return len(b), nil }
func (*stuckChannel) Close() error                                   { return nil }
func (*stuckChannel) CloseWrite() error                              { return nil }
func (*stuckChannel) Stderr() io.ReadWriter                          { return &bytes.Buffer{} }
func (*stuckChannel) SendRequest(string, bool, []byte) (bool, error) { return true, nil }

func TestPostgresStreamWriterFailureStopsStuckPeer(t *testing.T) {
	transport := &stuckTransport{requests: make(chan *ssh.Request)}
	c := &Client{ssh: &ssh.Client{Conn: transport}, user: "root"}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := c.runPrivStream(ctx, "dump", nil, interruptedWriter{})
	require.ErrorIs(t, err, io.ErrShortWrite)
	require.NoError(t, ctx.Err())
}

func TestPostgresStreamCheckDump(t *testing.T) {
	const dump = "PGDMP\x01\x0f\x00\x04\x08\x01\x00payload"
	for _, body := range []string{dump, dump[:12], dump[:13] + "warning" + dump[13:]} {
		srv := startMockSSHServerSplit(t, "ops", "synthetic", func(cmd string, in []byte) (string, string, uint32) {
			if cmd == "sudo -n true" {
				return "", "", 1
			}
			if string(in) != "synthetic\n"+dump {
				return "", "database-secret", 1
			}
			return "", "", 0
		})
		c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "ops", Password: "synthetic", HostKeyFP: srv.hostFP})
		require.NoError(t, err)
		err = c.ForPostgres("app", "/data/pg").CheckPostgresDump(t.Context(), "/srv/apps/pg-main", strings.NewReader(body))
		_ = c.Close()
		if body == dump {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
			require.NotContains(t, err.Error(), "database-secret")
		}
		calls := srv.recordedCalls()
		require.Len(t, calls, 2)
		require.Contains(t, calls[1].Cmd, "exec pg_restore --exit-on-error --file=/dev/null")
		require.NotContains(t, calls[1].Cmd, "synthetic")
		require.NotContains(t, calls[1].Cmd, "payload")
		require.Equal(t, "synthetic\n"+body, string(calls[1].Stdin))
	}
}

func TestRestorePostgresNewDatabase(t *testing.T) {
	for _, scenario := range []string{"success", "existing", "partial", "empty"} {
		t.Run(scenario, func(t *testing.T) {
			bin, dir := postgresShell(t)
			const archive = "PGDMP\x00\xff\x01binary"
			for name, script := range map[string]string{
				"createdb": `echo "$@" >created
 cat >/dev/null
 [ "$CASE" != existing ]`,
				"pg_restore": `echo "$@" >restored
 cat >archive
 [ "$CASE" != partial ]`,
				"psql": `case "$5" in
 app) echo 'app|16|/var/lib/postgresql/data' ;;
 copy1) echo "$@" >checked
 if [ "$CASE" = empty ]; then echo 'copy1|f'; else echo 'copy1|t'; fi ;;
 *) exit 99 ;;
 esac`,
			} {
				require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0700))
			}
			srv := startMockSSHServerSplit(t, "root", "test", func(cmd string, in []byte) (string, string, uint32) {
				shell := exec.CommandContext(t.Context(), "/bin/sh", "-c", cmd)
				shell.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "PROJECT=pg-main", "SERVICE=postgres", "MOUNT=/data/pg", "POSTGRES_USER=test", "POSTGRES_DB=app", "HOSTID=0123456789ab", "CASE=" + scenario}
				shell.Stdin = bytes.NewReader(in)
				out, err := shell.Output()
				if err != nil {
					return string(out), "secret", uint32(shell.ProcessState.ExitCode())
				}
				return string(out), "", 0
			})
			c, _, err := Dial(t.Context(), ConnParams{Host: srv.host, Port: srv.port, User: "root", Password: "test", HostKeyFP: srv.hostFP})
			require.NoError(t, err)
			defer c.Close()
			bound := c.ForPostgres("app", "/data/pg")
			for _, target := range []string{"app", "postgres", "template0", "template1", "-d", "x;bad", "A", strings.Repeat("a", 64)} {
				require.Error(t, bound.RestorePostgres(t.Context(), dir, target, strings.NewReader(archive)))
			}
			require.Empty(t, srv.recordedCalls())
			err = bound.RestorePostgres(t.Context(), dir, "copy1", strings.NewReader(archive))
			if scenario == "success" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NotContains(t, err.Error(), "secret")
			}
			read := func(file string) string {
				body, err := os.ReadFile(filepath.Join(dir, file))
				require.NoError(t, err)
				return string(body)
			}
			require.Equal(t, "-w -U test --template=template0 copy1\n", read("created"))
			if scenario == "existing" {
				require.ErrorContains(t, err, "建库失败")
				require.NoFileExists(t, filepath.Join(dir, "restored"))
				return
			}
			require.Equal(t, "--exit-on-error --single-transaction --no-owner --no-privileges --format=custom -w -U test -d copy1\n", read("restored"))
			require.Equal(t, archive, read("archive"))
			if scenario == "partial" {
				require.ErrorContains(t, err, "导入失败")
				require.NoFileExists(t, filepath.Join(dir, "checked"))
			} else {
				require.Contains(t, read("checked"), "pg_class")
			}
		})
	}
}
