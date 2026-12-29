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
	"io"
	"path"
	"regexp"
)

var postgresDBName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,62}$`)

// ForPostgres binds the expected source to a view of this connection.
// The caller owns the original connection and closes it after the operation.
func (c *Client) ForPostgres(database, dataDir string) *Client {
	bound := *c
	bound.postgresDB, bound.postgresDataDir = database, dataDir
	return &bound
}

// postgresCommand checks the single running service and the bind mount on
// the host, then checks the container ID again inside exec to detect a
// replacement between inspect and exec. Builtin Compose uses Docker's
// default hostname (short container ID) and local Unix socket.
func (c *Client) postgresCommand(dir, operation string) (string, error) {
	if !postgresDBName.MatchString(c.postgresDB) || !composeProjectRe.MatchString(path.Base(dir)) {
		return "", errors.New("sshdeploy: invalid PostgreSQL source")
	}
	for _, p := range []string{dir, c.postgresDataDir} {
		if validateRemotePath(p) != nil || !path.IsAbs(p) || path.Clean(p) != p || p == "/" {
			return "", errors.New("sshdeploy: invalid PostgreSQL directory")
		}
	}
	const inspect = `{{.State.Running}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{range .Mounts}}{{if eq .Destination "/var/lib/postgresql/data"}}{{.Type}}|{{.Source}}{{end}}{{end}}`
	expected := "true|" + path.Base(dir) + "|postgres|bind|" + c.postgresDataDir
	check := `set -eu
[ "$(hostname)" = "$1" ]
[ "$POSTGRES_DB" = ` + shellQuote(c.postgresDB) + ` ]
: "${POSTGRES_USER:?}"
export PGHOST=/var/run/postgresql PGPORT=5432
unset PGHOSTADDR PGSERVICE
live=$(psql -XAtw -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT current_database(), current_setting('server_version_num')::int / 10000, current_setting('data_directory')" </dev/null)
[ "$live" = "$POSTGRES_DB|16|/var/lib/postgresql/data" ]
`
	return `set -eu
cd ` + shellQuote(dir) + `
[ "$(cat .opsx-compose.env)" = ` + shellQuote("OPSX_COMPOSE_PROJECT="+path.Base(dir)+"\nOPSX_COMPOSE_FILE=docker-compose.yml") + ` ]
cid=$(` + composeMetaCommand(dir, "ps -q postgres </dev/null") + `)
case "$cid" in ''|*[!0-9a-f]*) exit 1 ;; esac
[ "${#cid}" -ge 12 ]
actual=$(docker inspect --type container --format ` + shellQuote(inspect) + ` "$cid" </dev/null)
[ "$actual" = ` + shellQuote(expected) + ` ]
short=$(printf '%.12s' "$cid")
` + composeMetaCommand(dir, "exec -T postgres sh -ec "+shellQuote(check+operation)+` sh "$short"`), nil
}

// DumpPostgres streams one custom-format dump without running a shell on
// user-supplied SQL, credentials or database names.
func (c *Client) DumpPostgres(ctx context.Context, dir, database string, out io.Writer) error {
	if c == nil || database != c.postgresDB {
		return errors.New("sshdeploy: PostgreSQL source mismatch")
	}
	cmd, err := c.postgresCommand(dir, `exec pg_dump -Fc -w -U "$POSTGRES_USER" -d "$POSTGRES_DB"`)
	if err != nil {
		return err
	}
	return c.runPrivStream(ctx, cmd, nil, out)
}

// CheckPostgresDump expands the custom archive into a discarded SQL script.
// No target database is passed to pg_restore, so the script is never run.
func (c *Client) CheckPostgresDump(ctx context.Context, dir string, in io.Reader) error {
	if c == nil || in == nil {
		return errors.New("sshdeploy: missing PostgreSQL archive")
	}
	cmd, err := c.postgresCommand(dir, "exec pg_restore --exit-on-error --file=/dev/null --format=custom")
	if err != nil {
		return err
	}
	return c.runPrivStream(ctx, cmd, in, io.Discard)
}
