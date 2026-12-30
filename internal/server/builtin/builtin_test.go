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

package builtin

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// openTestStore opens a migrated store in a temporary directory.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

func TestBuiltinPackageValid(t *testing.T) {
	p, err := pkgformat.ParsePackage(baselineYAML)
	require.NoError(t, err)
	l, err := pkgformat.ParseLock(baselineLockYAML)
	require.NoError(t, err)
	require.NoError(t, pkgformat.Validate(p, l))

	require.Equal(t, "server-baseline", p.Metadata.Name)
	require.Equal(t, "1.0.0", p.Metadata.Version)
	require.Equal(t, 1, p.Metadata.Revision)
	require.Equal(t, "server-baseline-1.0.0-1", p.ID())
	require.Equal(t, "node", p.Scope)
	require.Equal(t, pkgformat.StringList{"baseline"}, p.Provides)
	require.Equal(t, []string{"linux/amd64", "linux/arm64", "linux/loong64"}, p.Platforms)
	require.Contains(t, p.Runtimes, "static")
	require.Contains(t, p.Health, "readiness")

	// The embedded preflight must normalize to a single clock check.
	items, err := pkgformat.ParsePreflight(p.Preflight)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, "clock", items[0].Type)
	require.JSONEq(t, `{}`, string(items[0].Args))

	// Parameter schema defaults per the M2-P3 baseline brief.
	var params map[string]any
	require.NoError(t, p.Params.Decode(&params))
	require.Equal(t, "object", params["type"])
	props, ok := params["properties"].(map[string]any)
	require.True(t, ok)
	defaults := map[string]any{
		"ntp_servers":  []any{},
		"hostname":     "",
		"ops_user":     "ops",
		"swap_off":     true,
		"serve":        false,
		"allow_subnet": "10.0.0.0/8",
		"ports":        []any{},
		"dry_run":      false,
		"sysctl":       map[string]any{"vm.overcommit_memory": "1"},
		"nofile":       65536,
	}
	require.Len(t, props, len(defaults))
	for name, want := range defaults {
		prop, ok := props[name].(map[string]any)
		require.True(t, ok, "param %q must be declared", name)
		require.Equal(t, want, prop["default"], "param %q default", name)
	}
}

func TestBuiltinRegisterIdempotent(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	require.NoError(t, Register(ctx, st))
	first, err := st.GetPackage(ctx, "server-baseline-1.0.0-1")
	require.NoError(t, err)
	require.Equal(t, "server-baseline", first.Name)
	require.Equal(t, "1.0.0", first.Version)
	require.Equal(t, 1, first.Revision)
	require.Equal(t, "builtin", first.Trust)
	require.Equal(t, "builtin", first.SignerKeyID)

	// The stored manifest must itself be a valid package.
	p, err := pkgformat.ParsePackage(first.Manifest)
	require.NoError(t, err)
	require.NoError(t, pkgformat.Validate(p, nil))

	// A second Register skips the existing records: still the built-in
	// rows, and CreatedAt is untouched (a re-insert would refresh it).
	time.Sleep(5 * time.Millisecond)
	require.NoError(t, Register(ctx, st))
	list, err := st.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 6)
	second, err := st.GetPackage(ctx, first.ID)
	require.NoError(t, err)
	require.Equal(t, first.CreatedAt, second.CreatedAt)
	require.Equal(t, first.Manifest, second.Manifest)
	require.Equal(t, "builtin", second.Trust)
}

func TestDockerPackageValid(t *testing.T) {
	p, err := pkgformat.ParsePackage(dockerYAML)
	require.NoError(t, err)
	l, err := pkgformat.ParseLock(dockerLockYAML)
	require.NoError(t, err)
	require.NoError(t, pkgformat.Validate(p, l))

	require.Equal(t, "docker-engine", p.Metadata.Name)
	require.Equal(t, "29.9.3", p.Metadata.Version)
	require.Equal(t, 1, p.Metadata.Revision)
	require.Equal(t, "docker-engine-29.9.3-1", p.ID())
	require.Equal(t, DockerPackageID, p.ID())
	require.Equal(t, "node", p.Scope)
	require.Equal(t, pkgformat.StringList{"docker", "container-runtime"}, p.Provides)
	require.Equal(t, []string{"linux/amd64", "linux/arm64", "linux/loong64"}, p.Platforms)
	require.Contains(t, p.Runtimes, "systemd")
	require.Contains(t, p.Health, "readiness")
	require.Equal(t, "switch", p.Upgrade.Rollback)

	// The embedded preflight normalizes to kernel/cgroup/conflicts/disk_free.
	items, err := pkgformat.ParsePreflight(p.Preflight)
	require.NoError(t, err)
	require.Len(t, items, 4)
	require.Equal(t, "kernel", items[0].Type)
	require.JSONEq(t, `{"constraint":">=4.18"}`, string(items[0].Args))
	require.Equal(t, "cgroup", items[1].Type)
	require.JSONEq(t, `{"mode":"v2_or_v1"}`, string(items[1].Args))
	require.Equal(t, "conflicts", items[2].Type)
	require.JSONEq(t, `{"packages":["docker-ce","podman-docker"]}`, string(items[2].Args))
	require.Equal(t, "disk_free", items[3].Type)
	require.JSONEq(t, `{"path":"{{ .Params.data_root }}","min":"5Gi"}`, string(items[3].Args))

	// Parameter schema defaults per spec 17.4.
	var params map[string]any
	require.NoError(t, p.Params.Decode(&params))
	require.Equal(t, "object", params["type"])
	props, ok := params["properties"].(map[string]any)
	require.True(t, ok)
	defaults := map[string]any{
		"install_mode":     "online",
		"mirror":           "huaweicloud",
		"data_root":        "/data/docker",
		"registry_mirrors": []any{},
		"log_max_size":     "100m",
		"log_max_file":     3,
	}
	require.Len(t, props, len(defaults))
	for name, want := range defaults {
		prop, ok := props[name].(map[string]any)
		require.True(t, ok, "param %q must be declared", name)
		require.Equal(t, want, prop["default"], "param %q default", name)
	}
}

func TestDockerTemplatesRender(t *testing.T) {
	p, err := pkgformat.ParsePackage(dockerYAML)
	require.NoError(t, err)

	tmpls := DockerTemplates()
	require.Len(t, tmpls, 2)
	// Every template renders against the declared param defaults.
	require.NoError(t, render.ValidateTemplates(p, tmpls))

	// daemon.json with default params must be valid JSON carrying the
	// documented defaults.
	ctx := render.NewValidateContext(p, "amd64")
	out, err := render.Render(tmpls["templates/daemon.json.tmpl"], ctx)
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(out)), "daemon.json not valid JSON: %s", out)

	var daemon map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &daemon))
	require.Equal(t, "/data/docker", daemon["data-root"])
	require.Equal(t, []any{}, daemon["registry-mirrors"])
	require.Equal(t, "json-file", daemon["log-driver"])
	opts, ok := daemon["log-opts"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "100m", opts["max-size"])
	require.Equal(t, "3", opts["max-file"])

	// The containerd unit renders the current-symlink path (M3: services
	// reference Current, not the pinned release dir) and leaves no
	// template syntax behind.
	unit, err := render.Render(tmpls["templates/containerd.service.tmpl"], ctx)
	require.NoError(t, err)
	require.Contains(t, unit, "ExecStart=/opt/opsx/apps/validate/current/bin/containerd")
	require.Contains(t, unit, "Restart=on-failure")
	require.NotContains(t, unit, "{{")
}

func TestDockerRegisterIdempotent(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	require.NoError(t, Register(ctx, st))
	rec, err := st.GetPackage(ctx, DockerPackageID)
	require.NoError(t, err)
	require.Equal(t, "docker-engine", rec.Name)
	require.Equal(t, "29.9.3", rec.Version)
	require.Equal(t, 1, rec.Revision)
	require.Equal(t, "builtin", rec.Trust)
	require.Equal(t, "builtin", rec.SignerKeyID)

	// The stored manifest must itself be a valid package.
	p, err := pkgformat.ParsePackage(rec.Manifest)
	require.NoError(t, err)
	require.NoError(t, pkgformat.Validate(p, nil))

	// Registration succeeds even though no docker artifacts are in the
	// store: the package definition is decoupled from its artifacts, and
	// the shipped lock is empty (deploy-time validates real artifacts).
	l, err := pkgformat.ParseLock(rec.Lock)
	require.NoError(t, err)
	require.Empty(t, l.Artifacts)

	// A second Register skips the existing record: still the built-in
	// rows, and CreatedAt is untouched (a re-insert would refresh it).
	time.Sleep(5 * time.Millisecond)
	require.NoError(t, Register(ctx, st))
	list, err := st.ListPackages(ctx)
	require.NoError(t, err)
	require.Len(t, list, 6)
	second, err := st.GetPackage(ctx, DockerPackageID)
	require.NoError(t, err)
	require.Equal(t, rec.CreatedAt, second.CreatedAt)
	require.Equal(t, rec.Manifest, second.Manifest)
	require.Equal(t, "builtin", second.Trust)
}

func TestDockerBuildSteps(t *testing.T) {
	p, err := pkgformat.ParsePackage(dockerYAML)
	require.NoError(t, err)

	// Fake lock: the docker static-binary archive for amd64. The real
	// artifact arrives via offline bundle import; here we only exercise
	// step construction through the Task 2 builder.
	const sha = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
	lock := &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"docker-29.9.3-amd64.tgz": {SHA256: sha, Size: 78123456, Arch: "amd64"},
	}}

	steps, files, err := deploy.BuildSystemdSteps(p, lock, DockerTemplates(), deploy.BuildOptions{Arch: "amd64"})
	require.NoError(t, err)
	require.NotEmpty(t, steps)
	require.NotEmpty(t, files)

	// Collect install/start order, the generated units and the
	// release.switch position relative to the first install.
	var installs, starts []string
	var mainUnit, containerdUnit string
	var switchArgs map[string]any
	switchIdx, firstInstall := -1, -1
	for i, s := range steps {
		var args map[string]any
		require.NoError(t, json.Unmarshal(s.GetArgs(), &args))
		switch s.GetModule() {
		case "systemd.install":
			installs = append(installs, args["name"].(string))
			if firstInstall == -1 {
				firstInstall = i
			}
		case "systemd.start":
			starts = append(starts, args["unit"].(string))
		case "release.switch":
			switchIdx, switchArgs = i, args
		case "file.write":
			path, _ := args["path"].(string)
			content, _ := args["content"].(string)
			if strings.HasSuffix(path, "/units/opsx-docker.service") {
				mainUnit = content
			}
			if strings.HasSuffix(path, "/units/opsx-containerd.service") {
				containerdUnit = content
			}
		}
	}

	// containerd is installed and started before the main docker unit.
	require.Equal(t, []string{"opsx-containerd.service", "opsx-docker.service"}, installs)
	require.Equal(t, []string{"opsx-containerd.service", "opsx-docker.service"}, starts)

	// The docker unit declares the containerd dependency in After=.
	require.NotEmpty(t, mainUnit)
	require.Contains(t, mainUnit, "After=network-online.target opsx-containerd.service")

	// M3 current references: both units' ExecStart go through the
	// current symlink, never the pinned release directory.
	const (
		current = "/opt/opsx/apps/docker-engine/current"
		release = "/opt/opsx/apps/docker-engine/releases/29.9.3-1"
	)
	require.Contains(t, mainUnit, "ExecStart="+current+"/bin/dockerd")
	require.NotContains(t, mainUnit, release+"/bin/dockerd")
	require.Contains(t, containerdUnit, "ExecStart="+current+"/bin/containerd")

	// release.switch points current at this release and runs before the
	// first install (the units reference Current on first install too).
	require.NotEqual(t, -1, switchIdx, "builtin docker deploy must switch current")
	require.Less(t, switchIdx, firstInstall)
	require.Equal(t, release, switchArgs["release"])
	require.Equal(t, current, switchArgs["current"])
}

func TestRedisAndMySQLPackagesBuild(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, Register(ctx, st))

	for _, id := range []string{RedisPackageID, MySQLPackageID} {
		rec, err := st.GetPackage(ctx, id)
		require.NoError(t, err)
		p, err := pkgformat.ParsePackage(rec.Manifest)
		require.NoError(t, err)
		lock, err := pkgformat.ParseLock(rec.Lock)
		require.NoError(t, err)
		require.NoError(t, pkgformat.Validate(p, lock))
		require.Len(t, lock.Artifacts, 1)

		steps, files, err := deploy.BuildSystemdSteps(p, lock, TemplatesFor(id), deploy.BuildOptions{Arch: "amd64"})
		require.NoError(t, err)
		require.NotEmpty(t, files)

		var modules []string
		for _, s := range steps {
			modules = append(modules, s.GetModule())
		}
		require.Contains(t, modules, "artifact.fetch")
		require.Contains(t, modules, "file.extract")
		require.Contains(t, modules, "file.write")
		require.Contains(t, modules, "systemd.install")
		require.Contains(t, modules, "health.wait")
	}
}

func TestBuiltinTemplatesEscapeSpecialCharsAndIPv6(t *testing.T) {
	hostilePass := `p"a\ss$HOME` + "\n" + `injected: true`

	// 1. MySQL, Postgres, Redis compose templates produce valid YAML with escaped secrets and IPv6/empty bind.
	for _, tc := range []struct {
		name     string
		tmpl     string
		params   map[string]any
		wantPort string
	}{
		{
			name: "mysql ipv6",
			tmpl: string(mysqlComposeTemplate),
			params: map[string]any{
				"image":         "mysql:8.0.40",
				"bind":          "::1",
				"port":          3306,
				"root_password": hostilePass,
				"database":      `app"db`,
				"data_dir":      "/var/lib/opsx-mysql",
			},
			wantPort: "[::1]:3306:3306",
		},
		{
			name: "postgres wildcard bind",
			tmpl: string(postgresComposeTemplate),
			params: map[string]any{
				"image":    "postgres:16-alpine",
				"bind":     "0.0.0.0",
				"port":     5432,
				"database": "app",
				"username": "postgres",
				"password": hostilePass,
				"data_dir": "/data/opsx-postgres",
			},
			wantPort: "5432:5432",
		},
		{
			name: "redis empty bind with password",
			tmpl: string(redisComposeTemplate),
			params: map[string]any{
				"image":    "redis:7.4-alpine",
				"bind":     "",
				"port":     6379,
				"password": hostilePass,
				"data_dir": "/var/lib/opsx-redis",
			},
			wantPort: "6379:6379",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := render.Render(tc.tmpl, map[string]any{"Params": tc.params})
			require.NoError(t, err)
			var parsed map[string]any
			require.NoError(t, yaml.Unmarshal([]byte(out), &parsed), "rendered YAML must be valid:\n%s", out)
			require.Contains(t, out, tc.wantPort)
			require.Contains(t, out, "$$HOME")
		})
	}

	// 2. Redis systemd template honors password via requirepass and protected-mode yes.
	outWithPass, err := render.Render(string(redisConfTemplate), map[string]any{
		"Params": map[string]any{
			"bind":     "127.0.0.1",
			"port":     6379,
			"data_dir": "/var/lib/opsx-redis",
			"password": `s3cr"et`,
		},
	})
	require.NoError(t, err)
	require.Contains(t, outWithPass, `requirepass "s3cr\"et"`)
	require.Contains(t, outWithPass, "protected-mode yes")

	// 3. Docker daemon.json template produces valid JSON even with special characters.
	daemonOut, err := render.Render(string(daemonJSONTemplate), map[string]any{
		"Params": map[string]any{
			"data_root":        `/data/"docker"`,
			"registry_mirrors": []string{"https://mirror.example.com"},
			"log_max_size":     "100m",
			"log_max_file":     "3",
		},
	})
	require.NoError(t, err)
	require.True(t, json.Valid([]byte(daemonOut)), "daemon.json must be valid JSON: %s", daemonOut)
}

func TestPostgresBackupRegistration(t *testing.T) {
	testBackupRegistration(t, PostgresPackageID, "postgres", "16.6.0")
}

func TestMySQLBackupRegistration(t *testing.T) {
	testBackupRegistration(t, MySQLPackageID, "mysql", "8.0.40")
}

func testBackupRegistration(t *testing.T, id, engine, version string) {
	t.Helper()
	ctx := t.Context()
	for _, trust := range []string{"fresh", TrustBuiltin, "signed"} {
		t.Run(trust, func(t *testing.T) {
			st := openTestStore(t)
			old := store.PackageRecord{ID: id, Name: engine, Version: version, Revision: 1, Trust: trust, SignerKeyID: trust, Manifest: []byte("old manifest"), Lock: []byte("artifacts:\n  extra: {size: 10, arch: amd64}\n")}
			if trust != "fresh" {
				require.NoError(t, st.PutPackage(ctx, old))
			}
			require.NoError(t, Register(ctx, st))
			rec, err := st.GetPackage(ctx, id)
			require.NoError(t, err)
			if trust != "fresh" {
				require.Equal(t, old.Lock, rec.Lock)
			}
			if trust == "signed" {
				require.Equal(t, old.Manifest, rec.Manifest)
				return
			}
			p, err := pkgformat.ParsePackage(rec.Manifest)
			require.NoError(t, err)
			for hook, want := range map[string]string{"backup": engine + ".dump", "restore": engine + ".restore"} {
				got, err := pkgformat.HookBuiltin(p.Hooks, hook)
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
		})
	}
}

func TestRedisBackupRegistration(t *testing.T) {
	testBackupRegistration(t, RedisPackageID, "redis", "7.4.2")
}

func TestNginxFileRegistration(t *testing.T) {
	ctx, st := t.Context(), openTestStore(t)
	old := store.PackageRecord{ID: NginxPackageID, Name: "nginx", Version: "1.27.3", Revision: 1, Trust: "signed", SignerKeyID: "signed", Manifest: []byte("old manifest"), Lock: []byte("artifacts:\n  extra: {size: 10, arch: amd64}\n")}
	require.NoError(t, st.PutPackage(ctx, old))
	require.NoError(t, Register(ctx, st))
	rec, err := st.GetPackage(ctx, NginxPackageID)
	require.NoError(t, err)
	require.Equal(t, old.Manifest, rec.Manifest)
	require.False(t, IsNginxPackage(rec))
	old.Trust, old.SignerKeyID = TrustBuiltin, TrustBuiltin
	require.NoError(t, st.PutPackage(ctx, old))
	require.NoError(t, Register(ctx, st))
	rec, err = st.GetPackage(ctx, NginxPackageID)
	require.NoError(t, err)
	require.True(t, IsNginxPackage(rec))
	require.Equal(t, old.Lock, rec.Lock)
	p, err := pkgformat.ParsePackage(rec.Manifest)
	require.NoError(t, err)
	for name, want := range map[string]string{"backup": "nginx.files.dump", "restore": "nginx.files.restore"} {
		got, err := pkgformat.HookBuiltin(p.Hooks, name)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	roots, err := pkgformat.AppFileRoots(p.Hooks)
	require.NoError(t, err)
	require.Equal(t, []string{"site_config", "site_html"}, roots)
	for _, modify := range []func(*store.PackageRecord){
		func(r *store.PackageRecord) { r.ID = "other" },
		func(r *store.PackageRecord) { r.Trust = "signed" },
		func(r *store.PackageRecord) { r.SignerKeyID = "other" },
		func(r *store.PackageRecord) { r.Manifest = []byte(string(r.Manifest) + "\n# override") },
		func(r *store.PackageRecord) { r.Templates = []byte(`{"templates/nginx-compose.yml.tmpl":"custom"}`) },
	} {
		altered := rec
		modify(&altered)
		require.False(t, IsNginxPackage(altered))
	}
}
