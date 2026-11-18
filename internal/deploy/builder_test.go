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

package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
)

// dockerYAML is the spec 17.4 docker-engine example plus the after list
// and resources declaration used by the built-in package (plan Task 4).
const dockerYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: docker-engine, version: 29.9.3, revision: 1 }
platforms: [linux/amd64, linux/arm64, linux/loong64]
scope: node
provides: [docker, container-runtime]
params:
  type: object
  properties:
    data_root:        { type: string, default: /data/docker }
    registry_mirrors: { type: array, items: { type: string }, default: [] }
    log_max_size:     { type: string, default: 100m }
    log_max_file:     { type: integer, default: 3 }
runtimes:
  systemd:
    artifacts:
      - src: docker-{{ .Version }}-{{ .Arch }}.tgz
        dest: bin/
        extract: true
    files:
      - template: templates/daemon.json.tmpl
        dest: shared/daemon.json
      - template: templates/containerd.service.tmpl
        dest: units/opsx-containerd.service
    unit:
      name: opsx-docker
      exec: "{{ .Instance.Current }}/bin/dockerd --config-file {{ .Instance.Shared }}/daemon.json"
      after: [opsx-containerd.service]
resources:
  memory: { request: 1Gi, limit: 2Gi }
  cpu:    { request: "0.5", limit: "2" }
health:
  readiness: { exec: { command: ["{{ .Instance.Current }}/bin/docker", "info"] }, period: 3s, failures: 20 }
upgrade:
  rollback: switch
`

var dockerTemplates = map[string]string{
	"templates/daemon.json.tmpl": `{"data-root": "{{ .Params.data_root }}", "registry-mirrors": {{ toJson .Params.registry_mirrors }}, "log-driver": "json-file", "log-opts": {"max-size": "{{ .Params.log_max_size }}", "max-file": "{{ .Params.log_max_file }}"}}`,
	"templates/containerd.service.tmpl": `[Unit]
Description=opsx containerd
After=network-online.target

[Service]
ExecStart={{ .Instance.Current }}/bin/containerd
Restart=on-failure

[Install]
WantedBy=multi-user.target
`,
}

// Well-known digest sha256("a"), reused from the pkgformat tests.
const shaA = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"

const (
	dockerRelease = "/opt/opsx/apps/docker-engine/releases/29.9.3-1"
	dockerShared  = "/opt/opsx/apps/docker-engine/shared"
	dockerCurrent = "/opt/opsx/apps/docker-engine/current"
)

func parsePkg(t *testing.T, manifest string) *pkgformat.Package {
	t.Helper()
	p, err := pkgformat.ParsePackage([]byte(manifest))
	require.NoError(t, err)
	return p
}

func dockerLock() *pkgformat.Lock {
	return &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"docker-29.9.3-amd64.tgz": {SHA256: shaA, Size: 78123456, Arch: "amd64"},
	}}
}

func stepArgs(t *testing.T, s *agentv1.Step) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(s.GetArgs(), &m))
	return m
}

func stepModules(steps []*agentv1.Step) []string {
	names := make([]string, 0, len(steps))
	for _, s := range steps {
		names = append(names, s.GetModule())
	}
	return names
}

// wantKey recomputes the documented idempotency key formula:
// hex(sha256(module + "\x00" + args))[:16].
func wantKey(module string, args []byte) string {
	h := sha256.New()
	h.Write([]byte(module))
	h.Write([]byte{0})
	h.Write(args)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func requireKeys(t *testing.T, steps []*agentv1.Step) {
	t.Helper()
	for _, s := range steps {
		require.Len(t, s.GetIdempotencyKey(), 16, "step %s", s.GetId())
		require.Equal(t, wantKey(s.GetModule(), s.GetArgs()), s.GetIdempotencyKey(), "step %s", s.GetId())
	}
}

func TestBuildSystemdStepsDockerExample(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)
	steps, files, err := BuildSystemdSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"})
	require.NoError(t, err)

	require.Equal(t, []string{
		"artifact.fetch", "file.extract",
		"file.write", "file.write", "file.write",
		"release.switch",
		"systemd.install", "systemd.install",
		"systemd.start", "systemd.start",
		"health.wait",
	}, stepModules(steps))
	requireKeys(t, steps)

	// fetch: lock matched by rendered src, archive lands at Release/<src>.
	fetch := stepArgs(t, steps[0])
	require.Equal(t, shaA, fetch["sha256"])
	require.Equal(t, float64(78123456), fetch["size"])
	require.Equal(t, dockerRelease+"/docker-29.9.3-amd64.tgz", fetch["dest"])

	// extract: archive unpacked into Release/bin.
	extract := stepArgs(t, steps[1])
	require.Equal(t, dockerRelease+"/docker-29.9.3-amd64.tgz", extract["src"])
	require.Equal(t, dockerRelease+"/bin", extract["dest"])

	// daemon.json → Shared dir, defaults rendered.
	daemon := stepArgs(t, steps[2])
	require.Equal(t, dockerShared+"/daemon.json", daemon["path"])
	require.Equal(t, "0644", daemon["mode"])
	require.Contains(t, daemon["content"], `"data-root": "/data/docker"`)
	require.Contains(t, daemon["content"], `"registry-mirrors": []`)
	require.Contains(t, daemon["content"], `"max-size": "100m"`)
	require.Contains(t, daemon["content"], `"max-file": "3"`)

	// containerd extra unit file, referencing the current symlink.
	containerd := stepArgs(t, steps[3])
	require.Equal(t, dockerRelease+"/units/opsx-containerd.service", containerd["path"])
	require.Contains(t, containerd["content"], "ExecStart="+dockerCurrent+"/bin/containerd")

	// Generated main unit, referencing the current symlink.
	unit := stepArgs(t, steps[4])
	require.Equal(t, dockerRelease+"/units/opsx-docker.service", unit["path"])
	require.Equal(t, "0644", unit["mode"])
	content := unit["content"].(string)
	require.Contains(t, content, "Description=opsx docker-engine")
	require.Contains(t, content, "After=network-online.target opsx-containerd.service")
	require.Contains(t, content, "ExecStart="+dockerCurrent+"/bin/dockerd --config-file "+dockerShared+"/daemon.json")
	require.Contains(t, content, "Restart=on-failure")
	require.Contains(t, content, "MemoryMax=2Gi")
	require.Contains(t, content, "CPUQuota=200%")
	require.Contains(t, content, "WantedBy=multi-user.target")

	// release.switch: current → this release, after the writes and
	// before install (units reference Current, first install included).
	sw := stepArgs(t, steps[5])
	require.Equal(t, dockerRelease, sw["release"])
	require.Equal(t, dockerCurrent, sw["current"])

	// install: containerd before docker.
	installC := stepArgs(t, steps[6])
	require.Equal(t, "opsx-containerd.service", installC["name"])
	require.Equal(t, dockerRelease+"/units/opsx-containerd.service", installC["src"])
	installD := stepArgs(t, steps[7])
	require.Equal(t, "opsx-docker.service", installD["name"])
	require.Equal(t, dockerRelease+"/units/opsx-docker.service", installD["src"])

	// start: containerd before docker.
	require.Equal(t, "opsx-containerd.service", stepArgs(t, steps[8])["unit"])
	require.Equal(t, "opsx-docker.service", stepArgs(t, steps[9])["unit"])

	// health.wait from readiness, command rendered through Current.
	health := stepArgs(t, steps[10])
	require.Equal(t, "exec", health["type"])
	require.Equal(t, []any{dockerCurrent + "/bin/docker", "info"}, health["command"])
	require.Equal(t, "3s", health["period"])
	require.Equal(t, float64(20), health["failures"])
	require.NotContains(t, health, "timeout")

	// Preview files mirror the file.write steps.
	require.Len(t, files, 3)
	for i, f := range files {
		args := stepArgs(t, steps[2+i])
		require.Equal(t, args["path"], f.Path)
		require.Equal(t, args["content"], f.Content)
		require.Equal(t, args["mode"], f.Mode)
	}

	// Deterministic: a second build yields identical steps.
	steps2, files2, err := BuildSystemdSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"})
	require.NoError(t, err)
	require.Equal(t, steps, steps2)
	require.Equal(t, files, files2)
}

// TestSystemdUnitUsesCurrent pins the M3 design decision: units and the
// readiness probe reference the current symlink, and release.switch runs
// after the file writes but before systemd.install — on first install
// too, so the symlink exists before the units start.
func TestSystemdUnitUsesCurrent(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)
	steps, files, err := BuildSystemdSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"})
	require.NoError(t, err)

	// Every unit's ExecStart and the readiness command go through
	// Current, never the pinned release directory.
	for _, f := range files {
		if strings.HasSuffix(f.Path, ".service") {
			require.Contains(t, f.Content, dockerCurrent+"/bin/", "unit %s", f.Path)
			require.NotContains(t, f.Content, "ExecStart="+dockerRelease, "unit %s", f.Path)
		}
	}
	var health *agentv1.Step
	lastWrite, firstInstall, switchIdx := -1, -1, -1
	for i, s := range steps {
		switch s.GetModule() {
		case "file.write":
			lastWrite = i
		case "release.switch":
			switchIdx = i
		case "systemd.install":
			if firstInstall == -1 {
				firstInstall = i
			}
		case "health.wait":
			health = s
		}
	}
	require.NotNil(t, health)
	require.Equal(t, []any{dockerCurrent + "/bin/docker", "info"}, stepArgs(t, health)["command"])

	// release.switch sits between the writes and the install, pointing
	// current at this release.
	require.Greater(t, switchIdx, lastWrite)
	require.Less(t, switchIdx, firstInstall)
	sw := stepArgs(t, steps[switchIdx])
	require.Equal(t, dockerRelease, sw["release"])
	require.Equal(t, dockerCurrent, sw["current"])
}

// TestBuildStepsInstanceOption verifies BuildOptions.Instance flows into
// the layout: scope:instance packages honor it, scope:node ignores it.
func TestBuildStepsInstanceOption(t *testing.T) {
	const manifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 2 }
platforms: [linux/amd64]
scope: %s
runtimes:
  systemd:
    unit: { name: opsx-demo, exec: "{{ .Instance.Current }}/bin/demo" }
health:
  readiness: { exec: { command: ["true"] } }
`
	t.Run("instance override", func(t *testing.T) {
		pkg := parsePkg(t, strings.Replace(manifest, "%s", "instance", 1))
		steps, _, err := BuildSystemdSteps(pkg, nil, nil, BuildOptions{Arch: "amd64", Instance: "web-1"})
		require.NoError(t, err)
		sw := stepArgs(t, findStep(t, steps, "release.switch"))
		require.Equal(t, "/opt/opsx/apps/web-1/releases/1.0.0-2", sw["release"])
		require.Equal(t, "/opt/opsx/apps/web-1/current", sw["current"])
		unit := stepArgs(t, findStep(t, steps, "systemd.install"))
		require.Equal(t, "/opt/opsx/apps/web-1/releases/1.0.0-2/units/opsx-demo.service", unit["src"])
	})

	t.Run("scope node ignores override", func(t *testing.T) {
		pkg := parsePkg(t, strings.Replace(manifest, "%s", "node", 1))
		steps, _, err := BuildSystemdSteps(pkg, nil, nil, BuildOptions{Arch: "amd64", Instance: "ignored"})
		require.NoError(t, err)
		sw := stepArgs(t, findStep(t, steps, "release.switch"))
		require.Equal(t, "/opt/opsx/apps/demo/releases/1.0.0-2", sw["release"])
		require.Equal(t, "/opt/opsx/apps/demo/current", sw["current"])
	})
}

func TestBuildStepsRendersOnce(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)

	t.Run("no template syntax left", func(t *testing.T) {
		steps, files, err := BuildSystemdSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"})
		require.NoError(t, err)
		for _, s := range steps {
			if s.GetModule() == "file.write" {
				require.NotContains(t, stepArgs(t, s)["content"], "{{")
			}
		}
		for _, f := range files {
			require.NotContains(t, f.Content, "{{")
		}
	})

	t.Run("param injection not re-executed", func(t *testing.T) {
		// A param value containing template syntax must survive verbatim:
		// re-rendering would either substitute .Version or fail on the
		// non-whitelisted env function.
		injected := `{{ .Version }} {{ env "HOME" }}`
		_, files, err := BuildSystemdSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{
			Arch:   "amd64",
			Params: map[string]any{"data_root": injected},
		})
		require.NoError(t, err)
		require.Contains(t, files[0].Content, injected)
		require.NotContains(t, files[0].Content, `"data-root": "29.9.3"`)
	})
}

func TestBuildStepsRejectsBadUnitName(t *testing.T) {
	const base = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  systemd:
    unit:
      name: %s
      exec: /bin/true
health:
  readiness: { exec: { command: ["true"] } }
`
	for _, name := range []string{"docker", "nginx.service", "opsx-../evil"} {
		t.Run(name, func(t *testing.T) {
			pkg := parsePkg(t, strings.Replace(base, "%s", name, 1))
			_, _, err := BuildSystemdSteps(pkg, nil, nil, BuildOptions{Arch: "amd64"})
			require.Error(t, err)
			require.Contains(t, err.Error(), "opsx-")
		})
	}

	t.Run("extra unit without prefix", func(t *testing.T) {
		const manifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  systemd:
    files:
      - template: templates/nginx.service.tmpl
        dest: units/nginx.service
    unit:
      name: opsx-demo
      exec: /bin/true
health:
  readiness: { exec: { command: ["true"] } }
`
		pkg := parsePkg(t, manifest)
		templates := map[string]string{"templates/nginx.service.tmpl": "[Unit]\nDescription=nginx\n"}
		_, _, err := BuildSystemdSteps(pkg, nil, templates, BuildOptions{Arch: "amd64"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "opsx-")
	})
}

func TestLayoutPaths(t *testing.T) {
	nodePkg := parsePkg(t, dockerYAML)
	l := NewLayout(nodePkg, "ignored-instance")
	require.Equal(t, Layout{
		Instance: "docker-engine",
		Base:     "/opt/opsx/apps/docker-engine",
		Release:  "/opt/opsx/apps/docker-engine/releases/29.9.3-1",
		Shared:   "/opt/opsx/apps/docker-engine/shared",
		Current:  "/opt/opsx/apps/docker-engine/current",
	}, l)

	const instanceYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 2 }
platforms: [linux/amd64]
scope: instance
runtimes:
  systemd:
    unit: { name: opsx-demo, exec: /bin/true }
health:
  readiness: { exec: { command: ["true"] } }
`
	instPkg := parsePkg(t, instanceYAML)
	l = NewLayout(instPkg, "web-1")
	require.Equal(t, Layout{
		Instance: "web-1",
		Base:     "/opt/opsx/apps/web-1",
		Release:  "/opt/opsx/apps/web-1/releases/1.0.0-2",
		Shared:   "/opt/opsx/apps/web-1/shared",
		Current:  "/opt/opsx/apps/web-1/current",
	}, l)

	// Empty instance falls back to the package name.
	l = NewLayout(instPkg, "")
	require.Equal(t, "demo", l.Instance)
	require.Equal(t, "/opt/opsx/apps/demo/releases/1.0.0-2", l.Release)
}

func TestEnvFileMode0600(t *testing.T) {
	const manifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  systemd:
    files:
      - template: templates/env.tmpl
        dest: shared/env
      - template: templates/app.conf.tmpl
        dest: config/app.conf
    unit:
      name: opsx-demo
      exec: /bin/true
      user: demo
      env_file: shared/env
health:
  readiness: { exec: { command: ["true"] } }
`
	pkg := parsePkg(t, manifest)
	templates := map[string]string{
		"templates/env.tmpl":      "SECRET={{ .Params.secret }}\n",
		"templates/app.conf.tmpl": "plain config\n",
	}
	steps, files, err := BuildSystemdSteps(pkg, nil, templates, BuildOptions{
		Arch:   "amd64",
		Params: map[string]any{"secret": "s3cret"},
	})
	require.NoError(t, err)

	var writes []*agentv1.Step
	for _, s := range steps {
		if s.GetModule() == "file.write" {
			writes = append(writes, s)
		}
	}
	require.Len(t, writes, 3) // env, app.conf, main unit

	env := stepArgs(t, writes[0])
	require.Equal(t, "/opt/opsx/apps/demo/shared/env", env["path"])
	require.Equal(t, "0600", env["mode"])
	require.Equal(t, "SECRET=s3cret\n", env["content"])

	conf := stepArgs(t, writes[1])
	require.Equal(t, "/opt/opsx/apps/demo/releases/1.0.0-1/config/app.conf", conf["path"])
	require.Equal(t, "0644", conf["mode"])

	unit := stepArgs(t, writes[2])
	require.Contains(t, unit["content"], "EnvironmentFile=/opt/opsx/apps/demo/shared/env")
	require.Contains(t, unit["content"], "User=demo")

	require.Equal(t, "0600", files[0].Mode)
	require.Equal(t, "0644", files[1].Mode)
}

func TestExtraUnitsOrdering(t *testing.T) {
	const manifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  systemd:
    files:
      - template: templates/zeta.service.tmpl
        dest: units/opsx-zeta.service
      - template: templates/alpha.service.tmpl
        dest: units/opsx-alpha.service
    unit:
      name: opsx-demo
      exec: /bin/true
health:
  readiness: { exec: { command: ["true"] } }
`
	pkg := parsePkg(t, manifest)
	templates := map[string]string{
		"templates/zeta.service.tmpl":  "[Unit]\nDescription=zeta\n",
		"templates/alpha.service.tmpl": "[Unit]\nDescription=alpha\n",
	}
	steps, _, err := BuildSystemdSteps(pkg, nil, templates, BuildOptions{Arch: "amd64"})
	require.NoError(t, err)

	var installs, starts []string
	for _, s := range steps {
		switch s.GetModule() {
		case "systemd.install":
			installs = append(installs, stepArgs(t, s)["name"].(string))
		case "systemd.start":
			starts = append(starts, stepArgs(t, s)["unit"].(string))
		}
	}
	// Sorted by name, extras before the main unit, in both phases.
	want := []string{"opsx-alpha.service", "opsx-zeta.service", "opsx-demo.service"}
	require.Equal(t, want, installs)
	require.Equal(t, want, starts)
}

func TestBuildStepsLockRawKey(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)
	// Lock keyed by the raw template string instead of the rendered name.
	lock := &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"docker-{{ .Version }}-{{ .Arch }}.tgz": {SHA256: shaA, Size: 42, Arch: "amd64"},
	}}
	steps, _, err := BuildSystemdSteps(pkg, lock, dockerTemplates, BuildOptions{Arch: "amd64"})
	require.NoError(t, err)
	fetch := stepArgs(t, steps[0])
	require.Equal(t, shaA, fetch["sha256"])
	require.Equal(t, float64(42), fetch["size"])
}

func TestBuildStepsMissingArtifact(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)
	_, _, err := BuildSystemdSteps(pkg, &pkgformat.Lock{}, dockerTemplates, BuildOptions{Arch: "amd64"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found in lock")
}

func TestBuildStepsMissingTemplate(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)
	_, _, err := BuildSystemdSteps(pkg, dockerLock(), map[string]string{}, BuildOptions{Arch: "amd64"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not provided")
}

func TestBuildStepsReadinessVariants(t *testing.T) {
	const base = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  systemd:
    unit:
      exec: /bin/true
health:
  readiness: %s
`
	t.Run("http", func(t *testing.T) {
		pkg := parsePkg(t, strings.Replace(base, "%s",
			`{ http: { url: "http://127.0.0.1:{{ .Params.port }}/health" }, period: 10s, timeout: 3s, failures: 3 }`, 1))
		steps, _, err := BuildSystemdSteps(pkg, nil, nil, BuildOptions{
			Arch: "amd64", Params: map[string]any{"port": 8080},
		})
		require.NoError(t, err)
		last := steps[len(steps)-1]
		require.Equal(t, "health.wait", last.GetModule())
		args := stepArgs(t, last)
		require.Equal(t, "http", args["type"])
		require.Equal(t, "http://127.0.0.1:8080/health", args["url"])
		require.Equal(t, "10s", args["period"])
		require.Equal(t, "3s", args["timeout"])
		require.Equal(t, float64(3), args["failures"])
		// unit.name omitted → opsx-<package name>.
		var unitPath string
		for _, s := range steps {
			if s.GetModule() == "systemd.install" {
				unitPath = stepArgs(t, s)["name"].(string)
			}
		}
		require.Equal(t, "opsx-demo.service", unitPath)
	})

	t.Run("tcp", func(t *testing.T) {
		pkg := parsePkg(t, strings.Replace(base, "%s", `{ tcp: { addr: "127.0.0.1:5432" } }`, 1))
		steps, _, err := BuildSystemdSteps(pkg, nil, nil, BuildOptions{Arch: "amd64"})
		require.NoError(t, err)
		args := stepArgs(t, steps[len(steps)-1])
		require.Equal(t, "tcp", args["type"])
		require.Equal(t, "127.0.0.1:5432", args["addr"])
	})

	t.Run("absent skips health.wait", func(t *testing.T) {
		manifest := strings.Replace(base, "health:\n  readiness: %s\n", "", 1)
		pkg := parsePkg(t, manifest)
		steps, _, err := BuildSystemdSteps(pkg, nil, nil, BuildOptions{Arch: "amd64"})
		require.NoError(t, err)
		require.NotContains(t, stepModules(steps), "health.wait")
	})
}
