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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"go.yaml.in/yaml/v3"
)

// composeYAML is a redis compose package modeled on spec 03 sections 7.2
// and 17.2: one image imported from an artifact, the compose file plus a
// shared config file, resource limits and a tcp readiness probe.
const composeYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: redis, version: 7.2.5, revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
params:
  type: object
  properties:
    port:  { type: integer, default: 6379 }
    label: { type: string, default: cache }
runtimes:
  compose:
    images:
      - ref: redis:{{ .Version }}
        artifact: images/redis-{{ .Version }}-{{ .Arch }}.tar
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
      - template: templates/redis.conf.tmpl
        dest: shared/redis.conf
resources:
  memory: { request: 256Mi, limit: 512Mi }
  cpu:    { request: "0.25", limit: "1" }
health:
  readiness: { tcp: { addr: "127.0.0.1:{{ .Params.port }}" }, period: 5s, failures: 24 }
upgrade:
  rollback: switch
`

var composeTemplates = map[string]string{
	"templates/docker-compose.yml.tmpl": `services:
  redis:
    image: redis:{{ .Version }}
    command: ["redis-server", "/etc/redis/redis.conf"]
    volumes:
      - {{ .Instance.Shared }}/redis.conf:/etc/redis/redis.conf:ro
      - {{ .Instance.Shared }}/data:/data
    ports:
      - "{{ .Params.port }}:6379"
`,
	"templates/redis.conf.tmpl": "port {{ .Params.port }}\nlabel {{ .Params.label }}\n",
}

const (
	composeBase    = "/opt/opsx/apps/cache-1"
	composeRelease = composeBase + "/releases/7.2.5-1"
	composeShared  = composeBase + "/shared"
	composeCurrent = composeBase + "/current"
	composeTar     = "redis-7.2.5-amd64.tar"
)

func composeLock() *pkgformat.Lock {
	return &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"images/" + composeTar: {SHA256: shaA, Size: 12345678, Arch: "amd64"},
	}}
}

func composeOpts() BuildOptions {
	return BuildOptions{Arch: "amd64", Instance: "cache-1"}
}

// findStep returns the first step of module, failing the test when absent.
func findStep(t *testing.T, steps []*agentv1.Step, module string) *agentv1.Step {
	t.Helper()
	for _, s := range steps {
		if s.GetModule() == module {
			return s
		}
	}
	t.Fatalf("no %s step", module)
	return nil
}

func TestComposeStepsSequence(t *testing.T) {
	pkg := parsePkg(t, composeYAML)
	steps, files, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, composeOpts())
	require.NoError(t, err)

	// fetch → load → write → switch → up → health.
	require.Equal(t, []string{
		"artifact.fetch", "docker.load",
		"file.write", "file.write",
		"release.switch",
		"compose.up",
		"health.wait",
	}, stepModules(steps))
	requireKeys(t, steps)

	// fetch: lock matched by the rendered artifact name; the image tar
	// lands in Release/images/<basename>.
	fetch := stepArgs(t, steps[0])
	require.Equal(t, shaA, fetch["sha256"])
	require.Equal(t, float64(12345678), fetch["size"])
	require.Equal(t, composeRelease+"/images/"+composeTar, fetch["dest"])

	// load: the fetched tar is imported with docker load.
	load := stepArgs(t, steps[1])
	require.Equal(t, composeRelease+"/images/"+composeTar, load["path"])

	// compose file → Release dir, rendered once (0600 because compose may carry secrets).
	compose := stepArgs(t, steps[2])
	require.Equal(t, composeRelease+"/docker-compose.yml", compose["path"])
	require.Equal(t, "0600", compose["mode"])
	content := compose["content"].(string)
	require.Contains(t, content, "image: redis:7.2.5")
	require.Contains(t, content, composeShared+"/redis.conf:/etc/redis/redis.conf:ro")
	require.Contains(t, content, `"6379:6379"`)
	require.NotContains(t, content, "{{")

	// shared config → Shared dir.
	conf := stepArgs(t, steps[3])
	require.Equal(t, composeShared+"/redis.conf", conf["path"])
	require.Equal(t, "port 6379\nlabel cache\n", conf["content"])

	// switch: current → this release, before compose.up.
	sw := stepArgs(t, steps[4])
	require.Equal(t, composeRelease, sw["release"])
	require.Equal(t, composeCurrent, sw["current"])

	// up: project = instance name, file referenced through Current.
	up := stepArgs(t, steps[5])
	require.Equal(t, "cache-1", up["project"])
	require.Equal(t, composeCurrent+"/docker-compose.yml", up["file"])

	// health.wait from readiness, target rendered.
	health := stepArgs(t, steps[6])
	require.Equal(t, "tcp", health["type"])
	require.Equal(t, "127.0.0.1:6379", health["addr"])
	require.Equal(t, "5s", health["period"])
	require.Equal(t, float64(24), health["failures"])

	// Preview files mirror the file.write steps.
	require.Len(t, files, 2)
	for i, f := range files {
		args := stepArgs(t, steps[2+i])
		require.Equal(t, args["path"], f.Path)
		require.Equal(t, args["content"], f.Content)
		require.Equal(t, args["mode"], f.Mode)
	}

	// Deterministic: a second build yields identical steps.
	steps2, files2, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, composeOpts())
	require.NoError(t, err)
	require.Equal(t, steps, steps2)
	require.Equal(t, files, files2)
}

func TestComposeStepsNoPull(t *testing.T) {
	// Two images: every one must be fetched and docker-loaded; no step
	// may pull from a registry (offline deployments, spec 03 §7.2).
	const manifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: pgstack, version: 17.5.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
runtimes:
  compose:
    images:
      - ref: postgres:17.5
        artifact: images/postgres-17.5-{{ .Arch }}.tar
      - ref: postgres-exporter:0.15
        artifact: images/exporter-{{ .Arch }}.tar
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
`
	pkg := parsePkg(t, manifest)
	templates := map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  db:\n    image: postgres:17.5\n  exporter:\n    image: postgres-exporter:0.15\n",
	}
	lock := &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"images/postgres-17.5-amd64.tar": {SHA256: shaA, Size: 100, Arch: "amd64"},
		"images/exporter-amd64.tar":      {SHA256: shaA, Size: 200, Arch: "amd64"},
	}}
	steps, _, err := BuildComposeSteps(pkg, lock, templates, BuildOptions{Arch: "amd64", Instance: "pg-1"})
	require.NoError(t, err)

	for _, s := range steps {
		require.NotContains(t, s.GetModule(), "pull", "deployments must never pull images")
	}
	require.Equal(t, []string{
		"artifact.fetch", "docker.load",
		"artifact.fetch", "docker.load",
		"file.write",
		"release.switch",
		"compose.up",
	}, stepModules(steps))

	// Each image is loaded from its own fetched tar under Release/images.
	release := "/opt/opsx/apps/pg-1/releases/17.5.0-1"
	require.Equal(t, release+"/images/postgres-17.5-amd64.tar", stepArgs(t, steps[1])["path"])
	require.Equal(t, release+"/images/exporter-amd64.tar", stepArgs(t, steps[3])["path"])

	// compose.up carries only project/file — no pull policy flags.
	up := stepArgs(t, findStep(t, steps, "compose.up"))
	require.Equal(t, map[string]any{"project": "pg-1", "file": "/opt/opsx/apps/pg-1/current/docker-compose.yml"}, up)
}

func TestComposeResourceLimits(t *testing.T) {
	// Two services: db already declares limits (memory must be overridden,
	// reservations preserved), web declares nothing (full tree created).
	const manifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: pgstack, version: 17.5.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
runtimes:
  compose:
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
resources:
  memory: { request: 256Mi, limit: 512Mi }
  cpu:    { request: "0.25", limit: "1.5" }
`
	const tmpl = `services:
  db:
    image: postgres:{{ .Version }}
    deploy:
      resources:
        limits:
          memory: 128Mi
        reservations:
          memory: 64Mi
  web:
    image: nginx:1.27
`
	templates := map[string]string{"templates/docker-compose.yml.tmpl": tmpl}

	type limitsDoc struct {
		Services map[string]struct {
			Deploy struct {
				Resources struct {
					Limits       map[string]any `yaml:"limits"`
					Reservations struct {
						Memory string `yaml:"memory"`
					} `yaml:"reservations"`
				} `yaml:"resources"`
			} `yaml:"deploy"`
		} `yaml:"services"`
	}
	decode := func(t *testing.T, content string) limitsDoc {
		t.Helper()
		var doc limitsDoc
		require.NoError(t, yaml.Unmarshal([]byte(content), &doc), "content: %s", content)
		return doc
	}

	t.Run("injects into every service", func(t *testing.T) {
		pkg := parsePkg(t, manifest)
		_, files, err := BuildComposeSteps(pkg, nil, templates, BuildOptions{Arch: "amd64", Instance: "pg-1"})
		require.NoError(t, err)
		require.Len(t, files, 1)
		doc := decode(t, files[0].Content)
		require.Len(t, doc.Services, 2)
		for name, svc := range doc.Services {
			require.Equal(t, "512Mi", svc.Deploy.Resources.Limits["memory"], "service %s", name)
			require.Equal(t, "1.5", svc.Deploy.Resources.Limits["cpus"], "service %s", name)
		}
		// Existing sibling keys survive the injection.
		require.Equal(t, "64Mi", doc.Services["db"].Deploy.Resources.Reservations.Memory)
		require.NotContains(t, files[0].Content, "128Mi", "old limit must be overridden")
	})

	t.Run("no resources keeps rendered content", func(t *testing.T) {
		noRes := strings.Replace(manifest, "resources:\n  memory: { request: 256Mi, limit: 512Mi }\n  cpu:    { request: \"0.25\", limit: \"1.5\" }\n", "", 1)
		pkg := parsePkg(t, noRes)
		_, files, err := BuildComposeSteps(pkg, nil, templates, BuildOptions{Arch: "amd64", Instance: "pg-1"})
		require.NoError(t, err)
		// Without limits the rendered template passes through verbatim
		// (no YAML round-trip reformatting).
		want := strings.ReplaceAll(tmpl, "{{ .Version }}", "17.5.0")
		require.Equal(t, want, files[0].Content)
	})

	t.Run("memory only", func(t *testing.T) {
		memOnly := strings.Replace(manifest, "  cpu:    { request: \"0.25\", limit: \"1.5\" }\n", "", 1)
		pkg := parsePkg(t, memOnly)
		_, files, err := BuildComposeSteps(pkg, nil, templates, BuildOptions{Arch: "amd64", Instance: "pg-1"})
		require.NoError(t, err)
		doc := decode(t, files[0].Content)
		for name, svc := range doc.Services {
			require.Equal(t, "512Mi", svc.Deploy.Resources.Limits["memory"], "service %s", name)
			require.NotContains(t, svc.Deploy.Resources.Limits, "cpus", "service %s", name)
		}
	})

	t.Run("cpu only", func(t *testing.T) {
		cpuOnly := strings.Replace(manifest, "  memory: { request: 256Mi, limit: 512Mi }\n", "", 1)
		pkg := parsePkg(t, cpuOnly)
		_, files, err := BuildComposeSteps(pkg, nil, templates, BuildOptions{Arch: "amd64", Instance: "pg-1"})
		require.NoError(t, err)
		doc := decode(t, files[0].Content)
		for name, svc := range doc.Services {
			require.Equal(t, "1.5", svc.Deploy.Resources.Limits["cpus"], "service %s", name)
		}
		// Only declared limits are injected: web stays without memory,
		// db keeps its pre-existing memory limit.
		require.NotContains(t, doc.Services["web"].Deploy.Resources.Limits, "memory")
		require.Equal(t, "128Mi", doc.Services["db"].Deploy.Resources.Limits["memory"])
	})
}

func TestComposeStepsRendersOnce(t *testing.T) {
	pkg := parsePkg(t, composeYAML)

	t.Run("no template syntax left", func(t *testing.T) {
		_, files, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, composeOpts())
		require.NoError(t, err)
		for _, f := range files {
			require.NotContains(t, f.Content, "{{")
		}
	})

	t.Run("param injection not re-executed", func(t *testing.T) {
		injected := `{{ .Version }} {{ env "HOME" }}`
		_, files, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, BuildOptions{
			Arch: "amd64", Instance: "cache-1",
			Params: map[string]any{"label": injected},
		})
		require.NoError(t, err)
		require.Contains(t, files[1].Content, injected)
		require.NotContains(t, files[1].Content, "label 7.2.5")
	})
}

func TestComposeStepsLayout(t *testing.T) {
	t.Run("scope node ignores instance", func(t *testing.T) {
		nodeManifest := strings.Replace(composeYAML, "scope: instance", "scope: node", 1)
		pkg := parsePkg(t, nodeManifest)
		steps, _, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, BuildOptions{Arch: "amd64", Instance: "ignored"})
		require.NoError(t, err)
		up := stepArgs(t, findStep(t, steps, "compose.up"))
		require.Equal(t, "redis", up["project"])
		require.Equal(t, "/opt/opsx/apps/redis/current/docker-compose.yml", up["file"])
		sw := stepArgs(t, findStep(t, steps, "release.switch"))
		require.Equal(t, "/opt/opsx/apps/redis/releases/7.2.5-1", sw["release"])
		require.Equal(t, "/opt/opsx/apps/redis/current", sw["current"])
	})

	t.Run("empty instance falls back to package name", func(t *testing.T) {
		pkg := parsePkg(t, composeYAML)
		steps, _, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, BuildOptions{Arch: "amd64"})
		require.NoError(t, err)
		up := stepArgs(t, findStep(t, steps, "compose.up"))
		require.Equal(t, "redis", up["project"])
		require.Equal(t, "/opt/opsx/apps/redis/current/docker-compose.yml", up["file"])
	})

	t.Run("absent readiness skips health wait", func(t *testing.T) {
		noHealth := strings.Replace(composeYAML, "health:\n  readiness: { tcp: { addr: \"127.0.0.1:{{ .Params.port }}\" }, period: 5s, failures: 24 }\n", "", 1)
		pkg := parsePkg(t, noHealth)
		steps, _, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, composeOpts())
		require.NoError(t, err)
		require.NotContains(t, stepModules(steps), "health.wait")
		require.Equal(t, "compose.up", steps[len(steps)-1].GetModule())
	})
}

func TestComposeStepsLockRawKey(t *testing.T) {
	pkg := parsePkg(t, composeYAML)
	// Lock keyed by the raw template string instead of the rendered name.
	lock := &pkgformat.Lock{Artifacts: map[string]pkgformat.LockEntry{
		"images/redis-{{ .Version }}-{{ .Arch }}.tar": {SHA256: shaA, Size: 42, Arch: "amd64"},
	}}
	steps, _, err := BuildComposeSteps(pkg, lock, composeTemplates, composeOpts())
	require.NoError(t, err)
	fetch := stepArgs(t, steps[0])
	require.Equal(t, shaA, fetch["sha256"])
	require.Equal(t, float64(42), fetch["size"])
}

func TestComposeStepsErrors(t *testing.T) {
	t.Run("nil package", func(t *testing.T) {
		_, _, err := BuildComposeSteps(nil, nil, nil, BuildOptions{Arch: "amd64"})
		require.Error(t, err)
	})

	t.Run("no compose runtime", func(t *testing.T) {
		pkg := parsePkg(t, dockerYAML)
		_, _, err := BuildComposeSteps(pkg, nil, nil, BuildOptions{Arch: "amd64"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "no compose runtime")
	})

	t.Run("artifact missing from lock", func(t *testing.T) {
		pkg := parsePkg(t, composeYAML)
		_, _, err := BuildComposeSteps(pkg, &pkgformat.Lock{}, composeTemplates, composeOpts())
		require.Error(t, err)
		require.Contains(t, err.Error(), "not found in lock")
	})

	t.Run("missing template", func(t *testing.T) {
		pkg := parsePkg(t, composeYAML)
		_, _, err := BuildComposeSteps(pkg, composeLock(), map[string]string{}, composeOpts())
		require.Error(t, err)
		require.Contains(t, err.Error(), "not provided")
	})

	t.Run("no compose file declared", func(t *testing.T) {
		manifest := strings.Replace(composeYAML,
			"      - template: templates/docker-compose.yml.tmpl\n        dest: docker-compose.yml\n", "", 1)
		pkg := parsePkg(t, manifest)
		_, _, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, composeOpts())
		require.Error(t, err)
		require.Contains(t, err.Error(), "compose file")
	})

	t.Run("ambiguous compose files", func(t *testing.T) {
		manifest := strings.Replace(composeYAML,
			"        dest: docker-compose.yml\n",
			"        dest: docker-compose.yml\n      - template: templates/redis.conf.tmpl\n        dest: compose.yaml\n", 1)
		pkg := parsePkg(t, manifest)
		_, _, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, composeOpts())
		require.Error(t, err)
		require.Contains(t, err.Error(), "compose file")
	})

	t.Run("compose file in shared dir", func(t *testing.T) {
		manifest := strings.Replace(composeYAML, "dest: docker-compose.yml", "dest: shared/docker-compose.yml", 1)
		pkg := parsePkg(t, manifest)
		_, _, err := BuildComposeSteps(pkg, composeLock(), composeTemplates, composeOpts())
		require.Error(t, err)
		require.Contains(t, err.Error(), "shared")
	})

	t.Run("invalid compose yaml with limits", func(t *testing.T) {
		pkg := parsePkg(t, composeYAML)
		templates := map[string]string{
			"templates/docker-compose.yml.tmpl": "services: [unclosed\n",
			"templates/redis.conf.tmpl":         "port 6379\n",
		}
		_, _, err := BuildComposeSteps(pkg, composeLock(), templates, composeOpts())
		require.Error(t, err)
		require.Contains(t, err.Error(), "compose file")
	})

	t.Run("compose file without services", func(t *testing.T) {
		pkg := parsePkg(t, composeYAML)
		templates := map[string]string{
			"templates/docker-compose.yml.tmpl": "version: \"3\"\n",
			"templates/redis.conf.tmpl":         "port 6379\n",
		}
		_, _, err := BuildComposeSteps(pkg, composeLock(), templates, composeOpts())
		require.Error(t, err)
		require.Contains(t, err.Error(), "services")
	})
}
