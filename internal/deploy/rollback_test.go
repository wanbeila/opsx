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
)

const (
	dockerPrevious  = "/opt/opsx/apps/docker-engine/releases/29.9.2-1"
	composePrevious = composeBase + "/releases/7.2.4-1"
)

func TestBuildRollbackSteps(t *testing.T) {
	t.Run("systemd sequence", func(t *testing.T) {
		pkg := parsePkg(t, dockerYAML)
		steps, err := BuildRollbackSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.NoError(t, err)

		// switch → restart → health; no artifact or file steps.
		require.Equal(t, []string{"release.switch", "systemd.restart", "health.wait"}, stepModules(steps))
		requireKeys(t, steps)

		sw := stepArgs(t, steps[0])
		require.Equal(t, dockerPrevious, sw["release"])
		require.Equal(t, dockerCurrent, sw["current"])

		// unit.name from the manifest, same rule as BuildSystemdSteps.
		restart := stepArgs(t, steps[1])
		require.Equal(t, "opsx-docker.service", restart["unit"])

		// readiness rendered through Current, same as a fresh deploy.
		health := stepArgs(t, steps[2])
		require.Equal(t, "exec", health["type"])
		require.Equal(t, []any{dockerCurrent + "/bin/docker", "info"}, health["command"])
		require.Equal(t, "3s", health["period"])
		require.Equal(t, float64(20), health["failures"])

		// Deterministic: a second build yields identical steps.
		steps2, err := BuildRollbackSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.NoError(t, err)
		require.Equal(t, steps, steps2)
	})

	t.Run("systemd default unit name", func(t *testing.T) {
		manifest := strings.Replace(dockerYAML, "      name: opsx-docker\n", "", 1)
		pkg := parsePkg(t, manifest)
		steps, err := BuildRollbackSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.NoError(t, err)
		require.Equal(t, "opsx-docker-engine.service", stepArgs(t, findStep(t, steps, "systemd.restart"))["unit"])
	})

	t.Run("compose sequence", func(t *testing.T) {
		pkg := parsePkg(t, composeYAML)
		steps, err := BuildRollbackSteps(pkg, composeLock(), composeTemplates, composeOpts(), composePrevious)
		require.NoError(t, err)

		require.Equal(t, []string{"release.switch", "compose.up", "health.wait"}, stepModules(steps))
		requireKeys(t, steps)

		sw := stepArgs(t, steps[0])
		require.Equal(t, composePrevious, sw["release"])
		require.Equal(t, composeCurrent, sw["current"])

		// project = instance name, file through Current, dest convention
		// identical to BuildComposeSteps.
		up := stepArgs(t, steps[1])
		require.Equal(t, "cache-1", up["project"])
		require.Equal(t, composeCurrent+"/docker-compose.yml", up["file"])

		health := stepArgs(t, steps[2])
		require.Equal(t, "tcp", health["type"])
		require.Equal(t, "127.0.0.1:6379", health["addr"])
	})

	t.Run("compose alternate file name", func(t *testing.T) {
		manifest := strings.Replace(composeYAML, "dest: docker-compose.yml", "dest: compose.yaml", 1)
		pkg := parsePkg(t, manifest)
		steps, err := BuildRollbackSteps(pkg, composeLock(), composeTemplates, composeOpts(), composePrevious)
		require.NoError(t, err)
		require.Equal(t, composeCurrent+"/compose.yaml", stepArgs(t, findStep(t, steps, "compose.up"))["file"])
	})

	t.Run("absent readiness skips health wait", func(t *testing.T) {
		noHealth := strings.Replace(composeYAML, "health:\n  readiness: { tcp: { addr: \"127.0.0.1:{{ .Params.port }}\" }, period: 5s, failures: 24 }\n", "", 1)
		pkg := parsePkg(t, noHealth)
		steps, err := BuildRollbackSteps(pkg, composeLock(), composeTemplates, composeOpts(), composePrevious)
		require.NoError(t, err)
		require.Equal(t, []string{"release.switch", "compose.up"}, stepModules(steps))
	})

	t.Run("systemd runtime wins when both declared", func(t *testing.T) {
		manifest := strings.Replace(dockerYAML, "resources:\n", `  compose:
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
resources:
`, 1)
		pkg := parsePkg(t, manifest)
		templates := map[string]string{
			"templates/daemon.json.tmpl":        dockerTemplates["templates/daemon.json.tmpl"],
			"templates/containerd.service.tmpl": dockerTemplates["templates/containerd.service.tmpl"],
			"templates/docker-compose.yml.tmpl": "services:\n  docker:\n    image: docker:29\n",
		}
		steps, err := BuildRollbackSteps(pkg, dockerLock(), templates, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.NoError(t, err)
		require.Equal(t, []string{"release.switch", "systemd.restart", "health.wait"}, stepModules(steps))
	})
}

func TestBuildRollbackStepsErrors(t *testing.T) {
	t.Run("nil package", func(t *testing.T) {
		_, err := BuildRollbackSteps(nil, nil, nil, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.Error(t, err)
	})

	t.Run("empty previous release", func(t *testing.T) {
		pkg := parsePkg(t, dockerYAML)
		_, err := BuildRollbackSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"}, "")
		require.Error(t, err)
		require.Contains(t, err.Error(), "previous release")
	})

	t.Run("no supported runtime", func(t *testing.T) {
		const manifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
runtimes:
  static: {}
`
		pkg := parsePkg(t, manifest)
		_, err := BuildRollbackSteps(pkg, nil, nil, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.Error(t, err)
		require.Contains(t, err.Error(), "runtime")
	})

	t.Run("invalid unit name", func(t *testing.T) {
		manifest := strings.Replace(dockerYAML, "name: opsx-docker", "name: docker", 1)
		pkg := parsePkg(t, manifest)
		_, err := BuildRollbackSteps(pkg, dockerLock(), dockerTemplates, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.Error(t, err)
		require.Contains(t, err.Error(), "opsx-")
	})

	t.Run("compose without compose file", func(t *testing.T) {
		manifest := strings.Replace(composeYAML,
			"      - template: templates/docker-compose.yml.tmpl\n        dest: docker-compose.yml\n", "", 1)
		pkg := parsePkg(t, manifest)
		_, err := BuildRollbackSteps(pkg, composeLock(), composeTemplates, composeOpts(), composePrevious)
		require.Error(t, err)
		require.Contains(t, err.Error(), "compose file")
	})

	t.Run("compose file in shared dir", func(t *testing.T) {
		manifest := strings.Replace(composeYAML, "dest: docker-compose.yml", "dest: shared/docker-compose.yml", 1)
		pkg := parsePkg(t, manifest)
		_, err := BuildRollbackSteps(pkg, composeLock(), composeTemplates, composeOpts(), composePrevious)
		require.Error(t, err)
		require.Contains(t, err.Error(), "shared")
	})

	t.Run("broken template rejected", func(t *testing.T) {
		pkg := parsePkg(t, dockerYAML)
		templates := map[string]string{"templates/daemon.json.tmpl": "{{ .Missing }"}
		_, err := BuildRollbackSteps(pkg, dockerLock(), templates, BuildOptions{Arch: "amd64"}, dockerPrevious)
		require.Error(t, err)
	})
}
