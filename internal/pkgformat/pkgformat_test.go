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

package pkgformat

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// specDockerEngineYAML is the docker-engine package example from
// docs/specs/03-package-format.md section 17.4, embedded verbatim.
const specDockerEngineYAML = `apiVersion: opsx.suaniao.tech/v1alpha1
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
        dest: shared/daemon.json           # 不写 /etc/docker，留在本地策略允许的目录内
      - template: templates/containerd.service.tmpl
        dest: units/opsx-containerd.service
    unit:
      name: opsx-docker
      exec: "{{ .Instance.Release }}/bin/dockerd --config-file {{ .Instance.Shared }}/daemon.json"

preflight:
  - kernel: ">=4.18"
  - cgroup: v2_or_v1
  - conflicts: [docker-ce, podman-docker]     # 已存在系统包时停止并提示
  - disk_free: { path: "{{ .Params.data_root }}", min: 30Gi }

health:
  readiness: { exec: { command: ["{{ .Instance.Release }}/bin/docker", "info"] }, period: 3s, failures: 20 }

upgrade:
  rollback: switch
`

// Well-known digests: sha256("") and sha256("a").
const (
	shaEmpty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	shaA     = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
)

const specLockYAML = `artifacts:
  docker-29.9.3-amd64.tgz:
    sha256: ` + shaEmpty + `
    size: 78123456
    arch: amd64
  docker-29.9.3-arm64.tgz:
    sha256: ` + shaA + `
    size: 76543210
    arch: arm64
`

func parseSpecPackage(t *testing.T) *Package {
	t.Helper()
	p, err := ParsePackage([]byte(specDockerEngineYAML))
	require.NoError(t, err)
	return p
}

func TestParseSpecExample(t *testing.T) {
	p := parseSpecPackage(t)

	require.Equal(t, "opsx.suaniao.tech/v1alpha1", p.APIVersion)
	require.Equal(t, "Package", p.Kind)
	require.Equal(t, "docker-engine", p.Metadata.Name)
	require.Equal(t, "29.9.3", p.Metadata.Version)
	require.Equal(t, 1, p.Metadata.Revision)
	require.Equal(t, "docker-engine-29.9.3-1", p.ID())
	require.Equal(t, []string{"linux/amd64", "linux/arm64", "linux/loong64"}, p.Platforms)
	require.Equal(t, "node", p.Scope)
	require.Equal(t, StringList{"docker", "container-runtime"}, p.Provides)

	// params/runtimes/preflight/health are kept as raw yaml.Node for later
	// stages (render, deploy); they must survive parsing intact.
	require.Equal(t, yaml.MappingNode, p.Params.Kind)
	var params map[string]any
	require.NoError(t, p.Params.Decode(&params))
	require.Equal(t, "object", params["type"])
	require.Contains(t, p.Runtimes, "systemd")
	require.Equal(t, yaml.MappingNode, p.Runtimes["systemd"].Kind)
	require.Len(t, p.Preflight, 4)
	require.Contains(t, p.Health, "readiness")
	require.Equal(t, "switch", p.Upgrade.Rollback)

	l, err := ParseLock([]byte(specLockYAML))
	require.NoError(t, err)
	require.NoError(t, Validate(p, l))
}

func TestParseToleratesUnknownFields(t *testing.T) {
	// The format will evolve; fields outside the M2 subset must not break
	// parsing (yaml known-field strict mode is deliberately not enabled).
	extra := specDockerEngineYAML + "\njobs: []\nfuture_field: { nested: [1, 2] }\n"
	p, err := ParsePackage([]byte(extra))
	require.NoError(t, err)
	require.Equal(t, "docker-engine", p.Metadata.Name)
	require.NoError(t, Validate(p, nil))
}

func TestParsePackageRejectsInvalidYAML(t *testing.T) {
	_, err := ParsePackage([]byte("apiVersion: [unclosed"))
	require.Error(t, err)
}

func TestValidateRejectsBadAPIVersion(t *testing.T) {
	for _, apiVersion := range []string{
		"",
		"v1alpha1",
		"opsx.suaniao.tech/",
		"/v1alpha1",
		"opsx.suaniao.tech/v1beta1",
		"opsx.suaniao.tech/v1",
		"example.com/v1alpha1",
		"opsx.suaniao.tech/v1alpha1/extra",
	} {
		p := *parseSpecPackage(t)
		p.APIVersion = apiVersion
		require.Error(t, Validate(&p, nil), "apiVersion %q must be rejected", apiVersion)
	}
}

func TestValidateRejectsBadKind(t *testing.T) {
	for _, kind := range []string{"", "Bundle", "package"} {
		p := *parseSpecPackage(t)
		p.Kind = kind
		require.Error(t, Validate(&p, nil), "kind %q must be rejected", kind)
	}
}

func TestValidateRejectsBadMetadata(t *testing.T) {
	cases := []struct {
		name string
		mut  func(p *Package)
	}{
		{"empty name", func(p *Package) { p.Metadata.Name = "" }},
		{"empty version", func(p *Package) { p.Metadata.Version = "" }},
		{"zero revision", func(p *Package) { p.Metadata.Revision = 0 }},
		{"negative revision", func(p *Package) { p.Metadata.Revision = -1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := parseSpecPackage(t)
			tc.mut(p)
			require.Error(t, Validate(p, nil))
		})
	}
}

func TestValidatePlatforms(t *testing.T) {
	for _, platforms := range [][]string{
		nil,
		{},
		{"linux"},
		{""},
		{"/amd64"},
		{"linux/"},
		{"linux/amd64/extra"},
		{"linux/amd64", "bad"},
	} {
		p := *parseSpecPackage(t)
		p.Platforms = platforms
		require.Error(t, Validate(&p, nil), "platforms %v must be rejected", platforms)
	}
}

func TestValidateScope(t *testing.T) {
	for _, scope := range []string{"", "instance", "node"} {
		p := *parseSpecPackage(t)
		p.Scope = scope
		require.NoError(t, Validate(&p, nil), "scope %q must be accepted", scope)
	}
	p := *parseSpecPackage(t)
	p.Scope = "cluster"
	require.Error(t, Validate(&p, nil))
}

func TestValidateRequiresRuntimeAndReadiness(t *testing.T) {
	p := parseSpecPackage(t)
	p.Runtimes = nil
	err := Validate(p, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "runtime")

	p = parseSpecPackage(t)
	p.Runtimes = map[string]yaml.Node{}
	require.Error(t, Validate(p, nil))

	p = parseSpecPackage(t)
	delete(p.Health, "readiness")
	err = Validate(p, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "readiness")

	p = parseSpecPackage(t)
	p.Health = nil
	require.Error(t, Validate(p, nil))
}

func TestValidateRollback(t *testing.T) {
	for _, rollback := range []string{"", "switch", "restore_required", "none"} {
		p := *parseSpecPackage(t)
		p.Upgrade.Rollback = rollback
		require.NoError(t, Validate(&p, nil), "rollback %q must be accepted", rollback)
	}
	p := *parseSpecPackage(t)
	p.Upgrade.Rollback = "auto"
	require.Error(t, Validate(&p, nil))
}

func TestLockParse(t *testing.T) {
	l, err := ParseLock([]byte(specLockYAML))
	require.NoError(t, err)
	require.Len(t, l.Artifacts, 2)

	amd64 := l.Artifacts["docker-29.9.3-amd64.tgz"]
	require.Equal(t, shaEmpty, amd64.SHA256)
	require.Equal(t, int64(78123456), amd64.Size)
	require.Equal(t, "amd64", amd64.Arch)

	arm64 := l.Artifacts["docker-29.9.3-arm64.tgz"]
	require.Equal(t, shaA, arm64.SHA256)
	require.Equal(t, int64(76543210), arm64.Size)
	require.Equal(t, "arm64", arm64.Arch)

	p := parseSpecPackage(t)
	require.NoError(t, Validate(p, l))
}

func TestLockParseRejectsInvalidYAML(t *testing.T) {
	_, err := ParseLock([]byte("artifacts: [unclosed"))
	require.Error(t, err)
}

func TestValidateLockEntries(t *testing.T) {
	p := parseSpecPackage(t)
	cases := []struct {
		name  string
		entry LockEntry
	}{
		{"short sha", LockEntry{SHA256: shaEmpty[:63], Size: 1}},
		{"long sha", LockEntry{SHA256: shaEmpty + "0", Size: 1}},
		{"non-hex sha", LockEntry{SHA256: strings.Repeat("z", 64), Size: 1}},
		{"uppercase sha", LockEntry{SHA256: strings.ToUpper(shaEmpty), Size: 1}},
		{"empty sha", LockEntry{SHA256: "", Size: 1}},
		{"zero size", LockEntry{SHA256: shaEmpty, Size: 0}},
		{"negative size", LockEntry{SHA256: shaEmpty, Size: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := &Lock{Artifacts: map[string]LockEntry{"artifact.tgz": tc.entry}}
			require.Error(t, Validate(p, l))
		})
	}

	// A nil lock and an empty lock carry no entries to check.
	require.NoError(t, Validate(p, nil))
	require.NoError(t, Validate(p, &Lock{}))
}
