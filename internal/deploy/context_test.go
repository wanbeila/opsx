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

	"github.com/suaniao-tech/opsx/internal/render"
)

// renderedFileContent returns the content of the rendered file whose path
// ends with suffix, or "" when absent.
func renderedFileContent(files []RenderedFile, suffix string) string {
	for _, f := range files {
		if strings.HasSuffix(f.Path, suffix) {
			return f.Content
		}
	}
	return ""
}

func TestBuildSystemdStepsContextOverride(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)

	// A fully resolved context: a custom param value and an amd64 arch.
	// opts.Arch/opts.Params deliberately disagree; Context must win. The
	// artifact src renders {{ .Arch }} → amd64, which is the only arch in
	// dockerLock(), so a leaked opts.Arch (arm64) would fail the build.
	ctx := render.NewValidateContext(pkg, "amd64")
	ctx.Params["data_root"] = "/custom/docker"
	opts := BuildOptions{
		Arch:     "arm64",
		Instance: "docker-engine",
		Params:   map[string]any{"data_root": "/ignored"},
		Context:  &ctx,
	}
	_, files, err := BuildSystemdSteps(pkg, dockerLock(), dockerTemplates, opts)
	require.NoError(t, err, "Context.Arch must drive artifact rendering, not opts.Arch")
	daemon := renderedFileContent(files, "shared/daemon.json")
	require.Contains(t, daemon, "/custom/docker")
	require.NotContains(t, daemon, "/ignored", "opts.Params must be ignored when Context is set")
}

func TestBuildSystemdStepsNilContextUnchanged(t *testing.T) {
	pkg := parsePkg(t, dockerYAML)
	opts := BuildOptions{Arch: "amd64", Params: map[string]any{"data_root": "/legacy/docker"}}
	_, files, err := BuildSystemdSteps(pkg, dockerLock(), dockerTemplates, opts)
	require.NoError(t, err)
	require.Contains(t, renderedFileContent(files, "shared/daemon.json"), "/legacy/docker")
}

func TestBuildComposeStepsContextOverride(t *testing.T) {
	manifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: webapp, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
params:
  type: object
  properties:
    db_host: { type: string, default: placeholder }
runtimes:
  compose:
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
`
	pkg := parsePkg(t, manifest)
	templates := map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  web:\n    image: web:1\n    environment:\n      DB_HOST: {{ .Params.db_host }}\n",
	}

	ctx := render.NewValidateContext(pkg, "amd64")
	ctx.Params["db_host"] = "10.9.8.7"
	opts := BuildOptions{Arch: "amd64", Instance: "web-1", Params: map[string]any{"db_host": "ignored"}, Context: &ctx}
	_, files, err := BuildComposeSteps(pkg, nil, templates, opts)
	require.NoError(t, err)
	compose := renderedFileContent(files, "docker-compose.yml")
	require.Contains(t, compose, "10.9.8.7")
	require.NotContains(t, compose, "ignored")

	// nil Context keeps the legacy opts.Params behavior.
	_, files, err = BuildComposeSteps(pkg, nil, templates, BuildOptions{Arch: "amd64", Instance: "web-1", Params: map[string]any{"db_host": "legacy-host"}})
	require.NoError(t, err)
	require.Contains(t, renderedFileContent(files, "docker-compose.yml"), "legacy-host")
}
