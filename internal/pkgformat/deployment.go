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
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Deployment is a deployment instance manifest (kind: Deployment, spec 03
// section 19): one package version deployed to a node group or node list
// with a runtime, dependency bindings, parameter values and a batched
// rollout policy. Unmodeled fields are ignored on parse.
type Deployment struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Package struct {
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
	} `yaml:"package"`
	Runtime string `yaml:"runtime"` // systemd or compose
	Targets struct {
		Group string   `yaml:"group"`
		Nodes []string `yaml:"nodes"`
	} `yaml:"targets"`
	Replicas int               `yaml:"replicas"`
	Bind     map[string]string `yaml:"bind"`
	Values   map[string]any    `yaml:"values"`
	Rollout  struct {
		Batch       int `yaml:"batch"`
		MaxFailures int `yaml:"max_failures"`
	} `yaml:"rollout"`
}

// ParseDeployment decodes and structurally validates a Deployment manifest.
// rollout.batch defaults to 1 and rollout.max_failures to 0 when omitted;
// unknown fields are tolerated so the format can evolve.
func ParseDeployment(b []byte) (*Deployment, error) {
	d := Deployment{}
	d.Rollout.Batch = 1 // default; overridden when rollout.batch is present
	if err := yaml.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("pkgformat: parse deployment: %w", err)
	}
	group, version, ok := strings.Cut(d.APIVersion, "/")
	if !ok || group != APIGroup {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: group must be %s", d.APIVersion, APIGroup)
	}
	if version != APIVersion {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: version must be %s", d.APIVersion, APIVersion)
	}
	if d.Kind != "Deployment" {
		return nil, fmt.Errorf("pkgformat: kind must be Deployment, got %q", d.Kind)
	}
	if d.Metadata.Name == "" {
		return nil, errors.New("pkgformat: metadata.name is required")
	}
	if d.Package.Name == "" {
		return nil, errors.New("pkgformat: package.name is required")
	}
	if d.Package.Version == "" {
		return nil, errors.New("pkgformat: package.version is required")
	}
	switch d.Runtime {
	case "systemd", "compose":
	default:
		return nil, fmt.Errorf("pkgformat: runtime must be systemd or compose, got %q", d.Runtime)
	}
	if d.Targets.Group == "" && len(d.Targets.Nodes) == 0 {
		return nil, errors.New("pkgformat: targets must declare group or nodes")
	}
	if d.Replicas < 0 {
		return nil, fmt.Errorf("pkgformat: replicas must be >= 0, got %d", d.Replicas)
	}
	if d.Rollout.Batch < 1 {
		return nil, fmt.Errorf("pkgformat: rollout.batch must be >= 1, got %d", d.Rollout.Batch)
	}
	if d.Rollout.MaxFailures < 0 {
		return nil, fmt.Errorf("pkgformat: rollout.max_failures must be >= 0, got %d", d.Rollout.MaxFailures)
	}
	return &d, nil
}
