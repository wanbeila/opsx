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
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// configGroupName matches ConfigGroup names: letters, digits and underscores
// only, so templates can access them as {{ .Config.<name>.<key> }} (spec 03
// section 8).
var configGroupName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// ConfigGroup is a shared configuration manifest (kind: ConfigGroup, spec 03
// section 8): site administrators maintain it once and packages reference it
// via uses. Schema is kept as a raw yaml.Node for the JSON Schema subset
// validator; unmodeled fields are ignored on parse.
type ConfigGroup struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Schema yaml.Node      `yaml:"schema"`
	Values map[string]any `yaml:"values"`
}

// ParseConfigGroup decodes and structurally validates a ConfigGroup manifest.
func ParseConfigGroup(b []byte) (*ConfigGroup, error) {
	cg := ConfigGroup{}
	if err := yaml.Unmarshal(b, &cg); err != nil {
		return nil, fmt.Errorf("pkgformat: parse config group: %w", err)
	}
	group, version, ok := strings.Cut(cg.APIVersion, "/")
	if !ok || group != APIGroup {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: group must be %s", cg.APIVersion, APIGroup)
	}
	if version != APIVersion {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: version must be %s", cg.APIVersion, APIVersion)
	}
	if cg.Kind != "ConfigGroup" {
		return nil, fmt.Errorf("pkgformat: kind must be ConfigGroup, got %q", cg.Kind)
	}
	if cg.Metadata.Name == "" {
		return nil, errors.New("pkgformat: metadata.name is required")
	}
	if !configGroupName.MatchString(cg.Metadata.Name) {
		return nil, fmt.Errorf("pkgformat: metadata.name %q: only letters, digits and underscores are allowed", cg.Metadata.Name)
	}
	return &cg, nil
}

// ExternalOutput is one output of an external service: either a literal
// scalar value or a reference to a stored secret ({secretRef: <name>}).
type ExternalOutput struct {
	Literal   any
	SecretRef string
}

// UnmarshalYAML distinguishes {secretRef: x} mappings from scalar literals.
func (o *ExternalOutput) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.MappingNode {
		var ref struct {
			SecretRef string `yaml:"secretRef"`
		}
		if err := n.Decode(&ref); err != nil {
			return err
		}
		if ref.SecretRef == "" {
			return errors.New("pkgformat: external output mapping must declare secretRef")
		}
		o.SecretRef = ref.SecretRef
		return nil
	}
	return n.Decode(&o.Literal)
}

// ExternalService is an external service manifest (kind: ExternalService,
// spec 03 section 9.3): a service the platform can bind and health-check but
// never installs, upgrades or backs up. Health is optional at the parse
// layer; registration validation rejects services without a usable probe.
type ExternalService struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Provides string                    `yaml:"provides"`
	Version  string                    `yaml:"version"`
	Outputs  map[string]ExternalOutput `yaml:"outputs"`
	Health   struct {
		TCP *struct {
			Host string `yaml:"host"`
			Port int    `yaml:"port"`
		} `yaml:"tcp"`
		HTTP *struct {
			URL string `yaml:"url"`
		} `yaml:"http"`
	} `yaml:"health"`
}

// ParseExternalService decodes and structurally validates an ExternalService
// manifest: provides is required and outputs must include host.
func ParseExternalService(b []byte) (*ExternalService, error) {
	es := ExternalService{}
	if err := yaml.Unmarshal(b, &es); err != nil {
		return nil, fmt.Errorf("pkgformat: parse external service: %w", err)
	}
	group, version, ok := strings.Cut(es.APIVersion, "/")
	if !ok || group != APIGroup {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: group must be %s", es.APIVersion, APIGroup)
	}
	if version != APIVersion {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: version must be %s", es.APIVersion, APIVersion)
	}
	if es.Kind != "ExternalService" {
		return nil, fmt.Errorf("pkgformat: kind must be ExternalService, got %q", es.Kind)
	}
	if es.Metadata.Name == "" {
		return nil, errors.New("pkgformat: metadata.name is required")
	}
	if es.Provides == "" {
		return nil, errors.New("pkgformat: provides is required")
	}
	if _, ok := es.Outputs["host"]; !ok {
		return nil, errors.New("pkgformat: outputs must include host")
	}
	if tcp := es.Health.TCP; tcp != nil {
		if tcp.Host == "" {
			return nil, errors.New("pkgformat: health.tcp.host is required")
		}
		if tcp.Port < 1 || tcp.Port > 65535 {
			return nil, fmt.Errorf("pkgformat: health.tcp.port must be between 1 and 65535, got %d", tcp.Port)
		}
	}
	if http := es.Health.HTTP; http != nil && http.URL == "" {
		return nil, errors.New("pkgformat: health.http.url is required")
	}
	return &es, nil
}
