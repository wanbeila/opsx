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
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// GatewayRoute is one route a package contributes to the site gateway
// (spec 03 section 12). Port is a template string rendered at deploy time,
// for example "{{ .Params.http_port }}"; Snippet optionally names a
// location fragment template for routes needing special configuration.
// Unmodeled route fields (static, spa_fallback, cache, ...) are ignored on
// parse so the format can evolve.
type GatewayRoute struct {
	Path    string `yaml:"path"`
	Port    string `yaml:"port"`
	Snippet string `yaml:"snippet"`
}

// GatewaySpec is the gateway block of a package.yaml manifest: the routes
// the package asks the site gateway to serve.
type GatewaySpec struct {
	Routes []GatewayRoute `yaml:"routes"`
}

// GatewayRouteManifest is a customer-defined route registered with the
// platform (kind: GatewayRoute, spec 03 section 12, D-32). It takes part
// in the same conflict check as package-declared routes; fragments written
// into the gateway directory by hand are caught by drift detection instead.
type GatewayRouteManifest struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Host     string `yaml:"host"` // empty means the default (same-machine) gateway host
	Path     string `yaml:"path"`
	Port     int    `yaml:"port"`
	Upstream string `yaml:"upstream"`
}

// ParseGatewayRoute decodes and structurally validates a GatewayRoute
// manifest: metadata.name and path are required and port must be in
// 1-65535. Host and upstream are optional.
func ParseGatewayRoute(b []byte) (*GatewayRouteManifest, error) {
	gr := GatewayRouteManifest{}
	if err := yaml.Unmarshal(b, &gr); err != nil {
		return nil, fmt.Errorf("pkgformat: parse gateway route: %w", err)
	}
	group, version, ok := strings.Cut(gr.APIVersion, "/")
	if !ok || group != APIGroup {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: group must be %s", gr.APIVersion, APIGroup)
	}
	if version != APIVersion {
		return nil, fmt.Errorf("pkgformat: apiVersion %q: version must be %s", gr.APIVersion, APIVersion)
	}
	if gr.Kind != "GatewayRoute" {
		return nil, fmt.Errorf("pkgformat: kind must be GatewayRoute, got %q", gr.Kind)
	}
	if gr.Metadata.Name == "" {
		return nil, errors.New("pkgformat: metadata.name is required")
	}
	if gr.Path == "" {
		return nil, errors.New("pkgformat: path is required")
	}
	if gr.Port < 1 || gr.Port > 65535 {
		return nil, fmt.Errorf("pkgformat: port must be between 1 and 65535, got %d", gr.Port)
	}
	return &gr, nil
}

// RouteEntry is one registered route participating in conflict checks.
// An empty Host means the default gateway host; Source identifies the
// contributing component or custom route name.
type RouteEntry struct {
	Host   string
	Path   string
	Source string
}

// RouteConflict reports two routes that overlap on the same host (D-32).
// Nested=false means identical paths after normalization and blocks
// deployment; Nested=true means one path is a prefix of the other, which
// only warns and needs operator confirmation. A and B hold the conflicting
// sources in lexicographic order.
type RouteConflict struct {
	A      string
	B      string
	Nested bool
}

// normalizeRoutePath strips trailing slashes so "/system-api" and
// "/system-api/" compare equal. The root path stays "/".
func normalizeRoutePath(path string) string {
	path = strings.TrimRight(path, "/")
	if path == "" {
		return "/"
	}
	return path
}

// CheckRouteConflicts compares routes pairwise within each host (empty
// host = default). After trailing-slash normalization, identical paths
// conflict (Nested=false) and prefix nesting warns (Nested=true); all
// other combinations pass. Prefix matching follows nginx location
// semantics, so "/system" also shadows "/system-api". The root path "/"
// is a static fallback that shadows everything by design, so nesting
// against it never warns (two roots still conflict as identical).
// Results are sorted by source pair, independent of input order.
func CheckRouteConflicts(entries []RouteEntry) []RouteConflict {
	sorted := make([]RouteEntry, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Host != sorted[j].Host {
			return sorted[i].Host < sorted[j].Host
		}
		if sorted[i].Path != sorted[j].Path {
			return sorted[i].Path < sorted[j].Path
		}
		return sorted[i].Source < sorted[j].Source
	})

	var conflicts []RouteConflict
	for i := range sorted {
		for j := i + 1; j < len(sorted); j++ {
			a, b := sorted[i], sorted[j]
			if a.Host != b.Host {
				continue
			}
			pa, pb := normalizeRoutePath(a.Path), normalizeRoutePath(b.Path)
			var nested bool
			switch {
			case pa == pb:
				nested = false
			case strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa):
				if pa == "/" || pb == "/" {
					continue
				}
				nested = true
			default:
				continue
			}
			srcA, srcB := a.Source, b.Source
			if srcB < srcA {
				srcA, srcB = srcB, srcA
			}
			conflicts = append(conflicts, RouteConflict{A: srcA, B: srcB, Nested: nested})
		}
	}
	sort.Slice(conflicts, func(i, j int) bool {
		if conflicts[i].A != conflicts[j].A {
			return conflicts[i].A < conflicts[j].A
		}
		if conflicts[i].B != conflicts[j].B {
			return conflicts[i].B < conflicts[j].B
		}
		return !conflicts[i].Nested && conflicts[j].Nested
	})
	return conflicts
}
