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

	"go.yaml.in/yaml/v3"
)

// FileSpec is one rendered configuration file of a runtime declaration:
// Template is the package-relative template path, Dest the package-relative
// destination (shared/ prefix → the instance shared directory). It is
// isomorphic to the systemd files entry of spec 03 section 7.1; the deploy
// package keeps a private copy for its systemd builder, and pkgformat must
// not import deploy (deploy imports pkgformat).
type FileSpec struct {
	Template string `yaml:"template"`
	Dest     string `yaml:"dest"`
}

// ComposeImage is one container image imported from a package artifact
// (spec 03 section 7.2). Ref and Artifact may contain template syntax;
// rendering happens in internal/deploy, not here.
type ComposeImage struct {
	Ref      string `yaml:"ref"`
	Artifact string `yaml:"artifact"`
}

// ComposeRuntime is the decoded runtimes.compose declaration (spec 03
// section 7.2). Images are imported with docker load from artifacts —
// deployments never docker pull — and Files are rendered into the release
// directory (the compose file among them).
type ComposeRuntime struct {
	Images []ComposeImage `yaml:"images"`
	Files  []FileSpec     `yaml:"files"`
}

// ParseCompose decodes a runtimes.compose node, typically
// pkg.Runtimes["compose"]. Only the YAML shape is checked here; template
// rendering and step construction belong to internal/deploy.
func ParseCompose(node yaml.Node) (*ComposeRuntime, error) {
	if node.Kind == 0 {
		return nil, errors.New("pkgformat: runtimes.compose is empty")
	}
	var rt ComposeRuntime
	if err := node.Decode(&rt); err != nil {
		return nil, fmt.Errorf("pkgformat: parse runtimes.compose: %w", err)
	}
	return &rt, nil
}
