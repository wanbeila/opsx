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

	"go.yaml.in/yaml/v3"
)

// AppFileRoots reads the fixed pair of logical names understood by the
// built-in Nginx file hooks. A declaration alone never grants execution.
func AppFileRoots(hooks map[string]yaml.Node) ([]string, error) {
	node := hooks["backup"]
	if node.Kind != yaml.MappingNode {
		return nil, nil
	}
	invalid := errors.New("pkgformat: hooks.backup.roots must contain site_config and site_html exactly once")
	var names []string
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value != "roots" {
			continue
		}
		roots := node.Content[i+1]
		if names != nil || roots.Kind != yaml.SequenceNode || len(roots.Content) != 2 {
			return nil, invalid
		}
		for _, root := range roots.Content {
			if root.Kind != yaml.ScalarNode || root.ShortTag() != "!!str" || (root.Value != "site_config" && root.Value != "site_html") || (len(names) > 0 && root.Value == names[0]) {
				return nil, invalid
			}
			names = append(names, root.Value)
		}
	}
	return names, nil
}
