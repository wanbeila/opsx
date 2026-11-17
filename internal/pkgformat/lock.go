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
	"fmt"

	"go.yaml.in/yaml/v3"
)

// Lock is the artifacts.lock manifest: every artifact the package needs,
// keyed by its relative file name inside the package (or bundle).
type Lock struct {
	Artifacts map[string]LockEntry `yaml:"artifacts"`
}

// LockEntry records one artifact's content hash, byte size and target
// architecture. The SHA-256 is the artifact's identity in the store.
type LockEntry struct {
	SHA256 string `yaml:"sha256"`
	Size   int64  `yaml:"size"`
	Arch   string `yaml:"arch"`
}

// ParseLock decodes an artifacts.lock manifest. Entry integrity (hash
// format, positive size) is checked separately by Validate.
func ParseLock(b []byte) (*Lock, error) {
	var l Lock
	if err := yaml.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("pkgformat: parse artifacts.lock: %w", err)
	}
	return &l, nil
}
