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

// Package approval names the high-risk operations that need a second
// person, and binds a request body to an approval without storing the
// body itself.
package approval

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// defaultOperations is the set used when the approval_operations setting
// row is missing. An empty stored value means nothing needs approval.
var defaultOperations = []string{
	"deployment.delete",
	"site_secret.rotate",
	"site_secret.clear_previous",
	"package.script",
	"backup.restore",
	"instance.restore",
	"terminal.open",
	"command.exec",
	"vendor.assist",
}

// actions maps an operation name to the authz action the approver must hold.
var actions = map[string]string{
	"deployment.delete":          "deployment.delete",
	"site_secret.rotate":         "secret.use",
	"site_secret.clear_previous": "secret.use",
	"package.script":             "deployment.apply",
	"backup.restore":             "user.manage",
	"instance.restore":           "deployment.apply",
	"terminal.open":              "terminal.open",
	"command.exec":               "node.exec",
	"vendor.assist":              "user.manage",
}

// DefaultOperations returns a copy of the default operation list, in the
// fixed order callers show in the policy API.
func DefaultOperations() []string {
	out := make([]string, len(defaultOperations))
	copy(out, defaultOperations)
	return out
}

// ActionFor returns the authz action that may approve operation.
func ActionFor(operation string) (string, bool) {
	action, ok := actions[operation]
	return action, ok
}

// ParseOperations splits a comma-separated policy value. An empty value
// means no operation needs approval. An unknown name is an error.
func ParseOperations(value string) ([]string, error) {
	if strings.TrimSpace(value) == "" {
		return []string{}, nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if _, ok := actions[name]; !ok {
			return nil, fmt.Errorf("unknown operation: %s", name)
		}
		out = append(out, name)
	}
	return out, nil
}

// BindPayload names a request without storing its body. The result is
// "<kind>:<name>|sha256:<hex>" of the compacted JSON body.
func BindPayload(kind, name string, body []byte) (string, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, body); err != nil {
		return "", fmt.Errorf("approval: compact payload: %w", err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return fmt.Sprintf("%s:%s|sha256:%x", kind, name, sum), nil
}
