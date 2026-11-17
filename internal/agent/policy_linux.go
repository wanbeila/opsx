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

//go:build linux

package agent

import (
	"fmt"
	"os"
)

// checkPolicyPerm refuses a policy file with any group/other permission
// bit: the policy decides what the agent may execute, so it must not be
// readable or writable by anyone but its owner.
func checkPolicyPerm(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("agent: stat policy: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("agent: policy %s permissions %04o are too loose: group/other bits must be cleared (use 0600)",
			path, perm)
	}
	return nil
}
