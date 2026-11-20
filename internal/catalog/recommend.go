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

// Package catalog recommends a runtime for an imported package.
package catalog

// Recommend picks a runtime for name on arch. postgres, redis and nginx
// with both systemd and compose use systemd on loong64 and compose
// otherwise. Any other name prefers compose when it is present, then
// systemd. A single runtime is returned as-is. No runtimes yields false.
func Recommend(name, arch string, runtimes []string) (string, bool) {
	if len(runtimes) == 0 {
		return "", false
	}
	has := map[string]bool{}
	for _, r := range runtimes {
		has[r] = true
	}
	if knownMiddleware(name) && has["systemd"] && has["compose"] {
		if arch == "loong64" {
			return "systemd", true
		}
		return "compose", true
	}
	if len(runtimes) == 1 {
		return runtimes[0], true
	}
	if has["compose"] {
		return "compose", true
	}
	if has["systemd"] {
		return "systemd", true
	}
	return runtimes[0], true
}

func knownMiddleware(name string) bool {
	switch name {
	case "postgres", "redis", "nginx":
		return true
	default:
		return false
	}
}
