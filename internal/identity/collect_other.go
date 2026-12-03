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

//go:build !linux

package identity

import "os"

// Collect gathers machine identity features on non-Linux platforms.
// Only the hostname is populated; this stub exists so the agent can run
// in development environments (Windows, macOS) for debugging.
func Collect() (Features, error) {
	var f Features
	if h, err := os.Hostname(); err == nil {
		f.Hostname = h
	}
	f.IPs = collectIPs()
	return f, nil
}
