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

package probe

import "context"

// Non-Linux stubs: system probes pass with a skip notice (the hooks
// return errUnsupportedPlatform, which the probe handlers translate to
// ok=true), and package checks report nothing installed. port_free,
// http and clock still run for real on every platform.
func init() {
	statfsFn = func(string) (uint64, error) { return 0, errUnsupportedPlatform }
	unameFn = func() (string, error) { return "", errUnsupportedPlatform }
	cgroupExistsFn = func(string) (bool, error) { return false, errUnsupportedPlatform }
	packageInstalledFn = func(string) (bool, error) { return false, nil }
	dockerReadyFn = func(context.Context) (string, string, error) { return "", "", errUnsupportedPlatform }
}
