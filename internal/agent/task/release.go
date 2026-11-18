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

package task

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// switchFn atomically points the current symlink at release: it
// creates a temporary symlink next to current and renames it over
// current, so readers never observe a missing or half-written link
// (rename over a symlink is atomic on Linux). It is a package variable
// so tests can mock it.
var switchFn = func(release, current string) error {
	tmp := current + ".tmp"
	// A leftover tmp link from a crashed previous run must not block
	// the switch: os.Symlink fails when the path already exists.
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale %s: %w", tmp, err)
	}
	if err := os.Symlink(release, tmp); err != nil {
		return fmt.Errorf("symlink %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, current); err != nil {
		os.Remove(tmp) // best effort: never leave a dangling tmp link
		return fmt.Errorf("rename %s over %s: %w", tmp, current, err)
	}
	return nil
}

type releaseSwitch struct{}

// NewReleaseSwitch returns the release.switch module. Args:
// {"release","current"}: release must be an existing release directory
// (path policy is enforced by Registry.CheckPolicy), current is the
// instance symlink path (Base/current). The switch is atomic: a
// temporary symlink current.tmp → release is renamed over current.
// Result: {"current","release"}. On non-Linux platforms Execute
// returns ErrUnsupportedPlatform.
func NewReleaseSwitch() Module { return releaseSwitch{} }

func (releaseSwitch) Name() string { return "release.switch" }

func (releaseSwitch) DefaultTimeout() time.Duration { return 30 * time.Second }

func (releaseSwitch) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Release string `json:"release"`
		Current string `json:"current"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("release.switch: parse args: %w", err)
	}
	if a.Release == "" || a.Current == "" {
		return nil, fmt.Errorf("release.switch: release and current are required")
	}
	info, err := os.Stat(a.Release)
	if err != nil {
		return nil, fmt.Errorf("release.switch: stat release: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("release.switch: release %q is not a directory", a.Release)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := switchFn(a.Release, a.Current); err != nil {
		return nil, fmt.Errorf("release.switch: %w", err)
	}
	if emit != nil {
		emit("current -> " + a.Release)
	}
	return json.Marshal(struct {
		Current string `json:"current"`
		Release string `json:"release"`
	}{Current: a.Current, Release: a.Release})
}
