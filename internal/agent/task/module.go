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

// Package task implements the agent-side task engine: built-in step
// modules behind a policy-gated registry, plus the executor that runs
// task steps with idempotency, timeouts and cancellation.
package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Module is a built-in task step implementation. Execute runs the step
// with the given JSON args, streams progress lines through emit, and
// returns a JSON result on success.
type Module interface {
	Name() string
	DefaultTimeout() time.Duration
	Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error)
}

var (
	// ErrUnknownModule is returned by Registry.Get for a name that has
	// not been registered.
	ErrUnknownModule = errors.New("task: unknown module")
	// ErrPolicyDenied is returned when the agent-local policy forbids
	// a step.
	ErrPolicyDenied = errors.New("task: policy denied")
)

// Registry holds the built-in modules and the local policy values they
// are checked against. Policy is passed as plain values because this
// package must not import internal/agent (which imports task).
//
// A Registry is safe for concurrent use.
type Registry struct {
	mu         sync.RWMutex
	modules    map[string]Module
	mode       string
	allow      map[string]struct{}
	writable   []string
	unitPrefix string
}

// NewRegistry builds a registry from local policy values: mode
// ("monitor" or "manage"), the module allowlist (empty means all
// modules), the writable path prefixes, and the systemd unit prefix.
func NewRegistry(mode string, allow []string, writable []string, unitPrefix string) *Registry {
	r := &Registry{
		modules:    make(map[string]Module),
		mode:       mode,
		allow:      make(map[string]struct{}, len(allow)),
		unitPrefix: unitPrefix,
	}
	for _, name := range allow {
		r.allow[name] = struct{}{}
	}
	for _, p := range writable {
		r.writable = append(r.writable, filepath.Clean(p))
	}
	return r
}

// Register adds a module under its Name(), replacing any previous
// module with the same name.
func (r *Registry) Register(m Module) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.modules[m.Name()] = m
}

// Get returns the module registered under name, or ErrUnknownModule.
func (r *Registry) Get(name string) (Module, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.modules[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownModule, name)
	}
	return m, nil
}

// CheckPolicy reports whether the local policy allows running module
// name with args. It fails closed:
//
//   - any mode other than "manage" denies every module, except the
//     read-only health.wait probe, which "monitor" mode also allows;
//   - a non-empty allowlist must contain name;
//   - file.* targets (path/dest) and artifact.fetch dest must lie under
//     a writable prefix;
//   - drift.check files[].path must lie under a writable prefix (the
//     module is read-only, but unrestricted paths would allow reading
//     arbitrary host files);
//   - systemd.install src must lie under a writable prefix and its
//     name must carry the configured unit prefix;
//   - systemd.* units must carry the configured unit prefix;
//   - docker.load path, release.switch release/current and compose.*
//     file must lie under a writable prefix.
func (r *Registry) CheckPolicy(name string, args json.RawMessage) error {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.mode != "manage" && !(r.mode == "monitor" && name == "health.wait") {
		return fmt.Errorf("%w: mode %q does not allow tasks", ErrPolicyDenied, r.mode)
	}
	if len(r.allow) > 0 {
		if _, ok := r.allow[name]; !ok {
			return fmt.Errorf("%w: module %q not in allowlist", ErrPolicyDenied, name)
		}
	}
	switch {
	case name == "file.distribute":
		// Same writable-prefix gate as file.write. checkFilePaths cleans
		// the destination before comparing it to a prefix.
		return r.checkFilePaths(args)
	case strings.HasPrefix(name, "file."), name == "artifact.fetch", name == "docker.load":
		return r.checkFilePaths(args)
	case name == "drift.check":
		return r.checkDriftPaths(args)
	case name == "systemd.install":
		return r.checkInstall(args)
	case strings.HasPrefix(name, "systemd."):
		return r.checkUnit(args)
	case name == "release.switch":
		return r.checkReleaseSwitch(args)
	case name == "compose.up", name == "compose.down":
		return r.checkCompose(args)
	case name == "backup.run":
		return r.checkBackupPaths(args)
	}
	return nil
}

// checkFilePaths verifies that every write target in args (path for
// file.write and docker.load, dest for file.extract and artifact.fetch)
// lies under a writable prefix. Unparseable args or missing targets are
// denied.
func (r *Registry) checkFilePaths(args json.RawMessage) error {
	var a struct {
		Path string `json:"path"`
		Dest string `json:"dest"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("%w: parse file args: %v", ErrPolicyDenied, err)
	}
	targets := make([]string, 0, 2)
	if a.Path != "" {
		targets = append(targets, a.Path)
	}
	if a.Dest != "" {
		targets = append(targets, a.Dest)
	}
	if len(targets) == 0 {
		return fmt.Errorf("%w: module requires path or dest", ErrPolicyDenied)
	}
	for _, target := range targets {
		if !r.writableContains(target) {
			return fmt.Errorf("%w: %q outside writable paths", ErrPolicyDenied, target)
		}
	}
	return nil
}

func (r *Registry) checkBackupPaths(args json.RawMessage) error {
	var a struct {
		Dest  string   `json:"dest"`
		Paths []string `json:"paths"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("%w: parse backup args: %v", ErrPolicyDenied, err)
	}
	if a.Dest == "" {
		return fmt.Errorf("%w: module requires dest", ErrPolicyDenied)
	}
	targets := append([]string{a.Dest}, a.Paths...)
	for _, target := range targets {
		if target == "" || !r.writableContains(target) {
			return fmt.Errorf("%w: %q outside writable paths", ErrPolicyDenied, target)
		}
	}
	return nil
}

// checkDriftPaths verifies that every files[].path of drift.check lies
// under a writable prefix. The module only reads, but unrestricted
// paths would let a task read arbitrary host files. Unparseable args,
// an empty file list or empty paths are denied.
func (r *Registry) checkDriftPaths(args json.RawMessage) error {
	var a struct {
		Files []struct {
			Path string `json:"path"`
		} `json:"files"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("%w: parse drift args: %v", ErrPolicyDenied, err)
	}
	if len(a.Files) == 0 {
		return fmt.Errorf("%w: module requires files", ErrPolicyDenied)
	}
	for _, f := range a.Files {
		if f.Path == "" {
			return fmt.Errorf("%w: drift file requires path", ErrPolicyDenied)
		}
		if !r.writableContains(f.Path) {
			return fmt.Errorf("%w: %q outside writable paths", ErrPolicyDenied, f.Path)
		}
	}
	return nil
}

func (r *Registry) writableContains(path string) bool {
	clean := filepath.Clean(path)
	for _, prefix := range r.writable {
		if withinPrefix(clean, prefix) {
			return true
		}
	}
	return false
}

// checkUnit verifies that the systemd unit in args carries the
// configured prefix. An empty prefix denies all units.
func (r *Registry) checkUnit(args json.RawMessage) error {
	var a struct {
		Unit string `json:"unit"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("%w: parse systemd args: %v", ErrPolicyDenied, err)
	}
	if r.unitPrefix == "" {
		return fmt.Errorf("%w: no unit prefix configured", ErrPolicyDenied)
	}
	if !strings.HasPrefix(a.Unit, r.unitPrefix) {
		return fmt.Errorf("%w: unit %q lacks prefix %q", ErrPolicyDenied, a.Unit, r.unitPrefix)
	}
	return nil
}

// checkInstall verifies systemd.install args: src must lie under a
// writable prefix (like the file.* write targets) and name must carry
// the configured unit prefix. The full filename validation (no path
// separators or "..") is enforced by the module itself.
func (r *Registry) checkInstall(args json.RawMessage) error {
	var a struct {
		Src  string `json:"src"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("%w: parse systemd.install args: %v", ErrPolicyDenied, err)
	}
	if a.Src == "" {
		return fmt.Errorf("%w: module requires src", ErrPolicyDenied)
	}
	if !r.writableContains(a.Src) {
		return fmt.Errorf("%w: %q outside writable paths", ErrPolicyDenied, a.Src)
	}
	if r.unitPrefix == "" {
		return fmt.Errorf("%w: no unit prefix configured", ErrPolicyDenied)
	}
	if !strings.HasPrefix(a.Name, r.unitPrefix) {
		return fmt.Errorf("%w: unit %q lacks prefix %q", ErrPolicyDenied, a.Name, r.unitPrefix)
	}
	return nil
}

// checkReleaseSwitch verifies that both the release directory and the
// current symlink target of release.switch lie under a writable prefix.
func (r *Registry) checkReleaseSwitch(args json.RawMessage) error {
	var a struct {
		Release string `json:"release"`
		Current string `json:"current"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("%w: parse release.switch args: %v", ErrPolicyDenied, err)
	}
	for _, target := range []string{a.Release, a.Current} {
		if target == "" {
			return fmt.Errorf("%w: module requires release and current", ErrPolicyDenied)
		}
		if !r.writableContains(target) {
			return fmt.Errorf("%w: %q outside writable paths", ErrPolicyDenied, target)
		}
	}
	return nil
}

// checkCompose verifies that the compose file of compose.up/down lies
// under a writable prefix.
func (r *Registry) checkCompose(args json.RawMessage) error {
	var a struct {
		File string `json:"file"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("%w: parse compose args: %v", ErrPolicyDenied, err)
	}
	if a.File == "" {
		return fmt.Errorf("%w: module requires file", ErrPolicyDenied)
	}
	if !r.writableContains(a.File) {
		return fmt.Errorf("%w: %q outside writable paths", ErrPolicyDenied, a.File)
	}
	return nil
}

// withinPrefix reports whether path is prefix itself or lies beneath
// it. Both sides must already be cleaned, so ".." escapes cannot match.
func withinPrefix(path, prefix string) bool {
	rel, err := filepath.Rel(prefix, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
