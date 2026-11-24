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

package agent

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"
)

// Policy modes.
const (
	// ModeMonitor only collects host information and metrics; nothing is
	// executed on the machine.
	ModeMonitor = "monitor"
	// ModeManage allows task execution, constrained by the module
	// allowlist and writable paths.
	ModeManage = "manage"
)

// Policy is the agent-local policy loaded from policy.yaml. It can only
// be edited on the machine itself; the control plane has no interface to
// change it.
type Policy struct {
	Mode               string       `yaml:"mode"`
	Modules            Modules      `yaml:"modules"`
	Terminal           bool         `yaml:"terminal"`
	AdhocCommand       AdhocCommand `yaml:"adhoc_command"`
	Scripts            Scripts      `yaml:"scripts"`
	Paths              Paths        `yaml:"paths"`
	Systemd            Systemd      `yaml:"systemd"`
	MaxConcurrentTasks int          `yaml:"max_concurrent_tasks"`
}

// Modules lists the task modules the agent may execute.
type Modules struct {
	Allow []string `yaml:"allow"`
}

// AdhocCommand controls one-off batch commands.
type AdhocCommand struct {
	Enabled           bool     `yaml:"enabled"`
	ReadonlyAllowlist []string `yaml:"readonly_allowlist"`
}

// Scripts controls signed script execution.
type Scripts struct {
	Enabled           bool               `yaml:"enabled"`
	TrustedPublishers []TrustedPublisher `yaml:"trusted_publishers"`
}

// TrustedPublisher is a script publisher whose signature key is trusted.
type TrustedPublisher struct {
	Name string `yaml:"name"`
	Key  string `yaml:"key"`
}

// Paths restricts where tasks may write.
type Paths struct {
	Writable []string `yaml:"writable"`
}

// Systemd restricts which systemd units may be managed.
type Systemd struct {
	UnitPrefix string `yaml:"unit_prefix"`
}

// DefaultPolicy returns the collect-only policy applied when no policy
// file exists.
func DefaultPolicy() Policy {
	return Policy{
		Mode:               ModeMonitor,
		MaxConcurrentTasks: 2,
	}
}

// LoadPolicy reads the YAML policy at path.
//
//   - A missing file yields DefaultPolicy plus a warning log: the agent
//     runs in collect-only mode.
//   - Unknown fields are an error.
//   - mode must be "monitor" or "manage".
//   - On Linux, any group/other permission bit (perm & 0o077 != 0) is an
//     error: a world-writable policy would let any local user escalate
//     what the agent may execute.
func LoadPolicy(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Warn("agent: policy file missing, running in collect-only mode",
				"path", path, "mode", ModeMonitor)
			return DefaultPolicy(), nil
		}
		return Policy{}, fmt.Errorf("agent: read policy: %w", err)
	}
	if err := checkPolicyPerm(path); err != nil {
		return Policy{}, err
	}
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("agent: parse policy %s: %w", path, err)
	}
	if p.Mode != ModeMonitor && p.Mode != ModeManage {
		return Policy{}, fmt.Errorf("agent: policy %s: invalid mode %q (want %q or %q)",
			path, p.Mode, ModeMonitor, ModeManage)
	}
	return p, nil
}

// EnableTerminalPolicy sets terminal: true in the local policy file.
// A missing file is created in monitor mode so task execution stays off.
// The file mode is 0600 because a looser policy is rejected on Linux.
func EnableTerminalPolicy(path string) error {
	p := DefaultPolicy()
	data, err := os.ReadFile(path)
	if err == nil {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		p = Policy{}
		if err := dec.Decode(&p); err != nil {
			return fmt.Errorf("agent: parse policy %s: %w", path, err)
		}
		if p.Mode != ModeMonitor && p.Mode != ModeManage {
			p.Mode = ModeMonitor
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("agent: read policy: %w", err)
	}
	p.Terminal = true
	blob, err := yaml.Marshal(&p)
	if err != nil {
		return fmt.Errorf("agent: encode policy: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("agent: create policy directory: %w", err)
	}
	if err := os.WriteFile(path, blob, 0o600); err != nil {
		return fmt.Errorf("agent: write policy %s: %w", path, err)
	}
	return nil
}
