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

// Package agent implements the agent-side bootstrap: configuration
// loading/saving and the one-time join flow against the control plane.
package agent

import (
	"bytes"
	"fmt"
	"os"

	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/fsutil"
)

// File names used inside the agent PKI directory.
const (
	CAFile       = "ca.crt"
	CertFile     = "node.crt"
	KeyFile      = "node.key"
	IdentityFile = "identity.json"
)

// Default paths applied by LoadConfig when the corresponding field is empty.
const (
	DefaultPKIDir     = "/etc/opsx/pki"
	DefaultStateDir   = "/var/lib/opsx"
	DefaultPolicyFile = "/etc/opsx/policy.yaml"
)

// Config is the agent configuration persisted as agent.yaml.
type Config struct {
	Servers     []string `yaml:"servers"`
	PKIDir      string   `yaml:"pki_dir"`
	StateDir    string   `yaml:"state_dir"`
	PolicyFile  string   `yaml:"policy_file"`
	Relays      []string `yaml:"relays,omitempty"`
	RelayListen string   `yaml:"relay_listen,omitempty"`
}

// LoadConfig reads the YAML configuration at path. Empty directory fields
// are filled with their defaults. An empty servers list or any unknown
// field is an error.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("agent: read config: %w", err)
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("agent: parse config %s: %w", path, err)
	}
	if len(c.Servers) == 0 {
		return Config{}, fmt.Errorf("agent: config %s has no servers", path)
	}
	if c.PKIDir == "" {
		c.PKIDir = DefaultPKIDir
	}
	if c.StateDir == "" {
		c.StateDir = DefaultStateDir
	}
	if c.PolicyFile == "" {
		c.PolicyFile = DefaultPolicyFile
	}
	return c, nil
}

// SaveConfig writes c to path as YAML, atomically and with permission 0600.
func SaveConfig(path string, c Config) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("agent: marshal config: %w", err)
	}
	if err := fsutil.WriteFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("agent: save config %s: %w", path, err)
	}
	return nil
}
