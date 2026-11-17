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

package install

import (
	"fmt"
	"os"
	"path/filepath"
)

// AgentInstallOptions configures InstallAgent. Empty directory fields
// fall back to the default installation paths.
type AgentInstallOptions struct {
	BinDir  string // defaults to DefaultBinDir
	UnitDir string // defaults to DefaultUnitDir
	// SkipSystemctl skips the systemctl calls (tests).
	SkipSystemctl bool
}

// InstallAgent installs the opsx agent: it creates the install
// directories, copies the running binary to BinDir/opsx-agent, renders
// the systemd unit to UnitDir/opsx-agent.service and enables the
// service. The config and PKI directories under /etc/opsx are created
// later by "opsx-agent join". Installation targets systemd, so callers
// on non-Linux platforms must reject it before calling (the CLI does).
func InstallAgent(opts AgentInstallOptions) error {
	binDir := orDefault(opts.BinDir, DefaultBinDir)
	unitDir := orDefault(opts.UnitDir, DefaultUnitDir)

	for _, dir := range []string{binDir, unitDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("install: create directory %s: %w", dir, err)
		}
	}

	if err := copyExecutable(filepath.Join(binDir, "opsx-agent")); err != nil {
		return err
	}

	unit, err := RenderAgentUnit()
	if err != nil {
		return err
	}
	unitPath := filepath.Join(unitDir, "opsx-agent.service")
	if err := os.WriteFile(unitPath, unit, 0o644); err != nil {
		return fmt.Errorf("install: write %s: %w", unitPath, err)
	}

	return enableUnit("opsx-agent", opts.SkipSystemctl)
}