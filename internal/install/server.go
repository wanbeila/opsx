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
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Default installation paths shared by the control plane and the agent.
const (
	DefaultBinDir        = "/opt/opsx/bin"
	DefaultUnitDir       = "/etc/systemd/system"
	DefaultServerDataDir = "/var/lib/opsx/server"
	DefaultConfigDir     = "/etc/opsx"
)

// ServerInstallOptions configures InstallServer. Empty directory fields
// fall back to the default installation paths.
type ServerInstallOptions struct {
	// CoLocated marks a host that also runs an agent; the rendered unit
	// then caps CPU and memory to stay within the shared budget.
	CoLocated bool
	// ForceUnsafe skips the co-located resource check. It is only set by
	// --i-know-what-i-am-doing; no ordinary flag may bypass the check.
	ForceUnsafe bool
	BinDir      string // defaults to DefaultBinDir
	UnitDir     string // defaults to DefaultUnitDir
	DataDir     string // defaults to DefaultServerDataDir
	ConfigDir   string // defaults to DefaultConfigDir (/etc/opsx)
	// SkipSystemctl skips the systemctl calls (tests).
	SkipSystemctl bool
}

// InstallServer installs the opsx control plane: it verifies the
// co-located resource floor when requested, creates the install
// directories, copies the running binary to BinDir/opsx, renders the
// systemd unit to UnitDir/opsx.service and enables the service.
// Installation targets systemd, so callers on non-Linux platforms must
// reject it before calling (the CLI does).
func InstallServer(opts ServerInstallOptions) error {
	binDir := orDefault(opts.BinDir, DefaultBinDir)
	unitDir := orDefault(opts.UnitDir, DefaultUnitDir)
	dataDir := orDefault(opts.DataDir, DefaultServerDataDir)
	configDir := orDefault(opts.ConfigDir, DefaultConfigDir)

	// Check before touching the filesystem so a rejected install leaves
	// no partial state behind.
	if opts.CoLocated && !opts.ForceUnsafe {
		if err := CheckCoLocatedResources(); err != nil {
			return err
		}
	}

	for _, dir := range []string{binDir, unitDir, dataDir, configDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("install: create directory %s: %w", dir, err)
		}
	}

	if err := copyExecutable(filepath.Join(binDir, "opsx")); err != nil {
		return err
	}

	unit, err := RenderServerUnit(opts.CoLocated)
	if err != nil {
		return err
	}
	unitPath := filepath.Join(unitDir, "opsx.service")
	if err := os.WriteFile(unitPath, unit, 0o644); err != nil {
		return fmt.Errorf("install: write %s: %w", unitPath, err)
	}

	return enableUnit("opsx", opts.SkipSystemctl)
}

// orDefault returns dir when set, def otherwise.
func orDefault(dir, def string) string {
	if dir == "" {
		return def
	}
	return dir
}

// copyExecutable copies the running binary to dst with mode 0755 so the
// installed service can execute it.
func copyExecutable(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return fmt.Errorf("install: locate running executable: %w", err)
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("install: open %s: %w", src, err)
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return fmt.Errorf("install: create %s: %w", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("install: copy binary to %s: %w", dst, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("install: close %s: %w", dst, err)
	}
	// Chmod explicitly: OpenFile's mode only applies to newly created
	// files, and a previous install may have left different permissions.
	if err := os.Chmod(dst, 0o755); err != nil {
		return fmt.Errorf("install: chmod %s: %w", dst, err)
	}
	return nil
}

// enableUnit runs systemctl daemon-reload and enables the named service.
// skip is set by tests to avoid touching the host's systemd.
func enableUnit(name string, skip bool) error {
	if skip {
		return nil
	}
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", name},
	} {
		out, err := exec.Command("systemctl", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("install: systemctl %s: %w: %s",
				strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
	}
	return nil
}