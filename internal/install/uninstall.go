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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DefaultAgentDataDir is the default agent state directory.
const DefaultAgentDataDir = "/var/lib/opsx"

// UninstallOptions configures UninstallServer and UninstallAgent. Empty
// directory fields fall back to the default installation paths.
// Uninstall only ever references the platform directories below;
// business data directories are never touched.
type UninstallOptions struct {
	// PurgeData additionally removes DataDir and ConfigDir. Without it
	// the platform data and configuration are kept.
	PurgeData bool
	BinDir    string // defaults to DefaultBinDir
	UnitDir   string // defaults to DefaultUnitDir
	DataDir   string // server: DefaultServerDataDir; agent: DefaultAgentDataDir
	ConfigDir string // defaults to DefaultConfigDir
	// SkipSystemctl skips the systemctl calls (tests).
	SkipSystemctl bool
}

// UninstallServer removes the opsx control plane: it stops and disables
// the service, deletes the systemd unit and the installed binary and,
// when PurgeData is set, the data and config directories. Missing files
// are tolerated so uninstalling an already-removed install succeeds.
func UninstallServer(opts UninstallOptions) error {
	return uninstall("opsx", orDefault(opts.DataDir, DefaultServerDataDir), opts)
}

// UninstallAgent removes the opsx agent: it stops and disables the
// service, deletes the systemd unit and the installed binary and, when
// PurgeData is set, the agent state and config directories. Missing
// files are tolerated so uninstalling an already-removed install
// succeeds.
func UninstallAgent(opts UninstallOptions) error {
	return uninstall("opsx-agent", orDefault(opts.DataDir, DefaultAgentDataDir), opts)
}

// uninstall removes the named service's platform files in order: stop
// and disable the service, delete its unit, reload systemd, delete the
// binary and finally purge the data and config directories when asked.
func uninstall(name, dataDir string, opts UninstallOptions) error {
	binDir := orDefault(opts.BinDir, DefaultBinDir)
	unitDir := orDefault(opts.UnitDir, DefaultUnitDir)
	configDir := orDefault(opts.ConfigDir, DefaultConfigDir)

	if err := stopAndDisableUnit(name, opts.SkipSystemctl); err != nil {
		return err
	}
	if err := removeFile(filepath.Join(unitDir, name+".service")); err != nil {
		return err
	}
	if err := daemonReload(opts.SkipSystemctl); err != nil {
		return err
	}
	if err := removeFile(filepath.Join(binDir, name)); err != nil {
		return err
	}
	if opts.PurgeData {
		for _, dir := range []string{dataDir, configDir} {
			if err := os.RemoveAll(dir); err != nil {
				return fmt.Errorf("uninstall: remove %s: %w", dir, err)
			}
		}
	}
	return nil
}

// stopAndDisableUnit stops and disables the named service. Failures
// caused by an absent unit are tolerated so a repeated uninstall does
// not error on an already-removed service.
func stopAndDisableUnit(name string, skip bool) error {
	if skip {
		return nil
	}
	for _, args := range [][]string{
		{"stop", name},
		{"disable", name},
	} {
		out, err := exec.Command("systemctl", args...).CombinedOutput()
		if err != nil && !unitAbsent(out) {
			return fmt.Errorf("uninstall: systemctl %s: %w: %s",
				strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
	}
	return nil
}

// unitAbsent reports whether systemctl output indicates the unit is not
// installed (already removed), which uninstall treats as success.
func unitAbsent(out []byte) bool {
	msg := string(out)
	return strings.Contains(msg, "not loaded") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "not found")
}

// daemonReload runs systemctl daemon-reload after the unit file was
// removed. skip is set by tests to avoid touching the host's systemd.
func daemonReload(skip bool) error {
	if skip {
		return nil
	}
	out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput()
	if err != nil {
		return fmt.Errorf("uninstall: systemctl daemon-reload: %w: %s",
			err, bytes.TrimSpace(out))
	}
	return nil
}

// removeFile removes path, tolerating an already-removed file so
// uninstall is idempotent.
func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("uninstall: remove %s: %w", path, err)
	}
	return nil
}
