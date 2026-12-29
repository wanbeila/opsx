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
	DefaultBinDir              = "/opt/opsx/bin"
	DefaultUnitDir             = "/etc/systemd/system"
	DefaultServerDataDir       = "/var/lib/opsx/server"
	DefaultConfigDir           = "/etc/opsx"
	DefaultServerConfigDir     = "/etc/opsx/server"
	DefaultServerMasterKeyFile = "/etc/opsx/server/master.key"
	DefaultServerEnvFile       = "/etc/opsx/server/server.env"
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
	// Advertise is the control-plane address(es) passed to --advertise.
	// Required so the rendered systemd unit starts cleanly.
	Advertise      []string
	Listen         string // defaults to ":443"
	AgentListen    string
	MasterKeyFile  string // defaults to filepath.Join(ConfigDir, "master.key")
	TLSCert        string
	TLSKey         string
	TrustedProxies []string
	EnvFile        string // defaults to filepath.Join(ConfigDir, "server.env")
	BinDir         string // defaults to DefaultBinDir
	UnitDir        string // defaults to DefaultUnitDir
	DataDir        string // defaults to DefaultServerDataDir
	ConfigDir      string // defaults to DefaultServerConfigDir (/etc/opsx/server)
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
	adv := cleanNonEmpty(opts.Advertise)
	if len(adv) == 0 {
		return fmt.Errorf("install: --advertise is required so opsx.service can start")
	}

	binDir := orDefault(opts.BinDir, DefaultBinDir)
	unitDir := orDefault(opts.UnitDir, DefaultUnitDir)
	dataDir := orDefault(opts.DataDir, DefaultServerDataDir)
	configDir := orDefault(opts.ConfigDir, DefaultServerConfigDir)
	masterKeyFile := orDefault(strings.TrimSpace(opts.MasterKeyFile), filepath.Join(configDir, "master.key"))
	envFile := orDefault(strings.TrimSpace(opts.EnvFile), filepath.Join(configDir, "server.env"))

	// Check before touching the filesystem so a rejected install leaves
	// no partial state behind.
	if opts.CoLocated && !opts.ForceUnsafe {
		if err := CheckCoLocatedResources(); err != nil {
			return err
		}
	}

	for _, dir := range []string{binDir, unitDir, dataDir, configDir, filepath.Dir(masterKeyFile), filepath.Dir(envFile)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("install: create directory %s: %w", dir, err)
		}
	}

	if _, err := os.Stat(envFile); os.IsNotExist(err) {
		starter := "# Optional environment variables for opsx control plane (e.g. OPSX_META_DSN, OPSX_BIN_DIR)\n"
		if err := os.WriteFile(envFile, []byte(starter), 0o600); err != nil {
			return fmt.Errorf("install: write %s: %w", envFile, err)
		}
	}

	if err := copyExecutable(filepath.Join(binDir, "opsx")); err != nil {
		return err
	}

	unit, err := RenderServerUnitWithOptions(ServerUnitOptions{
		CoLocated:      opts.CoLocated,
		BinDir:         binDir,
		DataDir:        dataDir,
		Listen:         opts.Listen,
		AgentListen:    opts.AgentListen,
		Advertise:      adv,
		MasterKeyFile:  masterKeyFile,
		TLSCert:        opts.TLSCert,
		TLSKey:         opts.TLSKey,
		TrustedProxies: opts.TrustedProxies,
		EnvFile:        envFile,
	})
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
// installed service can execute it. It stages into a sibling temp file and
// renames atomically so replacing a currently running Linux binary never
// fails with ETXTBSY ("text file busy").
func copyExecutable(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return fmt.Errorf("install: locate running executable: %w", err)
	}
	if srcInfo, err := os.Stat(src); err == nil {
		if dstInfo, err := os.Stat(dst); err == nil && os.SameFile(srcInfo, dstInfo) {
			if err := os.Chmod(dst, 0o755); err != nil {
				return fmt.Errorf("install: chmod %s: %w", dst, err)
			}
			return nil
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("install: open %s: %w", src, err)
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return fmt.Errorf("install: create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return fmt.Errorf("install: copy binary to %s: %w", dst, err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return fmt.Errorf("install: chmod %s: %w", dst, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("install: close %s: %w", dst, err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("install: replace %s: %w", dst, err)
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