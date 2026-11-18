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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/fsutil"
)

// systemdUnitDir is the directory systemd.install writes unit files
// into. It is a package variable so tests can redirect it to a temp
// dir.
var systemdUnitDir = "/etc/systemd/system"

type systemdInstall struct{}

// NewSystemdInstall returns the systemd.install module. Args:
// {"src","name"}: src is a unit file previously written under a
// writable path (enforced by Registry.CheckPolicy), name must carry the
// opsx- prefix and be a plain unit filename (no path separators or
// ".."). The file is copied to systemdUnitDir/<name> (0644, skipped
// when the content is unchanged), then systemctl daemon-reload and
// systemctl enable <name> run. Result: {"name","installed"} where
// installed reports whether the unit file was (re)written. On non-Linux
// platforms Execute returns ErrUnsupportedPlatform.
func NewSystemdInstall() Module { return systemdInstall{} }

func (systemdInstall) Name() string { return "systemd.install" }

func (systemdInstall) DefaultTimeout() time.Duration { return 2 * time.Minute }

func (systemdInstall) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Src  string `json:"src"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("systemd.install: parse args: %w", err)
	}
	if a.Src == "" {
		return nil, fmt.Errorf("systemd.install: src is required")
	}
	if !validInstallUnitName(a.Name) {
		return nil, fmt.Errorf("systemd.install: invalid unit name %q (want opsx- prefix and a plain unit filename)", a.Name)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(a.Src)
	if err != nil {
		return nil, fmt.Errorf("systemd.install: read src: %w", err)
	}
	target := filepath.Join(systemdUnitDir, a.Name)
	installed, err := installUnitFile(target, data)
	if err != nil {
		return nil, fmt.Errorf("systemd.install: %w", err)
	}
	if emit != nil {
		if installed {
			emit(fmt.Sprintf("installed %s (%d bytes)", target, len(data)))
		} else {
			emit("unit " + a.Name + " unchanged; skipping write")
		}
	}
	out, err := systemctlFn(ctx, "daemon-reload")
	emitCmdOutput(emit, out)
	if err != nil {
		return nil, fmt.Errorf("systemd.install: daemon-reload: %w", err)
	}
	out, err = systemctlFn(ctx, "enable", a.Name)
	emitCmdOutput(emit, out)
	if err != nil {
		return nil, fmt.Errorf("systemd.install: enable %s: %w", a.Name, err)
	}
	return json.Marshal(struct {
		Name      string `json:"name"`
		Installed bool   `json:"installed"`
	}{Name: a.Name, Installed: installed})
}

// validInstallUnitName enforces the opsx- prefix and a plain unit
// filename: no path separators, no ".." and no whitespace or '#', so
// the name can never escape systemdUnitDir or start a comment.
func validInstallUnitName(name string) bool {
	if !strings.HasPrefix(name, "opsx-") || name == "opsx-" {
		return false
	}
	if strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return false
	}
	return validValue(name)
}

// installUnitFile writes data to target (0644) unless the file already
// holds exactly that content, and reports whether a write happened. A
// missing target is always written, even for empty content.
func installUnitFile(target string, data []byte) (bool, error) {
	old, err := os.ReadFile(target)
	if err != nil && !os.IsNotExist(err) {
		return false, fmt.Errorf("read existing unit: %w", err)
	}
	if err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return false, fmt.Errorf("mkdir: %w", err)
	}
	if err := fsutil.WriteFileAtomic(target, data, 0o644); err != nil {
		return false, err
	}
	return true, nil
}