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
	"errors"
	"fmt"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/suaniao-tech/opsx/internal/install"
)

const (
	defaultUninstallDelaySeconds = 2
	minUninstallDelaySeconds     = 1
	maxUninstallDelaySeconds     = 30
)

var (
	uninstallUnitSeq atomic.Uint64

	lookPathFn   = exec.LookPath
	systemdRunFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "systemd-run", args...).CombinedOutput()
	}
	startDetachedShFn = func(shArgs []string) error {
		cmd := exec.Command("sh", shArgs...)
		cmd.Stdin = nil
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.SysProcAttr = detachedSysProcAttr()
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("start detached cleanup: %w", err)
		}
		_ = cmd.Process.Release()
		return nil
	}
)

// AgentUninstallArgs configures the agent.uninstall module.
type AgentUninstallArgs struct {
	Purge        bool   `json:"purge"`
	DelaySeconds *int   `json:"delay_seconds"`
	BinPath      string `json:"bin_path"`
}

type agentUninstallModule struct {
	schedule func(ctx context.Context, binPath string, purge bool, delay time.Duration) error
}

// NewAgentUninstallModule returns the agent.uninstall module that schedules
// detached self-removal of opsx-agent so the current gRPC step result can be
// acknowledged before opsx-agent.service stops. When schedule is nil, the
// production scheduler prefers systemd-run --on-active and falls back to a
// detached Setsid background process only when systemd-run is absent.
func NewAgentUninstallModule(schedule func(ctx context.Context, binPath string, purge bool, delay time.Duration) error) Module {
	if schedule == nil {
		schedule = defaultScheduleUninstall
	}
	return agentUninstallModule{schedule: schedule}
}

func (agentUninstallModule) Name() string { return "agent.uninstall" }

func (agentUninstallModule) DefaultTimeout() time.Duration { return 30 * time.Second }

func (m agentUninstallModule) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a AgentUninstallArgs
	if len(args) > 0 && string(args) != "null" {
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, fmt.Errorf("agent.uninstall: parse args: %w", err)
		}
	}
	delaySec := defaultUninstallDelaySeconds
	if a.DelaySeconds != nil {
		delaySec = *a.DelaySeconds
		if delaySec < minUninstallDelaySeconds {
			delaySec = minUninstallDelaySeconds
		} else if delaySec > maxUninstallDelaySeconds {
			delaySec = maxUninstallDelaySeconds
		}
	}
	binPath, err := validateUninstallBinPath(a.BinPath)
	if err != nil {
		return nil, fmt.Errorf("agent.uninstall: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	delay := time.Duration(delaySec) * time.Second
	if err := m.schedule(ctx, binPath, a.Purge, delay); err != nil {
		return nil, fmt.Errorf("agent.uninstall: %w", err)
	}
	if emit != nil {
		emit(fmt.Sprintf("已调度 agent 延迟自卸载（%ds 后执行，purge=%t）", delaySec, a.Purge))
	}
	return json.Marshal(struct {
		Scheduled    bool `json:"scheduled"`
		DelaySeconds int  `json:"delay_seconds"`
		Purge        bool `json:"purge"`
	}{
		Scheduled:    true,
		DelaySeconds: delaySec,
		Purge:        a.Purge,
	})
}

func validateUninstallBinPath(raw string) (string, error) {
	if raw == "" {
		return path.Join(install.DefaultBinDir, "opsx-agent"), nil
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return "", fmt.Errorf("invalid bin_path %q", raw)
		}
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return "", fmt.Errorf("invalid bin_path %q: path traversal is not allowed", raw)
	}
	cleaned := path.Clean(raw)
	if cleaned != raw || !path.IsAbs(cleaned) || path.Base(cleaned) != "opsx-agent" {
		return "", fmt.Errorf("invalid bin_path %q: must be a clean absolute path to opsx-agent", raw)
	}
	return cleaned, nil
}

func buildUninstallCommandArgs(binPath string, purge bool) []string {
	args := []string{binPath, "uninstall"}
	if purge {
		args = append(args, "--purge-data", "--yes")
	}
	return args
}

func defaultScheduleUninstall(ctx context.Context, binPath string, purge bool, delay time.Duration) error {
	secs := int(delay / time.Second)
	if secs < minUninstallDelaySeconds {
		secs = minUninstallDelaySeconds
	}
	uninstallCmd := buildUninstallCommandArgs(binPath, purge)
	_, lookErr := lookPathFn("systemd-run")
	if lookErr == nil {
		unit := fmt.Sprintf("opsx-agent-self-uninstall-%d-%d", time.Now().UnixNano(), uninstallUnitSeq.Add(1))
		args := append([]string{
			"--collect",
			"--unit=" + unit,
			fmt.Sprintf("--on-active=%ds", secs),
		}, uninstallCmd...)
		out, err := systemdRunFn(ctx, args...)
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg != "" {
				return fmt.Errorf("systemd-run: %w: %s", err, msg)
			}
			return fmt.Errorf("systemd-run: %w", err)
		}
		return nil
	}
	if !errors.Is(lookErr, exec.ErrNotFound) {
		return fmt.Errorf("lookup systemd-run: %w", lookErr)
	}

	// Fallback only when systemd-run is absent (exec.ErrNotFound): spawn a
	// detached session leader that sleeps then execs opsx-agent uninstall.
	shArgs := append([]string{
		"-c",
		`delay=$1; bin=$2; shift 2; sleep "$delay" && exec "$bin" "$@"`,
		"_",
		strconv.Itoa(secs),
	}, uninstallCmd...)
	return startDetachedShFn(shArgs)
}
