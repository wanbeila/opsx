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
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/suaniao-tech/opsx/internal/install"
)

const (
	defaultUpgradeDelaySeconds = 2
	minUpgradeDelaySeconds     = 1
	maxUpgradeDelaySeconds     = 30
)

var upgradeUnitSeq atomic.Uint64

// AgentUpgradeArgs configures the agent.upgrade module.
type AgentUpgradeArgs struct {
	BinPath      string `json:"bin_path"`
	NextPath     string `json:"next_path"`
	DelaySeconds *int   `json:"delay_seconds"`
}

type agentUpgradeModule struct {
	scheduleRestart func(ctx context.Context, delay time.Duration) error
}

// NewAgentUpgradeModule returns the agent.upgrade module that atomically
// replaces bin_path with next_path (preserving bin_path.prev) and schedules a
// detached `systemctl restart opsx-agent` so the current gRPC step result is
// acknowledged before the agent process restarts.
func NewAgentUpgradeModule(scheduleRestart func(ctx context.Context, delay time.Duration) error) Module {
	if scheduleRestart == nil {
		scheduleRestart = defaultScheduleAgentRestart
	}
	return agentUpgradeModule{scheduleRestart: scheduleRestart}
}

func (agentUpgradeModule) Name() string { return "agent.upgrade" }

func (agentUpgradeModule) DefaultTimeout() time.Duration { return 30 * time.Second }

func (m agentUpgradeModule) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a AgentUpgradeArgs
	if len(args) > 0 && string(args) != "null" {
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, fmt.Errorf("agent.upgrade: parse args: %w", err)
		}
	}
	binPath, err := validateUninstallBinPath(a.BinPath)
	if err != nil {
		return nil, fmt.Errorf("agent.upgrade: %w", err)
	}
	if strings.TrimSpace(a.NextPath) == "" {
		return nil, fmt.Errorf("agent.upgrade: next_path is required")
	}
	nextPath, err := validateUpgradeNextPath(a.NextPath)
	if err != nil {
		return nil, fmt.Errorf("agent.upgrade: next_path: %w", err)
	}
	delaySec := defaultUpgradeDelaySeconds
	if a.DelaySeconds != nil {
		delaySec = *a.DelaySeconds
		if delaySec < minUpgradeDelaySeconds {
			delaySec = minUpgradeDelaySeconds
		} else if delaySec > maxUpgradeDelaySeconds {
			delaySec = maxUpgradeDelaySeconds
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	prevPath, err := replaceAgentBinary(binPath, nextPath)
	if err != nil {
		return nil, fmt.Errorf("agent.upgrade: %w", err)
	}

	delay := time.Duration(delaySec) * time.Second
	if err := m.scheduleRestart(ctx, delay); err != nil {
		// Restore previous binary if restart scheduling fails.
		_ = os.Rename(prevPath, binPath)
		return nil, fmt.Errorf("agent.upgrade: schedule restart: %w", err)
	}
	if emit != nil {
		emit(fmt.Sprintf("已替换 %s（备份于 %s），将在 %ds 后重启 opsx-agent", binPath, prevPath, delaySec))
	}
	return json.Marshal(struct {
		Replaced     bool   `json:"replaced"`
		BinPath      string `json:"bin_path"`
		PrevPath     string `json:"prev_path"`
		DelaySeconds int    `json:"delay_seconds"`
	}{
		Replaced:     true,
		BinPath:      binPath,
		PrevPath:     prevPath,
		DelaySeconds: delaySec,
	})
}

func replaceAgentBinary(binPath, nextPath string) (string, error) {
	info, err := os.Stat(nextPath)
	if err != nil {
		return "", fmt.Errorf("stat next binary %s: %w", nextPath, err)
	}
	if info.IsDir() || info.Size() == 0 {
		return "", fmt.Errorf("next binary %s is empty or a directory", nextPath)
	}
	if err := os.Chmod(nextPath, 0o755); err != nil {
		return "", fmt.Errorf("chmod next binary %s: %w", nextPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		return "", fmt.Errorf("prepare bin dir: %w", err)
	}
	prevPath := binPath + ".prev"
	hasPrev := false
	if _, statErr := os.Stat(binPath); statErr == nil {
		_ = os.Remove(prevPath)
		if err := os.Rename(binPath, prevPath); err != nil {
			return "", fmt.Errorf("backup current binary %s: %w", binPath, err)
		}
		hasPrev = true
	}
	if err := os.Rename(nextPath, binPath); err != nil {
		if hasPrev {
			_ = os.Rename(prevPath, binPath)
		}
		return "", fmt.Errorf("replace binary %s: %w", binPath, err)
	}
	return prevPath, nil
}

func defaultScheduleAgentRestart(ctx context.Context, delay time.Duration) error {
	secs := int(delay / time.Second)
	if secs < minUpgradeDelaySeconds {
		secs = minUpgradeDelaySeconds
	}
	if _, err := lookPathFn("systemd-run"); err == nil {
		unit := fmt.Sprintf("opsx-agent-upgrade-%d-%d", time.Now().Unix(), upgradeUnitSeq.Add(1))
		out, err := systemdRunFn(
			ctx,
			"--unit="+unit,
			"--on-active="+strconv.Itoa(secs)+"s",
			"--collect",
			"systemctl", "restart", "opsx-agent",
		)
		if err == nil {
			return nil
		}
		_ = out
	}
	shCmd := fmt.Sprintf("sleep %d && systemctl restart opsx-agent", secs)
	return startDetachedShFn([]string{"-c", shCmd})
}

// DefaultAgentBinPath returns the default installed opsx-agent binary path.
func DefaultAgentBinPath() string {
	return path.Join(install.DefaultBinDir, "opsx-agent")
}

func validateUpgradeNextPath(raw string) (string, error) {
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\\' {
			return "", fmt.Errorf("invalid next_path %q", raw)
		}
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return "", fmt.Errorf("invalid next_path %q: path traversal is not allowed", raw)
	}
	cleaned := path.Clean(raw)
	base := path.Base(cleaned)
	if !path.IsAbs(cleaned) || cleaned == "/" || (!strings.HasPrefix(base, "opsx-agent") && !strings.HasPrefix(base, ".opsx-agent")) {
		return "", fmt.Errorf("invalid next_path %q: must be an absolute path to a staged opsx-agent binary", raw)
	}
	return cleaned, nil
}
