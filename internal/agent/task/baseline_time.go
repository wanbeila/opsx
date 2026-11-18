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
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Baseline time and swap modules: time.sync and swap.off. Like the
// baseline_sys modules they only run on Linux (baselineGOOS gate) and
// route every system command and file location through package-level
// injection points so tests can mock them.

// Command injection points for the time/swap modules.
var (
	// chronyRestartFn restarts the chronyd service after a conf change.
	chronyRestartFn = func(ctx context.Context) ([]byte, error) {
		return exec.CommandContext(ctx, "systemctl", "restart", "chronyd").CombinedOutput()
	}
	// swapoffFn disables all active swap devices.
	swapoffFn = func(ctx context.Context) ([]byte, error) {
		return exec.CommandContext(ctx, "swapoff", "-a").CombinedOutput()
	}
)

// File locations touched by the time/swap modules; injectable for tests.
var (
	// chronyConfPaths lists the distribution-specific chrony conf
	// locations in probe order; the first existing file wins.
	chronyConfPaths = []string{"/etc/chrony.conf", "/etc/chrony/chrony.conf"}
	fstabPath       = "/etc/fstab"
)

// chronyConfFile picks the first existing candidate path. When none
// exists yet, the first candidate is returned so a fresh install can
// create it.
func chronyConfFile() (string, error) {
	if len(chronyConfPaths) == 0 {
		return "", fmt.Errorf("time.sync: no chrony conf paths configured")
	}
	for _, p := range chronyConfPaths {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return chronyConfPaths[0], nil
}

type timeSync struct{}

// NewTimeSync returns the time.sync module. Args:
// {"servers":[...],"serve":false,"allow_subnet":"10.0.0.0/8"}.
// Client mode writes one "server <s> iburst" line per server into the
// opsx-managed marker block (key "chrony") of the chrony conf; serve
// mode (D-30: the control-plane machine acts as the site NTP server)
// writes "local stratum 10" plus "allow <subnet>" instead. chronyd is
// restarted afterwards. Result: {"mode":"client|serve","servers":[...]}.
func NewTimeSync() Module { return timeSync{} }

func (timeSync) Name() string { return "time.sync" }

func (timeSync) DefaultTimeout() time.Duration { return 2 * time.Minute }

func (timeSync) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Servers     []string `json:"servers"`
		Serve       bool     `json:"serve"`
		AllowSubnet string   `json:"allow_subnet"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("time.sync: parse args: %w", err)
	}
	for _, s := range a.Servers {
		if !validToken(s) {
			return nil, fmt.Errorf("time.sync: invalid server %q", s)
		}
	}
	mode := "client"
	var block string
	if a.Serve {
		mode = "serve"
		if _, _, err := net.ParseCIDR(a.AllowSubnet); err != nil {
			return nil, fmt.Errorf("time.sync: invalid allow_subnet %q: %w", a.AllowSubnet, err)
		}
		block = "local stratum 10\nallow " + a.AllowSubnet
	} else {
		if len(a.Servers) == 0 {
			return nil, fmt.Errorf("time.sync: client mode requires at least one server")
		}
		lines := make([]string, 0, len(a.Servers))
		for _, s := range a.Servers {
			lines = append(lines, "server "+s+" iburst")
		}
		block = strings.Join(lines, "\n")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := chronyConfFile()
	if err != nil {
		return nil, err
	}
	content, err := readConf(path)
	if err != nil {
		return nil, fmt.Errorf("time.sync: read chrony conf: %w", err)
	}
	updated := ApplyMarkerBlock(content, "chrony", block)
	if err := writeConfIfChanged(path, updated); err != nil {
		return nil, fmt.Errorf("time.sync: write chrony conf: %w", err)
	}
	out, err := chronyRestartFn(ctx)
	emitCmdOutput(emit, out)
	if err != nil {
		return nil, fmt.Errorf("time.sync: restart chronyd: %w", err)
	}
	if emit != nil {
		emit(fmt.Sprintf("chrony configured in %s mode (%s); chronyd restarted", mode, path))
	}
	servers := a.Servers
	if servers == nil {
		servers = []string{}
	}
	return json.Marshal(struct {
		Mode    string   `json:"mode"`
		Servers []string `json:"servers"`
	}{Mode: mode, Servers: servers})
}

type swapOff struct{}

// NewSwapOff returns the swap.off module. Args: {}. It runs swapoff -a,
// then moves every active swap line of /etc/fstab into the opsx-managed
// marker block (key "swap") with a "# " prefix so the entries survive
// for reference but stay disabled across reboots. Lines already inside
// the block are kept verbatim, making repeated runs idempotent.
// Result: {"disabled":true}.
func NewSwapOff() Module { return swapOff{} }

func (swapOff) Name() string { return "swap.off" }

func (swapOff) DefaultTimeout() time.Duration { return 2 * time.Minute }

func (swapOff) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct{}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("swap.off: parse args: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out, err := swapoffFn(ctx)
	emitCmdOutput(emit, out)
	if err != nil {
		return nil, fmt.Errorf("swap.off: swapoff -a: %w", err)
	}
	content, err := readConf(fstabPath)
	if err != nil {
		return nil, fmt.Errorf("swap.off: read fstab: %w", err)
	}
	body, hasBlock := markerBlockBody(content, "swap")
	var kept []string
	if body != "" {
		kept = strings.Split(body, "\n")
	}
	// Scan only the operator-owned lines (block removed); commented
	// lines and non-swap entries are preserved verbatim.
	rest := RemoveMarkerBlock(content, "swap")
	var moved, outLines []string
	for _, ln := range strings.Split(rest, "\n") {
		trimmed := strings.TrimSpace(ln)
		fields := strings.Fields(trimmed)
		if !strings.HasPrefix(trimmed, "#") && len(fields) >= 3 && fields[2] == "swap" {
			moved = append(moved, "# "+ln)
			continue
		}
		outLines = append(outLines, ln)
	}
	if len(moved) > 0 || hasBlock {
		updated := ApplyMarkerBlock(strings.Join(outLines, "\n"), "swap", strings.Join(append(kept, moved...), "\n"))
		if err := writeConfIfChanged(fstabPath, updated); err != nil {
			return nil, fmt.Errorf("swap.off: write fstab: %w", err)
		}
	}
	if emit != nil {
		emit(fmt.Sprintf("swap disabled; %d fstab entr(ies) commented in the opsx-managed block", len(moved)))
	}
	return json.Marshal(struct {
		Disabled bool `json:"disabled"`
	}{Disabled: true})
}
