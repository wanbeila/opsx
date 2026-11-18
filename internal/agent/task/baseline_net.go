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
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Baseline firewall, SELinux and disk modules: firewall.open,
// selinux.check and disk.identify. Like the other baseline modules they
// only run on Linux (baselineGOOS gate) and route every system command
// and file location through package-level injection points.
//
// selinux.check and disk.identify are strictly read-only: they never
// run setenforce and never run any mkfs/partition/write command.

// Command injection points for the net/disk modules; each returns the
// command's combined output.
var (
	firewallCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "firewall-cmd", args...).CombinedOutput()
	}
	ufwCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "ufw", args...).CombinedOutput()
	}
	lsblkCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "lsblk", args...).CombinedOutput()
	}
	blkidCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "blkid", args...).CombinedOutput()
	}
)

// selinuxEnforcePath is the SELinux enforce state file; injectable for
// tests. A missing file means SELinux is disabled.
var selinuxEnforcePath = "/sys/fs/selinux/enforce"

// portSpec is one declared firewall port.
type portSpec struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
}

type firewallOpen struct{}

// NewFirewallOpen returns the firewall.open module. Args:
// {"ports":[{"port":8080,"proto":"tcp"}]}. It detects the backend
// (firewall-cmd --state succeeds → firewalld; otherwise ufw status
// succeeds → ufw) and opens ONLY the declared ports: firewalld gets
// --permanent --add-port=<port>/<proto> per port plus one --reload;
// ufw gets "allow <port>/<proto>" per port. When neither backend is
// present the module reports {"backend":"none","opened":[]} without
// error. Result: {"backend","opened":[...]}.
func NewFirewallOpen() Module { return firewallOpen{} }

func (firewallOpen) Name() string { return "firewall.open" }

func (firewallOpen) DefaultTimeout() time.Duration { return time.Minute }

func (firewallOpen) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Ports []portSpec `json:"ports"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("firewall.open: parse args: %w", err)
	}
	for _, p := range a.Ports {
		if p.Port < 1 || p.Port > 65535 {
			return nil, fmt.Errorf("firewall.open: invalid port %d", p.Port)
		}
		if p.Proto != "tcp" && p.Proto != "udp" {
			return nil, fmt.Errorf("firewall.open: invalid proto %q (want tcp or udp)", p.Proto)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	opened := make([]portSpec, 0, len(a.Ports))
	backend := "none"
	if _, err := firewallCmdFn(ctx, "--state"); err == nil {
		backend = "firewalld"
		for _, p := range a.Ports {
			rule := strconv.Itoa(p.Port) + "/" + p.Proto
			out, err := firewallCmdFn(ctx, "--permanent", "--add-port="+rule)
			emitCmdOutput(emit, out)
			if err != nil {
				return nil, fmt.Errorf("firewall.open: add-port %s: %w", rule, err)
			}
			opened = append(opened, p)
		}
		if len(a.Ports) > 0 {
			out, err := firewallCmdFn(ctx, "--reload")
			emitCmdOutput(emit, out)
			if err != nil {
				return nil, fmt.Errorf("firewall.open: reload: %w", err)
			}
		}
	} else if _, err := ufwCmdFn(ctx, "status"); err == nil {
		backend = "ufw"
		for _, p := range a.Ports {
			rule := strconv.Itoa(p.Port) + "/" + p.Proto
			out, err := ufwCmdFn(ctx, "allow", rule)
			emitCmdOutput(emit, out)
			if err != nil {
				return nil, fmt.Errorf("firewall.open: ufw allow %s: %w", rule, err)
			}
			opened = append(opened, p)
		}
	} else if emit != nil {
		emit("no firewall backend detected (firewalld/ufw); skipping port opening")
	}
	return json.Marshal(struct {
		Backend string     `json:"backend"`
		Opened  []portSpec `json:"opened"`
	}{Backend: backend, Opened: opened})
}

type selinuxCheck struct{}

// NewSelinuxCheck returns the selinux.check module. Args: {}. It only
// reads /sys/fs/selinux/enforce (missing file → disabled) and reports
// the state; it NEVER runs setenforce or otherwise modifies SELinux.
// Result: {"status":"enforcing|permissive|disabled","warning":bool}
// where warning is true when SELinux is enforcing.
func NewSelinuxCheck() Module { return selinuxCheck{} }

func (selinuxCheck) Name() string { return "selinux.check" }

func (selinuxCheck) DefaultTimeout() time.Duration { return 30 * time.Second }

func (selinuxCheck) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		// Read-only probe: report "not applicable" instead of failing, so
		// dry-run baseline tasks work on development machines (matches the
		// probe package's non-Linux behavior). Mutating modules still refuse.
		if emit != nil {
			emit("SELinux status: disabled (non-Linux platform, check skipped)")
		}
		return json.Marshal(struct {
			Status  string `json:"status"`
			Warning bool   `json:"warning"`
		}{Status: "disabled", Warning: false})
	}
	var a struct{}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("selinux.check: parse args: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	status := "disabled"
	data, err := os.ReadFile(selinuxEnforcePath)
	switch {
	case err == nil:
		switch strings.TrimSpace(string(data)) {
		case "1":
			status = "enforcing"
		case "0":
			status = "permissive"
		default:
			return nil, fmt.Errorf("selinux.check: unexpected enforce value %q", strings.TrimSpace(string(data)))
		}
	case os.IsNotExist(err):
		// No SELinux filesystem mounted: disabled.
	default:
		return nil, fmt.Errorf("selinux.check: read enforce: %w", err)
	}
	if emit != nil {
		emit("SELinux status: " + status)
		if status == "enforcing" {
			emit("warning: SELinux is enforcing; opsx will not change it (setenforce is never run)")
		}
	}
	return json.Marshal(struct {
		Status  string `json:"status"`
		Warning bool   `json:"warning"`
	}{Status: status, Warning: status == "enforcing"})
}

// lsblkDevice mirrors one entry of lsblk -J output. Size/Ro/Rm are kept
// raw because lsblk versions differ: sizes may be numbers (with -b) or
// strings, and ro/rm may be booleans or "0"/"1" strings.
type lsblkDevice struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Size     json.RawMessage `json:"size"`
	Ro       json.RawMessage `json:"ro"`
	Rm       json.RawMessage `json:"rm"`
	FSType   string          `json:"fstype"`
	Children []lsblkDevice   `json:"children"`
}

// lsblkInt parses a raw lsblk numeric field (number or quoted string).
func lsblkInt(raw json.RawMessage) (int64, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// lsblkFlag parses a raw lsblk boolean field (bool or "0"/"1" string).
func lsblkFlag(raw json.RawMessage) bool {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	return s == "1" || s == "true"
}

type diskIdentify struct{}

// NewDiskIdentify returns the disk.identify module. Args: {}. It parses
// lsblk -J output and reports whole disks (type "disk", not partitions)
// that carry no filesystem (no lsblk FSTYPE, no children, and blkid
// finds nothing), are not removable and not read-only. Disks whose
// state cannot be verified are conservatively skipped. The module is
// REPORT ONLY: it never formats, partitions or writes anything.
// Result: {"empty_disks":[{"name","size_bytes"}]}.
func NewDiskIdentify() Module { return diskIdentify{} }

func (diskIdentify) Name() string { return "disk.identify" }

func (diskIdentify) DefaultTimeout() time.Duration { return 30 * time.Second }

func (diskIdentify) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		// Read-only probe: report an empty list instead of failing, so
		// dry-run baseline tasks work on development machines (matches the
		// probe package's non-Linux behavior). Mutating modules still refuse.
		if emit != nil {
			emit("disk.identify: 0 empty disk(s) found (non-Linux platform, scan skipped)")
		}
		return json.Marshal(struct {
			EmptyDisks []struct {
				Name      string `json:"name"`
				SizeBytes int64  `json:"size_bytes"`
			} `json:"empty_disks"`
		}{EmptyDisks: make([]struct {
			Name      string `json:"name"`
			SizeBytes int64  `json:"size_bytes"`
		}, 0)})
	}
	var a struct{}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("disk.identify: parse args: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out, err := lsblkCmdFn(ctx, "-J", "-b", "-o", "NAME,TYPE,SIZE,RO,RM,FSTYPE")
	if err != nil {
		return nil, fmt.Errorf("disk.identify: lsblk: %w", err)
	}
	var parsed struct {
		Blockdevices []lsblkDevice `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, fmt.Errorf("disk.identify: parse lsblk output: %w", err)
	}
	type emptyDisk struct {
		Name      string `json:"name"`
		SizeBytes int64  `json:"size_bytes"`
	}
	empty := make([]emptyDisk, 0)
	for _, dev := range parsed.Blockdevices {
		if dev.Type != "disk" || dev.Name == "" {
			continue // partitions, rom, loop, lvm, ... are never reported
		}
		if lsblkFlag(dev.Ro) || lsblkFlag(dev.Rm) {
			continue
		}
		if dev.FSType != "" || len(dev.Children) > 0 {
			continue // filesystem or partition table present: in use
		}
		size, ok := lsblkInt(dev.Size)
		if !ok || size <= 0 {
			continue // size unknown: conservatively skip
		}
		// Double-check with blkid (read-only probe). Exit code 2 means
		// "no filesystem found"; any other failure means the state
		// cannot be verified, so the disk is conservatively skipped.
		bout, berr := blkidCmdFn(ctx, "-p", "/dev/"+dev.Name)
		if berr != nil {
			var ee *exec.ExitError
			if !errors.As(berr, &ee) || ee.ExitCode() != 2 {
				continue
			}
		} else if strings.TrimSpace(string(bout)) != "" {
			continue // blkid found a filesystem/signature
		}
		empty = append(empty, emptyDisk{Name: dev.Name, SizeBytes: size})
	}
	if emit != nil {
		emit(fmt.Sprintf("disk.identify: %d empty disk(s) found (report only, no changes made)", len(empty)))
		for _, d := range empty {
			emit(fmt.Sprintf("empty disk: %s (%d bytes)", d.Name, d.SizeBytes))
		}
	}
	return json.Marshal(struct {
		EmptyDisks []emptyDisk `json:"empty_disks"`
	}{EmptyDisks: empty})
}
