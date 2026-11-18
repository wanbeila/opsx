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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBaselineTimeNetMetadata(t *testing.T) {
	cases := []struct {
		m       Module
		name    string
		timeout time.Duration
	}{
		{NewTimeSync(), "time.sync", 2 * time.Minute},
		{NewSwapOff(), "swap.off", 2 * time.Minute},
		{NewFirewallOpen(), "firewall.open", time.Minute},
		{NewSelinuxCheck(), "selinux.check", 30 * time.Second},
		{NewDiskIdentify(), "disk.identify", 30 * time.Second},
	}
	for _, tc := range cases {
		if tc.m.Name() != tc.name {
			t.Errorf("Name = %q, want %q", tc.m.Name(), tc.name)
		}
		if tc.m.DefaultTimeout() != tc.timeout {
			t.Errorf("%s DefaultTimeout = %v, want %v", tc.name, tc.m.DefaultTimeout(), tc.timeout)
		}
	}
}

func TestFirewallOpenOnlyDeclaredPorts(t *testing.T) {
	stubBaselineLinux(t)
	origFW, origUFW := firewallCmdFn, ufwCmdFn
	t.Cleanup(func() { firewallCmdFn, ufwCmdFn = origFW, origUFW })

	ports := []map[string]any{
		{"port": 8080, "proto": "tcp"},
		{"port": 9100, "proto": "udp"},
	}
	args := mustArgs(t, map[string]any{"ports": ports})

	t.Run("firewalld", func(t *testing.T) {
		var fwRec cmdRecorder
		firewallCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
			fwRec.calls = append(fwRec.calls, append([]string(nil), args...))
			if len(args) > 0 && args[0] == "--state" {
				return []byte("running\n"), nil
			}
			return nil, nil
		}
		ufwCmdFn = func(context.Context, ...string) ([]byte, error) {
			t.Error("ufw called while firewalld is active")
			return nil, errors.New("unexpected ufw call")
		}
		raw, err := NewFirewallOpen().Execute(context.Background(), args, nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			Backend string     `json:"backend"`
			Opened  []portSpec `json:"opened"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if res.Backend != "firewalld" || len(res.Opened) != 2 {
			t.Errorf("result = %+v, want backend=firewalld with 2 opened ports", res)
		}
		want := [][]string{
			{"--state"},
			{"--permanent", "--add-port=8080/tcp"},
			{"--permanent", "--add-port=9100/udp"},
			{"--reload"},
		}
		if len(fwRec.calls) != len(want) {
			t.Fatalf("firewall-cmd calls = %q, want %q", fwRec.calls, want)
		}
		for i, w := range want {
			if !slices.Equal(fwRec.calls[i], w) {
				t.Errorf("firewall-cmd call %d = %q, want %q", i, fwRec.calls[i], w)
			}
		}
		for _, call := range fwRec.calls {
			for _, arg := range call {
				if strings.Contains(arg, "9999") {
					t.Errorf("undeclared port opened: %q", arg)
				}
			}
		}
	})

	t.Run("ufw", func(t *testing.T) {
		var ufwRec cmdRecorder
		firewallCmdFn = func(context.Context, ...string) ([]byte, error) {
			return nil, errors.New("FirewallD is not running")
		}
		ufwCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
			ufwRec.calls = append(ufwRec.calls, append([]string(nil), args...))
			if len(args) > 0 && args[0] == "status" {
				return []byte("Status: active\n"), nil
			}
			return nil, nil
		}
		raw, err := NewFirewallOpen().Execute(context.Background(), args, nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			Backend string     `json:"backend"`
			Opened  []portSpec `json:"opened"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if res.Backend != "ufw" || len(res.Opened) != 2 {
			t.Errorf("result = %+v, want backend=ufw with 2 opened ports", res)
		}
		want := [][]string{
			{"status"},
			{"allow", "8080/tcp"},
			{"allow", "9100/udp"},
		}
		if len(ufwRec.calls) != len(want) {
			t.Fatalf("ufw calls = %q, want %q", ufwRec.calls, want)
		}
		for i, w := range want {
			if !slices.Equal(ufwRec.calls[i], w) {
				t.Errorf("ufw call %d = %q, want %q", i, ufwRec.calls[i], w)
			}
		}
	})
}

func TestFirewallNoBackend(t *testing.T) {
	stubBaselineLinux(t)
	origFW, origUFW := firewallCmdFn, ufwCmdFn
	t.Cleanup(func() { firewallCmdFn, ufwCmdFn = origFW, origUFW })
	firewallCmdFn = func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("FirewallD is not running")
	}
	ufwCmdFn = func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("ufw: command not found")
	}
	var lines []string
	raw, err := NewFirewallOpen().Execute(context.Background(), mustArgs(t, map[string]any{
		"ports": []map[string]any{{"port": 8080, "proto": "tcp"}},
	}), func(line string) { lines = append(lines, line) })
	if err != nil {
		t.Fatalf("Execute with no backend should not error, got: %v", err)
	}
	var res struct {
		Backend string     `json:"backend"`
		Opened  []portSpec `json:"opened"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if res.Backend != "none" || len(res.Opened) != 0 {
		t.Errorf("result = %+v, want backend=none opened=[]", res)
	}
	if len(lines) == 0 {
		t.Error("expected a hint line when no backend is present")
	}
}

func TestFirewallArgsValidation(t *testing.T) {
	stubBaselineLinux(t)
	cases := []struct {
		name string
		port any
	}{
		{"port zero", map[string]any{"port": 0, "proto": "tcp"}},
		{"port too large", map[string]any{"port": 65536, "proto": "tcp"}},
		{"negative port", map[string]any{"port": -1, "proto": "tcp"}},
		{"bad proto", map[string]any{"port": 80, "proto": "icmp"}},
		{"empty proto", map[string]any{"port": 80}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := mustArgs(t, map[string]any{"ports": []any{tc.port}})
			if _, err := NewFirewallOpen().Execute(context.Background(), args, nil); err == nil {
				t.Errorf("firewall.open accepted invalid port spec %v", tc.port)
			}
		})
	}
}

func TestSelinuxCheckNeverModifies(t *testing.T) {
	stubBaselineLinux(t)
	dir := t.TempDir()
	enforce := filepath.Join(dir, "enforce")
	origPath := selinuxEnforcePath
	selinuxEnforcePath = enforce
	t.Cleanup(func() { selinuxEnforcePath = origPath })

	// Record EVERY command injection point in the package; selinux.check
	// must not invoke any of them (in particular never setenforce).
	var rec cmdRecorder
	origCR, origSO, origFW, origUFW, origLS, origBLK :=
		chronyRestartFn, swapoffFn, firewallCmdFn, ufwCmdFn, lsblkCmdFn, blkidCmdFn
	t.Cleanup(func() {
		chronyRestartFn, swapoffFn, firewallCmdFn, ufwCmdFn, lsblkCmdFn, blkidCmdFn =
			origCR, origSO, origFW, origUFW, origLS, origBLK
	})
	chronyRestartFn = func(ctx context.Context) ([]byte, error) { return rec.fn(ctx) }
	swapoffFn = func(ctx context.Context) ([]byte, error) { return rec.fn(ctx) }
	firewallCmdFn = rec.fn
	ufwCmdFn = rec.fn
	lsblkCmdFn = rec.fn
	blkidCmdFn = rec.fn

	cases := []struct {
		name    string
		seed    *string
		status  string
		warning bool
	}{
		{"enforcing", strPtr("1\n"), "enforcing", true},
		{"permissive", strPtr("0\n"), "permissive", false},
		{"disabled (file absent)", nil, "disabled", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec.calls = nil
			if tc.seed != nil {
				seedFile(t, enforce, *tc.seed)
			} else if err := os.Remove(enforce); err != nil && !os.IsNotExist(err) {
				t.Fatalf("remove enforce: %v", err)
			}
			raw, err := NewSelinuxCheck().Execute(context.Background(), mustArgs(t, map[string]any{}), nil)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			var res struct {
				Status  string `json:"status"`
				Warning bool   `json:"warning"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				t.Fatalf("unmarshal result: %v", err)
			}
			if res.Status != tc.status || res.Warning != tc.warning {
				t.Errorf("result = %+v, want status=%s warning=%v", res, tc.status, tc.warning)
			}
			if len(rec.calls) != 0 {
				t.Errorf("selinux.check ran commands %q, want none (read-only)", rec.calls)
			}
			for _, call := range rec.calls {
				for _, arg := range call {
					if strings.Contains(arg, "setenforce") {
						t.Errorf("selinux.check ran setenforce: %q", call)
					}
				}
			}
			if tc.seed != nil {
				if got := fileContent(t, enforce); got != *tc.seed {
					t.Errorf("enforce file modified: %q, want %q", got, *tc.seed)
				}
			}
		})
	}
}

func strPtr(s string) *string { return &s }

func TestDiskIdentifyReadOnly(t *testing.T) {
	stubBaselineLinux(t)
	origLS, origBLK := lsblkCmdFn, blkidCmdFn
	origCR, origSO, origFW, origUFW := chronyRestartFn, swapoffFn, firewallCmdFn, ufwCmdFn
	t.Cleanup(func() {
		lsblkCmdFn, blkidCmdFn = origLS, origBLK
		chronyRestartFn, swapoffFn, firewallCmdFn, ufwCmdFn = origCR, origSO, origFW, origUFW
	})
	// Any write-capable command invocation fails the test: disk.identify
	// must be report-only.
	var writeRec cmdRecorder
	chronyRestartFn = func(ctx context.Context) ([]byte, error) { return writeRec.fn(ctx) }
	swapoffFn = func(ctx context.Context) ([]byte, error) { return writeRec.fn(ctx) }
	firewallCmdFn = writeRec.fn
	ufwCmdFn = writeRec.fn

	t.Run("mixed disks", func(t *testing.T) {
		writeRec.calls = nil
		var lsblkRec, blkidRec cmdRecorder
		// sda: partitioned (children with fs) → excluded
		// sdb: filesystem in lsblk → excluded
		// sdc: clean whole disk → reported
		// sdd: removable → excluded; sde: read-only → excluded
		// sdf: lsblk shows no fs but blkid finds one → excluded
		// sr0: rom, sdc1: partition → never reported
		const lsblkJSON = `{"blockdevices":[
			{"name":"sda","type":"disk","size":107374182400,"ro":false,"rm":false,"fstype":null,
			 "children":[{"name":"sda1","type":"part","size":1073741824,"ro":false,"rm":false,"fstype":"ext4"}]},
			{"name":"sdb","type":"disk","size":214748364800,"ro":false,"rm":false,"fstype":"ext4"},
			{"name":"sdc","type":"disk","size":322122547200,"ro":false,"rm":false,"fstype":null},
			{"name":"sdd","type":"disk","size":429496729600,"ro":false,"rm":true,"fstype":null},
			{"name":"sde","type":"disk","size":536870912000,"ro":true,"rm":false,"fstype":null},
			{"name":"sdf","type":"disk","size":644245094400,"ro":false,"rm":false,"fstype":null},
			{"name":"sr0","type":"rom","size":1073741824,"ro":true,"rm":true,"fstype":"iso9660"},
			{"name":"sdc1","type":"part","size":1073741824,"ro":false,"rm":false,"fstype":"xfs"}
		]}`
		lsblkCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
			lsblkRec.calls = append(lsblkRec.calls, append([]string(nil), args...))
			return []byte(lsblkJSON), nil
		}
		blkidCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
			blkidRec.calls = append(blkidRec.calls, append([]string(nil), args...))
			dev := args[len(args)-1]
			switch dev {
			case "/dev/sdc":
				return nil, nil // no filesystem found
			case "/dev/sdf":
				return []byte(`/dev/sdf: UUID="abcd-1234" TYPE="xfs"`), nil
			default:
				t.Errorf("blkid probed unexpected device %q", dev)
				return nil, nil
			}
		}
		raw, err := NewDiskIdentify().Execute(context.Background(), mustArgs(t, map[string]any{}), nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			EmptyDisks []struct {
				Name      string `json:"name"`
				SizeBytes int64  `json:"size_bytes"`
			} `json:"empty_disks"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if len(res.EmptyDisks) != 1 || res.EmptyDisks[0].Name != "sdc" || res.EmptyDisks[0].SizeBytes != 322122547200 {
			t.Errorf("empty_disks = %+v, want only sdc (322122547200 bytes)", res.EmptyDisks)
		}
		// Only lsblk and blkid ran; no write-capable command at all.
		if len(writeRec.calls) != 0 {
			t.Errorf("disk.identify ran write commands %q, want none", writeRec.calls)
		}
		if len(lsblkRec.calls) != 1 {
			t.Errorf("lsblk calls = %d, want 1", len(lsblkRec.calls))
		}
		if len(blkidRec.calls) != 2 {
			t.Errorf("blkid calls = %q, want probes of sdc and sdf only", blkidRec.calls)
		}
		for _, call := range append(lsblkRec.calls, blkidRec.calls...) {
			for _, arg := range call {
				if arg == "dd" || arg == "fdisk" || arg == "parted" || arg == "wipefs" ||
					arg == "setenforce" || strings.HasPrefix(arg, "mkfs") {
					t.Errorf("disk.identify ran destructive command arg %q", arg)
				}
			}
		}
	})

	t.Run("string flags and sizes", func(t *testing.T) {
		writeRec.calls = nil
		// Older lsblk emits "0"/"1" strings for ro/rm and string sizes.
		const lsblkJSON = `{"blockdevices":[
			{"name":"sdz","type":"disk","size":"1000","ro":"0","rm":"0","fstype":null},
			{"name":"sdy","type":"disk","size":"2000","ro":"0","rm":"1","fstype":null}
		]}`
		lsblkCmdFn = func(context.Context, ...string) ([]byte, error) { return []byte(lsblkJSON), nil }
		blkidCmdFn = func(context.Context, ...string) ([]byte, error) { return nil, nil }
		raw, err := NewDiskIdentify().Execute(context.Background(), mustArgs(t, map[string]any{}), nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			EmptyDisks []struct {
				Name      string `json:"name"`
				SizeBytes int64  `json:"size_bytes"`
			} `json:"empty_disks"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if len(res.EmptyDisks) != 1 || res.EmptyDisks[0].Name != "sdz" || res.EmptyDisks[0].SizeBytes != 1000 {
			t.Errorf("empty_disks = %+v, want only sdz (1000 bytes)", res.EmptyDisks)
		}
		if len(writeRec.calls) != 0 {
			t.Errorf("disk.identify ran write commands %q, want none", writeRec.calls)
		}
	})
}

func TestBaselineTimeNetUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("unsupported-platform path only exists on non-linux")
	}
	cases := []struct {
		m    Module
		args any
	}{
		{NewTimeSync(), map[string]any{"servers": []string{"ntp.example.com"}}},
		{NewSwapOff(), map[string]any{}},
		{NewFirewallOpen(), map[string]any{"ports": []map[string]any{{"port": 8080, "proto": "tcp"}}}},
	}
	for _, tc := range cases {
		_, err := tc.m.Execute(context.Background(), mustArgs(t, tc.args), nil)
		if !errors.Is(err, ErrUnsupportedPlatform) {
			t.Errorf("%s Execute = %v, want ErrUnsupportedPlatform", tc.m.Name(), err)
		}
	}
}

// The two read-only modules report "not applicable" on non-Linux instead
// of failing, so dry-run baseline tasks work on development machines.
func TestBaselineReadOnlyNonLinuxStub(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("stub path only exists on non-linux")
	}
	raw, err := NewSelinuxCheck().Execute(context.Background(), mustArgs(t, map[string]any{}), nil)
	if err != nil {
		t.Fatalf("selinux.check Execute: %v", err)
	}
	var sel struct {
		Status  string `json:"status"`
		Warning bool   `json:"warning"`
	}
	if err := json.Unmarshal(raw, &sel); err != nil {
		t.Fatalf("unmarshal selinux result: %v", err)
	}
	if sel.Status != "disabled" || sel.Warning {
		t.Errorf("selinux.check stub = %+v, want disabled/no warning", sel)
	}

	raw, err = NewDiskIdentify().Execute(context.Background(), mustArgs(t, map[string]any{}), nil)
	if err != nil {
		t.Fatalf("disk.identify Execute: %v", err)
	}
	var disks struct {
		EmptyDisks []struct {
			Name      string `json:"name"`
			SizeBytes int64  `json:"size_bytes"`
		} `json:"empty_disks"`
	}
	if err := json.Unmarshal(raw, &disks); err != nil {
		t.Fatalf("unmarshal disk result: %v", err)
	}
	if disks.EmptyDisks == nil || len(disks.EmptyDisks) != 0 {
		t.Errorf("disk.identify stub = %+v, want empty non-nil list", disks)
	}
}
