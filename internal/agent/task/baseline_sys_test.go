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

// stubBaselineLinux forces the Linux code path so the module logic can
// be exercised on any platform; the real gate is covered by
// TestBaselineUnsupportedPlatform.
func stubBaselineLinux(t *testing.T) {
	t.Helper()
	orig := baselineGOOS
	baselineGOOS = "linux"
	t.Cleanup(func() { baselineGOOS = orig })
}

// stubBaselinePaths redirects the module file targets into a temp dir.
func stubBaselinePaths(t *testing.T) (hosts, sysctl, limits string) {
	t.Helper()
	dir := t.TempDir()
	hosts = filepath.Join(dir, "hosts")
	sysctl = filepath.Join(dir, "99-opsx-sysctl.conf")
	limits = filepath.Join(dir, "99-opsx-limits.conf")
	origHosts, origSysctl, origLimits := hostsPath, sysctlConfPath, limitsConfPath
	hostsPath, sysctlConfPath, limitsConfPath = hosts, sysctl, limits
	t.Cleanup(func() { hostsPath, sysctlConfPath, limitsConfPath = origHosts, origSysctl, origLimits })
	return hosts, sysctl, limits
}

func seedFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("seed %s: %v", path, err)
	}
}

func fileContent(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// cmdRecorder records variadic command invocations and succeeds.
type cmdRecorder struct{ calls [][]string }

func (r *cmdRecorder) fn(_ context.Context, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string(nil), args...))
	return nil, nil
}

func TestBaselineModuleMetadata(t *testing.T) {
	cases := []struct {
		m       Module
		name    string
		timeout time.Duration
	}{
		{NewHostnameSet(), "hostname.set", time.Minute},
		{NewUserCreate(), "user.create", time.Minute},
		{NewSysctlSet(), "sysctl.set", 30 * time.Second},
		{NewUlimitSet(), "ulimit.set", 30 * time.Second},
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

func TestBaselineModulesIdempotent(t *testing.T) {
	stubBaselineLinux(t)
	hosts, sysctl, limits := stubBaselinePaths(t)

	const hostsSeed = "127.0.0.1\tlocalhost\n"
	const sysctlSeed = "# local settings\nvm.swappiness = 10\n"
	seedFile(t, hosts, hostsSeed)
	seedFile(t, sysctl, sysctlSeed)

	var hostnameRec, sysctlRec cmdRecorder
	var useraddCalls [][]string
	var idCalls []string
	origH, origID, origUA, origS, origL := hostnameCmdFn, userIDFn, useraddFn, sysctlCmdFn, lookupHostFn
	t.Cleanup(func() {
		hostnameCmdFn, userIDFn, useraddFn, sysctlCmdFn, lookupHostFn = origH, origID, origUA, origS, origL
	})
	hostnameCmdFn = hostnameRec.fn
	sysctlCmdFn = sysctlRec.fn
	// Model user existence: id fails until useradd creates the account,
	// so the second run exercises the real idempotent skip path.
	existing := make(map[string]bool)
	userIDFn = func(_ context.Context, name string) ([]byte, error) {
		idCalls = append(idCalls, name)
		if existing[name] {
			return []byte("uid=990(" + name + ") gid=990(" + name + ")\n"), nil
		}
		return nil, errors.New("exit status 1")
	}
	useraddFn = func(_ context.Context, args ...string) ([]byte, error) {
		useraddCalls = append(useraddCalls, append([]string(nil), args...))
		existing[args[len(args)-1]] = true
		return nil, nil
	}
	lookupHostFn = func(string) ([]string, error) { return nil, errors.New("no such host") }

	steps := []struct {
		m    Module
		args any
	}{
		{NewHostnameSet(), map[string]string{"hostname": "opsx-node-1"}},
		{NewUserCreate(), map[string]any{"name": "opsx", "uid": 990}},
		{NewSysctlSet(), map[string]string{"key": "net.ipv4.ip_forward", "value": "1"}},
		{NewUlimitSet(), map[string]string{"domain": "*", "type": "soft", "item": "nofile", "value": "65536"}},
	}
	runAll := func() map[string]json.RawMessage {
		results := make(map[string]json.RawMessage)
		for _, s := range steps {
			raw, err := s.m.Execute(context.Background(), mustArgs(t, s.args), nil)
			if err != nil {
				t.Fatalf("%s Execute: %v", s.m.Name(), err)
			}
			results[s.m.Name()] = raw
		}
		return results
	}

	first := runAll()
	snapHosts, snapSysctl, snapLimits := fileContent(t, hosts), fileContent(t, sysctl), fileContent(t, limits)

	var userRes struct {
		Name    string `json:"name"`
		Created bool   `json:"created"`
	}
	if err := json.Unmarshal(first["user.create"], &userRes); err != nil {
		t.Fatalf("unmarshal user result: %v", err)
	}
	if !userRes.Created || userRes.Name != "opsx" {
		t.Errorf("first user.create result = %+v, want created=true name=opsx", userRes)
	}
	var hostRes struct {
		Hostname        string `json:"hostname"`
		HostsEntryAdded bool   `json:"hosts_entry_added"`
	}
	if err := json.Unmarshal(first["hostname.set"], &hostRes); err != nil {
		t.Fatalf("unmarshal hostname result: %v", err)
	}
	if hostRes.Hostname != "opsx-node-1" || !hostRes.HostsEntryAdded {
		t.Errorf("first hostname.set result = %+v, want hostname=opsx-node-1 hosts_entry_added=true", hostRes)
	}

	second := runAll()
	if got := fileContent(t, hosts); got != snapHosts {
		t.Errorf("hosts changed on second run:\nfirst=%q\nsecond=%q", snapHosts, got)
	}
	if got := fileContent(t, sysctl); got != snapSysctl {
		t.Errorf("sysctl conf changed on second run:\nfirst=%q\nsecond=%q", snapSysctl, got)
	}
	if got := fileContent(t, limits); got != snapLimits {
		t.Errorf("limits conf changed on second run:\nfirst=%q\nsecond=%q", snapLimits, got)
	}
	if err := json.Unmarshal(second["user.create"], &userRes); err != nil {
		t.Fatalf("unmarshal second user result: %v", err)
	}
	if userRes.Created {
		t.Error("second user.create result created = true, want false (idempotent skip)")
	}

	// Command counts: hostnamectl and sysctl -w run every time, id runs
	// every time, useradd only on the first run.
	if len(hostnameRec.calls) != 2 {
		t.Errorf("hostnamectl calls = %d, want 2", len(hostnameRec.calls))
	}
	if len(idCalls) != 2 {
		t.Errorf("id calls = %d, want 2", len(idCalls))
	}
	if len(useraddCalls) != 1 {
		t.Fatalf("useradd calls = %d, want 1", len(useraddCalls))
	}
	if want := []string{"--system", "--uid", "990", "opsx"}; !slices.Equal(useraddCalls[0], want) {
		t.Errorf("useradd args = %q, want %q", useraddCalls[0], want)
	}
	if len(sysctlRec.calls) != 2 {
		t.Fatalf("sysctl calls = %d, want 2", len(sysctlRec.calls))
	}
	if want := []string{"-w", "net.ipv4.ip_forward=1"}; !slices.Equal(sysctlRec.calls[0], want) {
		t.Errorf("sysctl args = %q, want %q", sysctlRec.calls[0], want)
	}

	// File contents: operator lines preserved, managed lines in markers.
	wantHosts := hostsSeed + "# BEGIN opsx-managed hostname\n127.0.1.1 opsx-node-1\n# END opsx-managed hostname\n"
	if snapHosts != wantHosts {
		t.Errorf("hosts = %q, want %q", snapHosts, wantHosts)
	}
	wantSysctl := sysctlSeed + "# BEGIN opsx-managed sysctl\nnet.ipv4.ip_forward = 1\n# END opsx-managed sysctl\n"
	if snapSysctl != wantSysctl {
		t.Errorf("sysctl conf = %q, want %q", snapSysctl, wantSysctl)
	}
	wantLimits := "# BEGIN opsx-managed limits\n* soft nofile 65536\n# END opsx-managed limits\n"
	if snapLimits != wantLimits {
		t.Errorf("limits conf = %q, want %q", snapLimits, wantLimits)
	}
}

func TestHostnameHostsFallback(t *testing.T) {
	stubBaselineLinux(t)
	hosts, _, _ := stubBaselinePaths(t)
	const original = "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost\n"

	origH, origL := hostnameCmdFn, lookupHostFn
	t.Cleanup(func() { hostnameCmdFn, lookupHostFn = origH, origL })
	hostnameCmdFn = func(context.Context, ...string) ([]byte, error) { return nil, nil }

	t.Run("resolvable leaves hosts untouched", func(t *testing.T) {
		seedFile(t, hosts, original)
		lookupHostFn = func(string) ([]string, error) { return []string{"10.1.2.3"}, nil }
		raw, err := NewHostnameSet().Execute(context.Background(), mustArgs(t, map[string]string{"hostname": "web-1"}), nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			HostsEntryAdded bool `json:"hosts_entry_added"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if res.HostsEntryAdded {
			t.Error("hosts_entry_added = true, want false for resolvable hostname")
		}
		if got := fileContent(t, hosts); got != original {
			t.Errorf("hosts modified for resolvable hostname: %q", got)
		}
	})

	t.Run("unresolvable appends marker block only", func(t *testing.T) {
		seedFile(t, hosts, original)
		lookupHostFn = func(string) ([]string, error) { return nil, errors.New("no such host") }
		m := NewHostnameSet()
		raw, err := m.Execute(context.Background(), mustArgs(t, map[string]string{"hostname": "web-2"}), nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			HostsEntryAdded bool `json:"hosts_entry_added"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if !res.HostsEntryAdded {
			t.Error("hosts_entry_added = false, want true for unresolvable hostname")
		}
		want := original + "# BEGIN opsx-managed hostname\n127.0.1.1 web-2\n# END opsx-managed hostname\n"
		got := fileContent(t, hosts)
		if got != want {
			t.Errorf("hosts = %q, want %q", got, want)
		}
		if !strings.HasPrefix(got, original) {
			t.Error("original hosts content was modified")
		}
		// Repeat: identical content.
		if _, err := m.Execute(context.Background(), mustArgs(t, map[string]string{"hostname": "web-2"}), nil); err != nil {
			t.Fatalf("second Execute: %v", err)
		}
		if again := fileContent(t, hosts); again != got {
			t.Errorf("hosts changed on repeat: %q", again)
		}
	})
}

func TestUserCreateSkipsExisting(t *testing.T) {
	stubBaselineLinux(t)
	var useraddRec cmdRecorder
	origID, origUA := userIDFn, useraddFn
	t.Cleanup(func() { userIDFn, useraddFn = origID, origUA })
	useraddFn = useraddRec.fn

	t.Run("existing user skipped", func(t *testing.T) {
		useraddRec.calls = nil
		userIDFn = func(context.Context, string) ([]byte, error) {
			return []byte("uid=990(opsx) gid=990(opsx) groups=990(opsx)\n"), nil
		}
		raw, err := NewUserCreate().Execute(context.Background(), mustArgs(t, map[string]string{"name": "opsx"}), nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			Name    string `json:"name"`
			Created bool   `json:"created"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if res.Created || res.Name != "opsx" {
			t.Errorf("result = %+v, want created=false name=opsx", res)
		}
		if len(useraddRec.calls) != 0 {
			t.Errorf("useradd called for existing user: %q", useraddRec.calls)
		}
	})

	t.Run("missing user created with uid", func(t *testing.T) {
		useraddRec.calls = nil
		userIDFn = func(context.Context, string) ([]byte, error) { return nil, errors.New("exit status 1") }
		raw, err := NewUserCreate().Execute(context.Background(), mustArgs(t, map[string]any{"name": "opsx", "uid": 990}), nil)
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res struct {
			Created bool `json:"created"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatalf("unmarshal result: %v", err)
		}
		if !res.Created {
			t.Error("created = false, want true for missing user")
		}
		if want := []string{"--system", "--uid", "990", "opsx"}; len(useraddRec.calls) != 1 || !slices.Equal(useraddRec.calls[0], want) {
			t.Errorf("useradd calls = %q, want [%q]", useraddRec.calls, want)
		}
	})

	t.Run("system defaults to true", func(t *testing.T) {
		useraddRec.calls = nil
		userIDFn = func(context.Context, string) ([]byte, error) { return nil, errors.New("exit status 1") }
		if _, err := NewUserCreate().Execute(context.Background(), mustArgs(t, map[string]string{"name": "opsx2"}), nil); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if want := []string{"--system", "opsx2"}; len(useraddRec.calls) != 1 || !slices.Equal(useraddRec.calls[0], want) {
			t.Errorf("useradd calls = %q, want [%q]", useraddRec.calls, want)
		}
	})

	t.Run("explicit non-system user", func(t *testing.T) {
		useraddRec.calls = nil
		userIDFn = func(context.Context, string) ([]byte, error) { return nil, errors.New("exit status 1") }
		if _, err := NewUserCreate().Execute(context.Background(), mustArgs(t, map[string]any{"name": "opsx3", "system": false}), nil); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if want := []string{"opsx3"}; len(useraddRec.calls) != 1 || !slices.Equal(useraddRec.calls[0], want) {
			t.Errorf("useradd calls = %q, want [%q]", useraddRec.calls, want)
		}
	})
}

func TestBaselineSameEntryReplace(t *testing.T) {
	stubBaselineLinux(t)
	_, sysctl, limits := stubBaselinePaths(t)
	seedFile(t, sysctl, "# keep\n")

	var sysctlRec cmdRecorder
	origS := sysctlCmdFn
	t.Cleanup(func() { sysctlCmdFn = origS })
	sysctlCmdFn = sysctlRec.fn

	sysctlMod := NewSysctlSet()
	for _, kv := range [][2]string{
		{"net.ipv4.ip_forward", "1"},
		{"net.core.somaxconn", "2"},
		{"net.ipv4.ip_forward", "3"}, // same key replaces in place
	} {
		if _, err := sysctlMod.Execute(context.Background(), mustArgs(t, map[string]string{"key": kv[0], "value": kv[1]}), nil); err != nil {
			t.Fatalf("sysctl.set %s: %v", kv[0], err)
		}
	}
	content := fileContent(t, sysctl)
	if !strings.HasPrefix(content, "# keep\n") {
		t.Errorf("operator content lost: %q", content)
	}
	if body, ok := markerBlockBody(content, "sysctl"); !ok || body != "net.ipv4.ip_forward = 3\nnet.core.somaxconn = 2" {
		t.Errorf("sysctl block body = %q (ok=%v), want same-key replaced, other key kept", body, ok)
	}
	if len(sysctlRec.calls) != 3 {
		t.Errorf("sysctl -w calls = %d, want 3", len(sysctlRec.calls))
	}

	ulimitMod := NewUlimitSet()
	for _, entry := range [][4]string{
		{"*", "soft", "nofile", "1024"},
		{"*", "hard", "nofile", "2048"},
		{"*", "soft", "nofile", "4096"}, // same combo replaces in place
	} {
		args := map[string]string{"domain": entry[0], "type": entry[1], "item": entry[2], "value": entry[3]}
		if _, err := ulimitMod.Execute(context.Background(), mustArgs(t, args), nil); err != nil {
			t.Fatalf("ulimit.set %v: %v", entry, err)
		}
	}
	if body, ok := markerBlockBody(fileContent(t, limits), "limits"); !ok || body != "* soft nofile 4096\n* hard nofile 2048" {
		t.Errorf("limits block body = %q (ok=%v), want same-combo replaced, other combo kept", body, ok)
	}
}

func TestBaselineArgsValidation(t *testing.T) {
	stubBaselineLinux(t)
	cases := []struct {
		name string
		m    Module
		args any
	}{
		{"hostname missing", NewHostnameSet(), map[string]string{}},
		{"hostname with space", NewHostnameSet(), map[string]string{"hostname": "bad name"}},
		{"hostname leading dash", NewHostnameSet(), map[string]string{"hostname": "-flag"}},
		{"user name missing", NewUserCreate(), map[string]string{}},
		{"user name leading dash", NewUserCreate(), map[string]string{"name": "-flag"}},
		{"user negative uid", NewUserCreate(), map[string]any{"name": "ok", "uid": -1}},
		{"sysctl value missing", NewSysctlSet(), map[string]string{"key": "a"}},
		{"sysctl key missing", NewSysctlSet(), map[string]string{"value": "1"}},
		{"sysctl key with space", NewSysctlSet(), map[string]string{"key": "a b", "value": "1"}},
		{"sysctl multiline value", NewSysctlSet(), map[string]string{"key": "a", "value": "1\n2"}},
		{"ulimit value missing", NewUlimitSet(), map[string]string{"domain": "*", "type": "soft", "item": "nofile"}},
		{"ulimit bad type", NewUlimitSet(), map[string]string{"domain": "*", "type": "bogus", "item": "nofile", "value": "1"}},
		{"ulimit item with space", NewUlimitSet(), map[string]string{"domain": "*", "type": "soft", "item": "no file", "value": "1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.m.Execute(context.Background(), mustArgs(t, tc.args), nil); err == nil {
				t.Errorf("%s accepted invalid args %v", tc.m.Name(), tc.args)
			}
		})
	}
}

func TestBaselineUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("unsupported-platform path only exists on non-linux")
	}
	cases := []struct {
		m    Module
		args any
	}{
		{NewHostnameSet(), map[string]string{"hostname": "opsx-node-1"}},
		{NewUserCreate(), map[string]string{"name": "opsx"}},
		{NewSysctlSet(), map[string]string{"key": "net.ipv4.ip_forward", "value": "1"}},
		{NewUlimitSet(), map[string]string{"domain": "*", "type": "soft", "item": "nofile", "value": "65536"}},
	}
	for _, tc := range cases {
		_, err := tc.m.Execute(context.Background(), mustArgs(t, tc.args), nil)
		if !errors.Is(err, ErrUnsupportedPlatform) {
			t.Errorf("%s Execute = %v, want ErrUnsupportedPlatform", tc.m.Name(), err)
		}
	}
}
