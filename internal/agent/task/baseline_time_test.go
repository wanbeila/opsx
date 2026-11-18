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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stubTimePaths redirects the chrony/fstab targets into a temp dir and
// returns the conf and fstab paths.
func stubTimePaths(t *testing.T) (chrony, fstab string) {
	t.Helper()
	dir := t.TempDir()
	chrony = filepath.Join(dir, "chrony.conf")
	fstab = filepath.Join(dir, "fstab")
	origPaths, origFstab := chronyConfPaths, fstabPath
	chronyConfPaths, fstabPath = []string{chrony}, fstab
	t.Cleanup(func() { chronyConfPaths, fstabPath = origPaths, origFstab })
	return chrony, fstab
}

func TestTimeSyncClientAndServe(t *testing.T) {
	stubBaselineLinux(t)
	chrony, _ := stubTimePaths(t)

	var restarts int
	origRestart := chronyRestartFn
	t.Cleanup(func() { chronyRestartFn = origRestart })
	chronyRestartFn = func(context.Context) ([]byte, error) {
		restarts++
		return nil, nil
	}

	const seed = "# operator chrony settings\n"
	seedFile(t, chrony, seed)
	m := NewTimeSync()

	// Client mode: one "server <s> iburst" line per declared server.
	raw, err := m.Execute(context.Background(), mustArgs(t, map[string]any{
		"servers": []string{"ntp1.example.com", "ntp2.example.com"},
	}), nil)
	if err != nil {
		t.Fatalf("client Execute: %v", err)
	}
	var res struct {
		Mode    string   `json:"mode"`
		Servers []string `json:"servers"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal client result: %v", err)
	}
	if res.Mode != "client" || len(res.Servers) != 2 {
		t.Errorf("client result = %+v, want mode=client with 2 servers", res)
	}
	content := fileContent(t, chrony)
	if !strings.HasPrefix(content, seed) {
		t.Errorf("operator chrony content lost: %q", content)
	}
	wantBody := "server ntp1.example.com iburst\nserver ntp2.example.com iburst"
	if body, ok := markerBlockBody(content, "chrony"); !ok || body != wantBody {
		t.Errorf("chrony block body = %q (ok=%v), want %q", body, ok, wantBody)
	}
	if restarts != 1 {
		t.Errorf("chronyd restarts = %d, want 1", restarts)
	}

	// Serve mode (D-30): local stratum 10 + allow <subnet>.
	raw, err = m.Execute(context.Background(), mustArgs(t, map[string]any{
		"serve":        true,
		"allow_subnet": "10.0.0.0/8",
	}), nil)
	if err != nil {
		t.Fatalf("serve Execute: %v", err)
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal serve result: %v", err)
	}
	if res.Mode != "serve" {
		t.Errorf("serve result mode = %q, want serve", res.Mode)
	}
	content = fileContent(t, chrony)
	if !strings.HasPrefix(content, seed) {
		t.Errorf("operator chrony content lost after serve: %q", content)
	}
	if body, ok := markerBlockBody(content, "chrony"); !ok || body != "local stratum 10\nallow 10.0.0.0/8" {
		t.Errorf("serve block body = %q (ok=%v), want local stratum 10 + allow line", body, ok)
	}
	if strings.Contains(content, "server ntp1.example.com") {
		t.Error("client server lines still present after switching to serve mode")
	}
	if restarts != 2 {
		t.Errorf("chronyd restarts = %d, want 2", restarts)
	}

	// Idempotent: a repeated serve run leaves the conf byte-identical.
	if _, err := m.Execute(context.Background(), mustArgs(t, map[string]any{
		"serve":        true,
		"allow_subnet": "10.0.0.0/8",
	}), nil); err != nil {
		t.Fatalf("repeat serve Execute: %v", err)
	}
	if again := fileContent(t, chrony); again != content {
		t.Errorf("chrony conf changed on repeat:\nfirst=%q\nsecond=%q", content, again)
	}
}

func TestTimeSyncProbesConfPath(t *testing.T) {
	stubBaselineLinux(t)
	dir := t.TempDir()
	missing := filepath.Join(dir, "etc-chrony.conf")
	alt := filepath.Join(dir, "chrony", "chrony.conf")
	origPaths, origRestart := chronyConfPaths, chronyRestartFn
	t.Cleanup(func() { chronyConfPaths, chronyRestartFn = origPaths, origRestart })
	chronyConfPaths = []string{missing, alt}
	chronyRestartFn = func(context.Context) ([]byte, error) { return nil, nil }

	if err := os.MkdirAll(filepath.Dir(alt), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	seedFile(t, alt, "# alt path\n")
	if _, err := NewTimeSync().Execute(context.Background(), mustArgs(t, map[string]any{
		"servers": []string{"ntp.example.com"},
	}), nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("first candidate %s should not be created when the second exists", missing)
	}
	if body, ok := markerBlockBody(fileContent(t, alt), "chrony"); !ok || body != "server ntp.example.com iburst" {
		t.Errorf("alt conf block body = %q (ok=%v), want server line", body, ok)
	}
}

func TestSwapOffIdempotent(t *testing.T) {
	stubBaselineLinux(t)
	_, fstab := stubTimePaths(t)

	var swapoffCalls int
	origSwapoff := swapoffFn
	t.Cleanup(func() { swapoffFn = origSwapoff })
	swapoffFn = func(context.Context) ([]byte, error) {
		swapoffCalls++
		return nil, nil
	}

	const seed = "UUID=root / ext4 defaults 0 1\n" +
		"UUID=swap1 none swap sw 0 0\n" +
		"/dev/sdb2 none swap sw 0 0\n" +
		"# comment mentioning swap stays untouched\n" +
		"UUID=data /data xfs defaults 0 2\n"
	seedFile(t, fstab, seed)

	m := NewSwapOff()
	raw, err := m.Execute(context.Background(), mustArgs(t, map[string]any{}), nil)
	if err != nil {
		t.Fatalf("first Execute: %v", err)
	}
	var res struct {
		Disabled bool `json:"disabled"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	if !res.Disabled {
		t.Error("disabled = false, want true")
	}

	first := fileContent(t, fstab)
	want := "UUID=root / ext4 defaults 0 1\n" +
		"# comment mentioning swap stays untouched\n" +
		"UUID=data /data xfs defaults 0 2\n" +
		"# BEGIN opsx-managed swap\n" +
		"# UUID=swap1 none swap sw 0 0\n" +
		"# /dev/sdb2 none swap sw 0 0\n" +
		"# END opsx-managed swap\n"
	if first != want {
		t.Errorf("fstab after first run = %q, want %q", first, want)
	}
	// No active swap line remains outside the marker block.
	rest := RemoveMarkerBlock(first, "swap")
	for _, ln := range strings.Split(rest, "\n") {
		fields := strings.Fields(ln)
		if len(fields) >= 3 && fields[2] == "swap" && !strings.HasPrefix(strings.TrimSpace(ln), "#") {
			t.Errorf("active swap line left outside block: %q", ln)
		}
	}

	// Second run: byte-identical fstab, commented lines not reprocessed.
	if _, err := m.Execute(context.Background(), mustArgs(t, map[string]any{}), nil); err != nil {
		t.Fatalf("second Execute: %v", err)
	}
	if second := fileContent(t, fstab); second != first {
		t.Errorf("fstab changed on second run:\nfirst=%q\nsecond=%q", first, second)
	}
	if swapoffCalls != 2 {
		t.Errorf("swapoff calls = %d, want 2 (once per run)", swapoffCalls)
	}
}

func TestSwapOffNoSwapEntries(t *testing.T) {
	stubBaselineLinux(t)
	_, fstab := stubTimePaths(t)
	origSwapoff := swapoffFn
	t.Cleanup(func() { swapoffFn = origSwapoff })
	swapoffFn = func(context.Context) ([]byte, error) { return nil, nil }

	const seed = "UUID=root / ext4 defaults 0 1\n"
	seedFile(t, fstab, seed)
	if _, err := NewSwapOff().Execute(context.Background(), mustArgs(t, map[string]any{}), nil); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got := fileContent(t, fstab); got != seed {
		t.Errorf("fstab without swap entries modified: %q", got)
	}
}

func TestTimeSyncArgsValidation(t *testing.T) {
	stubBaselineLinux(t)
	stubTimePaths(t)
	cases := []struct {
		name string
		args any
	}{
		{"client without servers", map[string]any{}},
		{"server with space", map[string]any{"servers": []string{"bad server"}}},
		{"server leading dash", map[string]any{"servers": []string{"-flag"}}},
		{"server with comment char", map[string]any{"servers": []string{"ntp#1"}}},
		{"serve without subnet", map[string]any{"serve": true}},
		{"serve subnet without mask", map[string]any{"serve": true, "allow_subnet": "10.0.0.0"}},
		{"serve subnet with space", map[string]any{"serve": true, "allow_subnet": "10.0.0.0/8 x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewTimeSync().Execute(context.Background(), mustArgs(t, tc.args), nil); err == nil {
				t.Errorf("time.sync accepted invalid args %v", tc.args)
			}
		})
	}
}
