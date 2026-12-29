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

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// runProbe executes a single item and returns its outcome.
func runProbe(t *testing.T, typ, args string) *agentv1.ProbeOutcome {
	t.Helper()
	res := Run(context.Background(), &agentv1.ProbeRequest{
		Items: []*agentv1.ProbeItem{{Id: "p1", Type: typ, Args: []byte(args)}},
	})
	if len(res.Outcomes) != 1 {
		t.Fatalf("Run returned %d outcomes, want 1", len(res.Outcomes))
	}
	return res.Outcomes[0]
}

// The mock helpers swap a package hook and restore it on cleanup. Tests
// must not use t.Parallel: the hooks are shared package state.

func mockStatfs(t *testing.T, fn func(string) (uint64, error)) {
	t.Helper()
	old := statfsFn
	statfsFn = fn
	t.Cleanup(func() { statfsFn = old })
}

func mockUname(t *testing.T, fn func() (string, error)) {
	t.Helper()
	old := unameFn
	unameFn = fn
	t.Cleanup(func() { unameFn = old })
}

func mockCgroupExists(t *testing.T, fn func(string) (bool, error)) {
	t.Helper()
	old := cgroupExistsFn
	cgroupExistsFn = fn
	t.Cleanup(func() { cgroupExistsFn = old })
}

func mockPackageInstalled(t *testing.T, fn func(string) (bool, error)) {
	t.Helper()
	old := packageInstalledFn
	packageInstalledFn = fn
	t.Cleanup(func() { packageInstalledFn = old })
}

func TestPortFree(t *testing.T) {
	// Occupy a port with a wildcard listen, matching the probe's bind.
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	args := fmt.Sprintf(`{"port":%d}`, port)

	if out := runProbe(t, "port_free", args); out.Ok {
		t.Errorf("occupied port %d: ok=true, want false (message %q)", port, out.Message)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	if out := runProbe(t, "port_free", args); !out.Ok {
		t.Errorf("released port %d: ok=false, want true (message %q)", port, out.Message)
	}
	if out := runProbe(t, "port_free", fmt.Sprintf(`{"port":"%d"}`, port)); !out.Ok {
		t.Errorf("string port %d: ok=false, want true (message %q)", port, out.Message)
	}

	for _, bad := range []string{`{"port":0}`, `{"port":70000}`, `{"port":`, `{}`} {
		if out := runProbe(t, "port_free", bad); out.Ok {
			t.Errorf("port_free args %s: ok=true, want false", bad)
		}
	}
}

func TestDiskFreeParsesUnits(t *testing.T) {
	const gi = 1024 * 1024 * 1024
	cases := []struct {
		name   string
		avail  uint64
		min    string
		wantOk bool
		noCall bool // invalid min must be rejected before statfs is called
	}{
		{"30Gi exact boundary", 30 * gi, "30Gi", true, false},
		{"30Gi one byte short", 30*gi - 1, "30Gi", false, false},
		{"30Gi plus one", 30*gi + 1, "30Gi", true, false},
		{"Ki boundary", 1024, "1Ki", true, false},
		{"Ki short", 1023, "1Ki", false, false},
		{"Mi boundary", 1024 * 1024, "1Mi", true, false},
		{"Gi boundary", gi, "1Gi", true, false},
		{"G alias", gi, "1G", true, false},
		{"GB alias", gi, "1GB", true, false},
		{"GiB alias", gi, "1GiB", true, false},
		{"lowercase m alias", 512 * 1024 * 1024, "512m", true, false},
		{"Ti boundary", 1024 * gi, "1Ti", true, false},
		{"plain bytes", 512, "512", true, false},
		{"plain bytes short", 511, "512", false, false},
		{"fractional", gi + gi/2, "1.5Gi", true, false},
		{"zero min", 0, "0", true, false},
		{"invalid unit", gi, "30Xi", false, true},
		{"invalid number", gi, "abc", false, true},
		{"negative", gi, "-1Gi", false, true},
		{"empty min", gi, "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			mockStatfs(t, func(path string) (uint64, error) {
				gotPath = path
				return tc.avail, nil
			})
			out := runProbe(t, "disk_free", fmt.Sprintf(`{"path":"/data","min":%q}`, tc.min))
			if out.Ok != tc.wantOk {
				t.Errorf("avail=%d min=%q: ok=%v, want %v (message %q)", tc.avail, tc.min, out.Ok, tc.wantOk, out.Message)
			}
			if tc.noCall && gotPath != "" {
				t.Errorf("invalid min %q: statfsFn called with %q, want no call", tc.min, gotPath)
			}
			if !tc.noCall && gotPath != "/data" {
				t.Errorf("statfsFn called with %q, want /data", gotPath)
			}
		})
	}

	t.Run("missing path arg", func(t *testing.T) {
		mockStatfs(t, func(string) (uint64, error) {
			t.Error("statfsFn must not be called without a path")
			return 0, nil
		})
		if out := runProbe(t, "disk_free", `{"min":"1Gi"}`); out.Ok {
			t.Errorf("missing path: ok=true, want false")
		}
	})

	t.Run("statfs error fails", func(t *testing.T) {
		mockStatfs(t, func(string) (uint64, error) {
			return 0, errors.New("statfs /nope: no such file or directory")
		})
		out := runProbe(t, "disk_free", `{"path":"/nope","min":"1Gi"}`)
		if out.Ok {
			t.Errorf("statfs error: ok=true, want false")
		}
		if !strings.Contains(out.Message, "no such file") {
			t.Errorf("message %q does not carry the statfs error", out.Message)
		}
	})

	t.Run("unsupported platform skips", func(t *testing.T) {
		mockStatfs(t, func(string) (uint64, error) { return 0, errUnsupportedPlatform })
		out := runProbe(t, "disk_free", `{"path":"/data","min":"1Gi"}`)
		if !out.Ok || !strings.Contains(out.Message, "非 Linux") {
			t.Errorf("unsupported: ok=%v message=%q, want ok with skip notice", out.Ok, out.Message)
		}
	})
}

func TestKernelConstraint(t *testing.T) {
	cases := []struct {
		release    string
		constraint string
		wantOk     bool
	}{
		{"5.15.0-91-generic", ">=4.18", true},
		{"4.18.0-513.el8.x86_64", ">=4.18", true},
		{"3.10.0-1160.el7.x86_64", ">=4.18", false},
		{"4.18.0", ">4.18", false},
		{"4.19.0", ">4.18", true},
		{"4.18.0", "<=4.18", true},
		{"4.19.0", "<=4.18", false},
		{"4.18.0", "<5.0", true},
		{"5.15.0", "<5.0", false},
		{"4.18.0-1", "=4.18", true},
		{"4.18.0-1", "==4.18", true},
		{"4.19.0", "=4.18", false},
		{"4.9.0", ">=4.18", false},
		{"5.0.0", ">=4.18", true},
		{"6.1.0", ">=5.15", true},
		{"5.15.0", ">=5.16", false},
	}
	for _, tc := range cases {
		t.Run(tc.release+" "+tc.constraint, func(t *testing.T) {
			mockUname(t, func() (string, error) { return tc.release, nil })
			out := runProbe(t, "kernel", fmt.Sprintf(`{"constraint":%q}`, tc.constraint))
			if out.Ok != tc.wantOk {
				t.Errorf("release=%q constraint=%q: ok=%v, want %v (message %q)",
					tc.release, tc.constraint, out.Ok, tc.wantOk, out.Message)
			}
		})
	}

	for _, bad := range []string{`{"constraint":"~=4.18"}`, `{"constraint":">="}`, `{"constraint":"4.18"}`, `{}`} {
		if out := runProbe(t, "kernel", bad); out.Ok {
			t.Errorf("kernel args %s: ok=true, want false", bad)
		}
	}

	t.Run("uname error fails", func(t *testing.T) {
		mockUname(t, func() (string, error) { return "", errors.New("uname failed") })
		if out := runProbe(t, "kernel", `{"constraint":">=4.18"}`); out.Ok {
			t.Errorf("uname error: ok=true, want false")
		}
	})

	t.Run("unparsable release fails", func(t *testing.T) {
		mockUname(t, func() (string, error) { return "unknown", nil })
		if out := runProbe(t, "kernel", `{"constraint":">=4.18"}`); out.Ok {
			t.Errorf("unparsable release: ok=true, want false")
		}
	})

	t.Run("unsupported platform skips", func(t *testing.T) {
		mockUname(t, func() (string, error) { return "", errUnsupportedPlatform })
		out := runProbe(t, "kernel", `{"constraint":">=4.18"}`)
		if !out.Ok || !strings.Contains(out.Message, "非 Linux") {
			t.Errorf("unsupported: ok=%v message=%q, want ok with skip notice", out.Ok, out.Message)
		}
	})
}

func TestCgroupDetection(t *testing.T) {
	cases := []struct {
		name   string
		exists map[string]bool
		mode   string
		wantOk bool
		wantIn string // substring expected in the message on success
	}{
		{"v2 with v2_or_v1", map[string]bool{cgroupV2Marker: true}, "v2_or_v1", true, "v2"},
		{"v1 with v2_or_v1", map[string]bool{cgroupV1Marker: true}, "v2_or_v1", true, "v1"},
		{"none with v2_or_v1", map[string]bool{}, "v2_or_v1", false, ""},
		{"v2 exact", map[string]bool{cgroupV2Marker: true}, "v2", true, "v2"},
		{"v2 host asked v1", map[string]bool{cgroupV2Marker: true}, "v1", false, ""},
		{"v1 exact", map[string]bool{cgroupV1Marker: true}, "v1", true, "v1"},
		{"v1 host asked v2", map[string]bool{cgroupV1Marker: true}, "v2", false, ""},
		{"default mode is v2_or_v1", map[string]bool{cgroupV1Marker: true}, "", true, "v1"},
		{"unknown mode", map[string]bool{cgroupV2Marker: true}, "v3", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mockCgroupExists(t, func(path string) (bool, error) { return tc.exists[path], nil })
			out := runProbe(t, "cgroup", fmt.Sprintf(`{"mode":%q}`, tc.mode))
			if out.Ok != tc.wantOk {
				t.Errorf("ok=%v, want %v (message %q)", out.Ok, tc.wantOk, out.Message)
			}
			if tc.wantOk && !strings.Contains(out.Message, tc.wantIn) {
				t.Errorf("message %q does not mention %q", out.Message, tc.wantIn)
			}
		})
	}

	t.Run("check error fails", func(t *testing.T) {
		mockCgroupExists(t, func(string) (bool, error) { return false, errors.New("permission denied") })
		if out := runProbe(t, "cgroup", `{"mode":"v2_or_v1"}`); out.Ok {
			t.Errorf("check error: ok=true, want false")
		}
	})

	t.Run("unsupported platform skips", func(t *testing.T) {
		mockCgroupExists(t, func(string) (bool, error) { return false, errUnsupportedPlatform })
		out := runProbe(t, "cgroup", `{"mode":"v2_or_v1"}`)
		if !out.Ok || !strings.Contains(out.Message, "非 Linux") {
			t.Errorf("unsupported: ok=%v message=%q, want ok with skip notice", out.Ok, out.Message)
		}
	})
}

func TestConflicts(t *testing.T) {
	installed := map[string]bool{"docker-ce": true}
	var queried []string
	mockPackageInstalled(t, func(name string) (bool, error) {
		queried = append(queried, name)
		return installed[name], nil
	})

	t.Run("installed package fails and is named", func(t *testing.T) {
		out := runProbe(t, "conflicts", `{"packages":["docker-ce","podman-docker"]}`)
		if out.Ok {
			t.Fatalf("ok=true, want false (message %q)", out.Message)
		}
		if !strings.Contains(out.Message, "docker-ce") {
			t.Errorf("message %q does not name docker-ce", out.Message)
		}
		if strings.Contains(out.Message, "podman-docker") {
			t.Errorf("message %q names the absent package podman-docker", out.Message)
		}
	})

	t.Run("absent packages pass", func(t *testing.T) {
		if out := runProbe(t, "conflicts", `{"packages":["podman-docker"]}`); !out.Ok {
			t.Errorf("ok=false, want true (message %q)", out.Message)
		}
	})

	t.Run("empty list passes", func(t *testing.T) {
		if out := runProbe(t, "conflicts", `{"packages":[]}`); !out.Ok {
			t.Errorf("ok=false, want true (message %q)", out.Message)
		}
	})

	if len(queried) != 3 {
		t.Errorf("packageInstalledFn queried %v, want all three package names", queried)
	}

	t.Run("check error fails", func(t *testing.T) {
		mockPackageInstalled(t, func(string) (bool, error) { return false, errors.New("neither rpm nor dpkg found") })
		out := runProbe(t, "conflicts", `{"packages":["docker-ce"]}`)
		if out.Ok {
			t.Errorf("check error: ok=true, want false")
		}
		if !strings.Contains(out.Message, "docker-ce") {
			t.Errorf("message %q does not name the unchecked package", out.Message)
		}
	})
}

func TestClockAlwaysOK(t *testing.T) {
	for _, args := range []string{`{}`, ``} {
		if out := runProbe(t, "clock", args); !out.Ok {
			t.Errorf("clock args %q: ok=false, want true (message %q)", args, out.Message)
		}
	}
}

func TestHTTPProbe(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method %s, want GET", r.Method)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer okSrv.Close()
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()

	if out := runProbe(t, "http", fmt.Sprintf(`{"url":%q}`, okSrv.URL)); !out.Ok {
		t.Errorf("2xx server: ok=false, want true (message %q)", out.Message)
	}
	if out := runProbe(t, "http", fmt.Sprintf(`{"url":%q}`, badSrv.URL)); out.Ok {
		t.Errorf("500 server: ok=true, want false")
	}
	if out := runProbe(t, "http", `{"url":""}`); out.Ok {
		t.Errorf("empty url: ok=true, want false")
	}

	// A closed listener's address guarantees connection refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadURL := "http://" + ln.Addr().String()
	_ = ln.Close()
	if out := runProbe(t, "http", fmt.Sprintf(`{"url":%q}`, deadURL)); out.Ok {
		t.Errorf("unreachable url: ok=true, want false")
	}
}

func TestProbeResultCarriesAgentTime(t *testing.T) {
	before := time.Now().UnixMilli()
	res := Run(context.Background(), &agentv1.ProbeRequest{
		Items: []*agentv1.ProbeItem{{Id: "c1", Type: "clock", Args: []byte(`{}`)}},
	})
	after := time.Now().UnixMilli()
	if res == nil {
		t.Fatal("Run returned nil")
	}
	if res.AgentTime < before || res.AgentTime > after {
		t.Errorf("AgentTime=%d outside [%d, %d]", res.AgentTime, before, after)
	}
	if len(res.Outcomes) != 1 || res.Outcomes[0].Id != "c1" || !res.Outcomes[0].Ok {
		t.Errorf("unexpected outcomes: %v", res.Outcomes)
	}
}

func TestProbeItemFailureIsolated(t *testing.T) {
	mockStatfs(t, func(string) (uint64, error) { return 1024, nil })
	req := &agentv1.ProbeRequest{Items: []*agentv1.ProbeItem{
		{Id: "bad-json", Type: "port_free", Args: []byte(`{"port":`)},
		{Id: "clock", Type: "clock", Args: []byte(`{}`)},
		{Id: "unknown", Type: "no_such_type", Args: []byte(`{}`)},
		{Id: "disk", Type: "disk_free", Args: []byte(`{"path":"/data","min":"1Ki"}`)},
	}}
	res := Run(context.Background(), req)
	if len(res.Outcomes) != len(req.Items) {
		t.Fatalf("got %d outcomes, want %d", len(res.Outcomes), len(req.Items))
	}
	wantOK := []bool{false, true, false, true}
	for i, out := range res.Outcomes {
		if out.Id != req.Items[i].Id {
			t.Errorf("outcome[%d].Id=%q, want %q", i, out.Id, req.Items[i].Id)
		}
		if out.Ok != wantOK[i] {
			t.Errorf("outcome[%d] (%s): ok=%v, want %v (message %q)", i, out.Id, out.Ok, wantOK[i], out.Message)
		}
		if out.Ok && out.Message == "" {
			t.Errorf("outcome[%d] (%s): passing outcome has empty message", i, out.Id)
		}
	}
}

func TestRunNilRequest(t *testing.T) {
	res := Run(context.Background(), nil)
	if res == nil {
		t.Fatal("Run(nil) returned nil")
	}
	if res.AgentTime <= 0 || len(res.Outcomes) != 0 {
		t.Errorf("Run(nil) = %+v, want empty outcomes with a timestamp", res)
	}
}

// TestNonLinuxSystemProbesSkip verifies the real (unmocked) stubs on
// non-Linux platforms: system probes pass with a skip notice.
func TestNonLinuxSystemProbesSkip(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux runs the real system probes")
	}
	cases := []struct{ typ, args string }{
		{"disk_free", `{"path":"/data","min":"1Gi"}`},
		{"kernel", `{"constraint":">=4.18"}`},
		{"cgroup", `{"mode":"v2_or_v1"}`},
	}
	for _, tc := range cases {
		out := runProbe(t, tc.typ, tc.args)
		if !out.Ok || !strings.Contains(out.Message, "非 Linux") {
			t.Errorf("%s on %s: ok=%v message=%q, want ok with skip notice", tc.typ, runtime.GOOS, out.Ok, out.Message)
		}
	}
	// packageInstalledFn reports nothing installed, so conflicts pass.
	if out := runProbe(t, "conflicts", `{"packages":["docker-ce"]}`); !out.Ok {
		t.Errorf("conflicts on %s: ok=false, want true (message %q)", runtime.GOOS, out.Message)
	}
}

func TestDockerReady(t *testing.T) {
	orig := dockerReadyFn
	t.Cleanup(func() { dockerReadyFn = orig })

	t.Run("docker and compose ready", func(t *testing.T) {
		dockerReadyFn = func(context.Context) (string, string, error) { return "27.4.1", "2.31.0", nil }
		out := runProbe(t, "docker_ready", `{}`)
		if !out.Ok || !strings.Contains(out.Message, "27.4.1") || !strings.Contains(out.Message, "2.31.0") {
			t.Fatalf("unexpected outcome: ok=%v msg=%q", out.Ok, out.Message)
		}
	})

	t.Run("missing compose fails by default", func(t *testing.T) {
		dockerReadyFn = func(context.Context) (string, string, error) { return "27.4.1", "", nil }
		out := runProbe(t, "docker_ready", `{}`)
		if out.Ok || !strings.Contains(out.Message, "docker compose") {
			t.Fatalf("expected failure when compose missing, got ok=%v msg=%q", out.Ok, out.Message)
		}
		out2 := runProbe(t, "docker_ready", `{"require_compose":false}`)
		if !out2.Ok {
			t.Fatalf("expected ok when require_compose=false, got msg=%q", out2.Message)
		}
	})

	t.Run("docker daemon unavailable fails", func(t *testing.T) {
		dockerReadyFn = func(context.Context) (string, string, error) { return "", "", errors.New("未找到 docker 命令") }
		out := runProbe(t, "docker_ready", `{}`)
		if out.Ok || !strings.Contains(out.Message, "Docker") {
			t.Fatalf("expected docker failure, got ok=%v msg=%q", out.Ok, out.Message)
		}
	})
}

func TestPolicyManage(t *testing.T) {
	req := &agentv1.ProbeRequest{
		Items: []*agentv1.ProbeItem{
			{Id: "pm-0", Type: "policy_manage", Args: []byte(`{"modules":["docker.pull","compose.up","file.write"]}`)},
		},
	}
	res := RunWithPolicy(context.Background(), req, "monitor", nil)
	if len(res.Outcomes) != 1 || res.Outcomes[0].Ok {
		t.Fatalf("expected monitor mode to fail, got %+v", res.Outcomes)
	}

	res2 := RunWithPolicy(context.Background(), req, "manage", []string{"docker", "file"})
	if len(res2.Outcomes) != 1 || res2.Outcomes[0].Ok || !strings.Contains(res2.Outcomes[0].Message, "compose.up") {
		t.Fatalf("expected missing compose.up failure, got %+v", res2.Outcomes)
	}

	res3 := RunWithPolicy(context.Background(), req, "manage", []string{"docker", "compose", "file"})
	if len(res3.Outcomes) != 1 || !res3.Outcomes[0].Ok {
		t.Fatalf("expected manage mode with allowed modules to pass, got %+v", res3.Outcomes)
	}
}
