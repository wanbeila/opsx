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

// Package probe executes preflight probes on the agent host. Each probe
// item runs independently: a failing item never prevents the remaining
// items from running, and every item produces exactly one outcome.
package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// errUnsupportedPlatform is returned by the non-Linux system hooks; the
// affected probes pass with a skip notice instead of failing, so a
// preflight can still run on development machines.
var errUnsupportedPlatform = errors.New("非 Linux 平台跳过")

// System hooks are package-level variables so tests can mock them on any
// platform. probe_linux.go installs the real implementations;
// probe_other.go installs stubs.
var (
	// statfsFn reports the bytes available to unprivileged users on the
	// filesystem containing path.
	statfsFn func(path string) (availBytes uint64, err error)
	// unameFn reports the kernel release string (e.g. "5.15.0-91-generic").
	unameFn func() (release string, err error)
	// cgroupExistsFn reports whether a cgroup marker path exists.
	cgroupExistsFn func(path string) (exists bool, err error)
	// packageInstalledFn reports whether an OS package is installed
	// (rpm -q / dpkg -s on Linux).
	packageInstalledFn func(name string) (installed bool, err error)
	// dockerReadyFn checks whether Docker daemon and docker compose v2
	// are reachable on the host.
	dockerReadyFn func(ctx context.Context) (dockerVersion string, composeVersion string, err error)
)

// httpTimeout bounds the http probe's GET request.
const httpTimeout = 5 * time.Second

// Run executes every item in req and returns one outcome per item, in
// order. AgentTime is the agent's wall clock in Unix milliseconds; the
// control plane uses it to compute clock skew. Run never returns nil.
func Run(ctx context.Context, req *agentv1.ProbeRequest) *agentv1.ProbeResult {
	return RunWithPolicy(ctx, req, "", nil)
}

// RunWithPolicy is like Run, additionally supplying the agent's current
// policy mode and module allowlist so policy_manage preflight checks can
// verify that the host is authorized to execute deployment steps.
func RunWithPolicy(ctx context.Context, req *agentv1.ProbeRequest, policyMode string, allowedModules []string) *agentv1.ProbeResult {
	res := &agentv1.ProbeResult{AgentTime: time.Now().UnixMilli()}
	for _, item := range req.GetItems() {
		ok, msg := false, ""
		if err := ctx.Err(); err != nil {
			msg = err.Error()
		} else {
			ok, msg = runItem(ctx, item, policyMode, allowedModules)
		}
		res.Outcomes = append(res.Outcomes, &agentv1.ProbeOutcome{
			Id:      item.GetId(),
			Ok:      ok,
			Message: msg,
		})
	}
	return res
}

// runItem dispatches one probe item. Parse and execution errors are
// reported as a failed outcome, never propagated to the caller.
func runItem(ctx context.Context, item *agentv1.ProbeItem, policyMode string, allowedModules []string) (bool, string) {
	switch item.GetType() {
	case "port_free":
		return probePortFree(item.GetArgs())
	case "disk_free":
		return probeDiskFree(item.GetArgs())
	case "kernel":
		return probeKernel(item.GetArgs())
	case "cgroup":
		return probeCgroup(item.GetArgs())
	case "conflicts":
		return probeConflicts(item.GetArgs())
	case "clock":
		// Always ok: the control plane computes skew from AgentTime.
		return true, "agent time reported"
	case "http":
		return probeHTTP(ctx, item.GetArgs())
	case "docker_ready":
		return probeDockerReady(ctx, item.GetArgs())
	case "policy_manage":
		return probePolicyManage(item.GetArgs(), policyMode, allowedModules)
	default:
		return false, fmt.Sprintf("unknown probe type %q", item.GetType())
	}
}

// probePortFree passes when a TCP listen on the port succeeds; the
// listener is closed immediately so the probe itself does not occupy it.
func probePortFree(raw json.RawMessage) (bool, string) {
	var a struct {
		Port any `json:"port"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("port_free: parse args: %v", err)
	}
	var port int
	switch v := a.Port.(type) {
	case float64:
		if v != float64(int(v)) {
			return false, fmt.Sprintf("port_free: invalid port %v", a.Port)
		}
		port = int(v)
	case string:
		p, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return false, fmt.Sprintf("port_free: invalid port %q", v)
		}
		port = p
	default:
		return false, fmt.Sprintf("port_free: invalid port %v", a.Port)
	}
	if port < 1 || port > 65535 {
		return false, fmt.Sprintf("port_free: invalid port %d", port)
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return false, fmt.Sprintf("port %d is in use: %v", port, err)
	}
	_ = ln.Close()
	return true, fmt.Sprintf("port %d is free", port)
}

// probeDiskFree passes when the filesystem containing path has at least
// min bytes available. min accepts Ki/Mi/Gi/Ti suffixes (1024-based) or
// a plain byte count.
func probeDiskFree(raw json.RawMessage) (bool, string) {
	var a struct {
		Path string `json:"path"`
		Min  string `json:"min"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("disk_free: parse args: %v", err)
	}
	if a.Path == "" {
		return false, "disk_free: path is required"
	}
	minBytes, err := parseSize(a.Min)
	if err != nil {
		return false, fmt.Sprintf("disk_free: %v", err)
	}
	avail, err := statfsFn(a.Path)
	if errors.Is(err, errUnsupportedPlatform) {
		return true, errUnsupportedPlatform.Error()
	}
	if err != nil {
		return false, fmt.Sprintf("disk_free: %v", err)
	}
	if avail < minBytes {
		return false, fmt.Sprintf("%s: 剩余可用 %s，低于最低要求 %s", a.Path, formatHumanBytes(avail), a.Min)
	}
	return true, fmt.Sprintf("%s: 剩余可用 %s（>= %s）", a.Path, formatHumanBytes(avail), a.Min)
}

func formatHumanBytes(b uint64) string {
	const (
		ki = 1024.0
		mi = ki * 1024
		gi = mi * 1024
		ti = gi * 1024
	)
	fb := float64(b)
	switch {
	case fb >= ti:
		return fmt.Sprintf("%.1f TiB", fb/ti)
	case fb >= gi:
		return fmt.Sprintf("%.1f GiB", fb/gi)
	case fb >= mi:
		return fmt.Sprintf("%.1f MiB", fb/mi)
	case fb >= ki:
		return fmt.Sprintf("%.1f KiB", fb/ki)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// parseSize parses a human-readable byte size (5Gi, 512Mi, 10G, 1TiB, 1024,
// etc.) using 1024-based binary units. Fractional values are allowed.
func parseSize(s string) (uint64, error) {
	orig := s
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("invalid size %q", orig)
	}
	upper := strings.ToUpper(s)
	mult := float64(1)
	for _, u := range []struct {
		suffix string
		mult   float64
	}{
		{"TIB", 1024 * 1024 * 1024 * 1024},
		{"GIB", 1024 * 1024 * 1024},
		{"MIB", 1024 * 1024},
		{"KIB", 1024},
		{"TI", 1024 * 1024 * 1024 * 1024},
		{"GI", 1024 * 1024 * 1024},
		{"MI", 1024 * 1024},
		{"KI", 1024},
		{"TB", 1024 * 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KB", 1024},
		{"T", 1024 * 1024 * 1024 * 1024},
		{"G", 1024 * 1024 * 1024},
		{"M", 1024 * 1024},
		{"K", 1024},
		{"B", 1},
	} {
		if strings.HasSuffix(upper, u.suffix) {
			mult = u.mult
			s = strings.TrimSpace(s[:len(s)-len(u.suffix)])
			break
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("invalid size %q", orig)
	}
	return uint64(v * mult), nil
}

// probeKernel compares the first two numeric segments of the kernel
// release (e.g. 5.15.0-91 → 5.15) against a constraint such as ">=4.18".
// Supported operators: >= > <= < = (== is accepted as =).
func probeKernel(raw json.RawMessage) (bool, string) {
	var a struct {
		Constraint string `json:"constraint"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("kernel: parse args: %v", err)
	}
	op, want, err := parseKernelConstraint(a.Constraint)
	if err != nil {
		return false, fmt.Sprintf("kernel: %v", err)
	}
	release, err := unameFn()
	if errors.Is(err, errUnsupportedPlatform) {
		return true, errUnsupportedPlatform.Error()
	}
	if err != nil {
		return false, fmt.Sprintf("kernel: %v", err)
	}
	got, err := parseKernelVersion(release)
	if err != nil {
		return false, fmt.Sprintf("kernel: parse release %q: %v", release, err)
	}
	cmp := compareKernelVersion(got, want)
	ok := false
	switch op {
	case ">=":
		ok = cmp >= 0
	case ">":
		ok = cmp > 0
	case "<=":
		ok = cmp <= 0
	case "<":
		ok = cmp < 0
	case "=":
		ok = cmp == 0
	}
	if !ok {
		return false, fmt.Sprintf("kernel %s does not satisfy %s", release, a.Constraint)
	}
	return true, fmt.Sprintf("kernel %s satisfies %s", release, a.Constraint)
}

// kernelVersion is the major.minor pair used for constraint checks.
type kernelVersion struct{ major, minor int }

// parseKernelConstraint splits an operator prefix from the version.
func parseKernelConstraint(s string) (string, kernelVersion, error) {
	s = strings.TrimSpace(s)
	for _, op := range []string{">=", "<=", "==", ">", "<", "="} {
		if strings.HasPrefix(s, op) {
			v, err := parseKernelVersion(strings.TrimSpace(strings.TrimPrefix(s, op)))
			if err != nil {
				return "", kernelVersion{}, fmt.Errorf("invalid constraint %q: %v", s, err)
			}
			if op == "==" {
				op = "="
			}
			return op, v, nil
		}
	}
	return "", kernelVersion{}, fmt.Errorf("invalid constraint %q (want >= > <= < = followed by a version)", s)
}

// parseKernelVersion extracts the first two dot-separated numeric
// segments, ignoring any trailing non-numeric text ("0-91-generic").
// A missing minor segment defaults to 0.
func parseKernelVersion(s string) (kernelVersion, error) {
	var v kernelVersion
	parts := strings.Split(strings.TrimSpace(s), ".")
	major, err := leadingInt(parts[0])
	if err != nil {
		return v, fmt.Errorf("invalid version %q", s)
	}
	v.major = major
	if len(parts) > 1 {
		minor, err := leadingInt(parts[1])
		if err != nil {
			return v, fmt.Errorf("invalid version %q", s)
		}
		v.minor = minor
	}
	return v, nil
}

// leadingInt parses the leading decimal digits of s.
func leadingInt(s string) (int, error) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("no leading number in %q", s)
	}
	return strconv.Atoi(s[:i])
}

// compareKernelVersion orders by major, then minor.
func compareKernelVersion(a, b kernelVersion) int {
	if a.major != b.major {
		if a.major > b.major {
			return 1
		}
		return -1
	}
	if a.minor != b.minor {
		if a.minor > b.minor {
			return 1
		}
		return -1
	}
	return 0
}

// cgroup marker paths: the controllers file only exists on the unified
// (v2) hierarchy; the cpu directory only on the legacy (v1) hierarchy.
const (
	cgroupV2Marker = "/sys/fs/cgroup/cgroup.controllers"
	cgroupV1Marker = "/sys/fs/cgroup/cpu"
)

// probeCgroup detects the cgroup hierarchy and matches it against mode:
// "v2_or_v1" (the default) accepts either, "v2"/"v1" require an exact
// match.
func probeCgroup(raw json.RawMessage) (bool, string) {
	var a struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("cgroup: parse args: %v", err)
	}
	if a.Mode == "" {
		a.Mode = "v2_or_v1"
	}
	if a.Mode != "v2_or_v1" && a.Mode != "v2" && a.Mode != "v1" {
		return false, fmt.Sprintf("cgroup: unknown mode %q (want v2_or_v1, v2 or v1)", a.Mode)
	}
	v2, err := cgroupExistsFn(cgroupV2Marker)
	if errors.Is(err, errUnsupportedPlatform) {
		return true, errUnsupportedPlatform.Error()
	}
	if err != nil {
		return false, fmt.Sprintf("cgroup: %v", err)
	}
	detected := ""
	if v2 {
		detected = "v2"
	} else {
		v1, err := cgroupExistsFn(cgroupV1Marker)
		if errors.Is(err, errUnsupportedPlatform) {
			return true, errUnsupportedPlatform.Error()
		}
		if err != nil {
			return false, fmt.Sprintf("cgroup: %v", err)
		}
		if v1 {
			detected = "v1"
		}
	}
	ok := detected != "" && (a.Mode == "v2_or_v1" || a.Mode == detected)
	if !ok {
		if detected == "" {
			return false, fmt.Sprintf("cgroup: no hierarchy detected (mode %s)", a.Mode)
		}
		return false, fmt.Sprintf("cgroup: detected %s, want %s", detected, a.Mode)
	}
	return true, fmt.Sprintf("cgroup %s detected (mode %s)", detected, a.Mode)
}

// probeConflicts fails when any listed package is installed, naming the
// offenders in the message.
func probeConflicts(raw json.RawMessage) (bool, string) {
	var a struct {
		Packages []string `json:"packages"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("conflicts: parse args: %v", err)
	}
	var installed []string
	for _, name := range a.Packages {
		ok, err := packageInstalledFn(name)
		if err != nil {
			return false, fmt.Sprintf("conflicts: check package %s: %v", name, err)
		}
		if ok {
			installed = append(installed, name)
		}
	}
	if len(installed) > 0 {
		return false, "conflicting packages installed: " + strings.Join(installed, ", ")
	}
	return true, "no conflicting packages installed"
}

// probeHTTP passes on a 2xx response to a GET of url, bounded by
// httpTimeout and the caller's context.
func probeHTTP(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("http: parse args: %v", err)
	}
	if a.URL == "" {
		return false, "http: url is required"
	}
	ctx, cancel := context.WithTimeout(ctx, httpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return false, fmt.Sprintf("http: %v", err)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return false, fmt.Sprintf("http: GET %s: %v", a.URL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, fmt.Sprintf("http: GET %s: status %d", a.URL, resp.StatusCode)
	}
	return true, fmt.Sprintf("http: GET %s: status %d", a.URL, resp.StatusCode)
}

// probeDockerReady verifies that Docker daemon is running and, unless
// require_compose is explicitly false, that `docker compose` v2 is available.
func probeDockerReady(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		RequireCompose *bool `json:"require_compose"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &a); err != nil {
			return false, fmt.Sprintf("docker_ready: parse args: %v", err)
		}
	}
	requireCompose := true
	if a.RequireCompose != nil {
		requireCompose = *a.RequireCompose
	}
	dockerVer, composeVer, err := dockerReadyFn(ctx)
	if errors.Is(err, errUnsupportedPlatform) {
		return true, errUnsupportedPlatform.Error()
	}
	if err != nil {
		return false, fmt.Sprintf("Docker 运行环境未就绪（请先从软件目录安装 Docker 引擎或启动 docker 服务）: %v", err)
	}
	if requireCompose && strings.TrimSpace(composeVer) == "" {
		return false, fmt.Sprintf("已检测到 Docker %s，但缺少 docker compose v2 插件（请安装 docker-compose-plugin）", dockerVer)
	}
	if strings.TrimSpace(composeVer) != "" {
		return true, fmt.Sprintf("Docker %s / Compose %s 已就绪", dockerVer, composeVer)
	}
	return true, fmt.Sprintf("Docker %s 已就绪", dockerVer)
}

// probePolicyManage checks that the agent's local policy permits task
// execution (mode == "manage") and includes every requested module.
func probePolicyManage(raw json.RawMessage, policyMode string, allowedModules []string) (bool, string) {
	var a struct {
		Modules []string `json:"modules"`
	}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &a); err != nil {
			return false, fmt.Sprintf("policy_manage: parse args: %v", err)
		}
	}
	if policyMode == "" {
		// Probe called without policy context (e.g. direct unit test): skip.
		return true, "policy context not provided"
	}
	if policyMode != "manage" {
		return false, fmt.Sprintf("节点当前为 %s（只读）模式，无法执行部署任务；请在主机启用 manage 模式（或在 SSH 纳管时勾选启用部署管理）", policyMode)
	}
	if len(a.Modules) == 0 || len(allowedModules) == 0 {
		return true, "节点已启用 manage 管理模式"
	}
	var missing []string
	for _, want := range a.Modules {
		if !moduleAllowed(want, allowedModules) {
			missing = append(missing, want)
		}
	}
	if len(missing) > 0 {
		return false, fmt.Sprintf("节点本地策略未放行模块: %s", strings.Join(missing, ", "))
	}
	return true, "节点已启用 manage 管理模式且所需模块均已放行"
}

func moduleAllowed(module string, allow []string) bool {
	for _, a := range allow {
		if a == "*" || a == module {
			return true
		}
		if strings.HasPrefix(module, a+".") {
			return true
		}
	}
	return false
}
