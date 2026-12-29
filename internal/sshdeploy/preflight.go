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

package sshdeploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
)

// PreflightResult holds the evaluated outcome of one remote preflight item.
type PreflightResult struct {
	ID      string         `json:"id"`
	Type    string         `json:"type"`
	Args    map[string]any `json:"args,omitempty"`
	OK      bool           `json:"ok"`
	Message string         `json:"message"`
}

// Probe executes each preflight item independently over SSH and returns one
// PreflightResult per item in order.
func (c *Client) Probe(ctx context.Context, items []pkgformat.PreflightItem) ([]PreflightResult, error) {
	if c == nil || c.ssh == nil {
		return nil, errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	results := make([]PreflightResult, 0, len(items))
	for i, item := range items {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		var argsMap map[string]any
		if len(item.Args) > 0 && strings.TrimSpace(string(item.Args)) != "null" {
			_ = json.Unmarshal(item.Args, &argsMap)
		}
		ok, msg := c.runProbeItem(ctx, item)
		results = append(results, PreflightResult{
			ID:      fmt.Sprintf("%s-%d", item.Type, i),
			Type:    item.Type,
			Args:    argsMap,
			OK:      ok,
			Message: msg,
		})
	}
	return results, nil
}

func (c *Client) runProbeItem(ctx context.Context, item pkgformat.PreflightItem) (bool, string) {
	switch item.Type {
	case "docker_ready":
		return c.probeDockerReady(ctx, item.Args)
	case "disk_free":
		return c.probeDiskFree(ctx, item.Args)
	case "port_free":
		return c.probePortFree(ctx, item.Args)
	case "kernel":
		return c.probeKernel(ctx, item.Args)
	case "cgroup":
		return c.probeCgroup(ctx, item.Args)
	case "conflicts":
		return c.probeConflicts(ctx, item.Args)
	case "clock":
		return c.probeClock(ctx)
	case "http":
		return c.probeHTTP(ctx, item.Args)
	case "policy_manage":
		return true, "SSH agentless 模式跳过 policy_manage 检查"
	default:
		return false, fmt.Sprintf("unknown probe type %q", item.Type)
	}
}

func (c *Client) probeDockerReady(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		RequireCompose *bool `json:"require_compose"`
	}
	if len(raw) > 0 && strings.TrimSpace(string(raw)) != "null" {
		if err := json.Unmarshal(raw, &a); err != nil {
			return false, fmt.Sprintf("docker_ready: parse args: %v", err)
		}
	}
	requireCompose := true
	if a.RequireCompose != nil {
		requireCompose = *a.RequireCompose
	}

	cmd := `DVER=$(docker info --format '{{.ServerVersion}}' 2>/dev/null) || exit 1; CVER=$(docker compose version --short 2>/dev/null || true); printf '%s\n%s\n' "$DVER" "$CVER"`
	stdout, stderr, err := c.runPrivSplit(ctx, cmd)
	if err != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(stdout)
		}
		if detail != "" {
			return false, fmt.Sprintf("Docker 运行环境未就绪（请先安装 Docker 引擎或启动 docker 服务）: %s", detail)
		}
		return false, fmt.Sprintf("Docker 运行环境未就绪（请先安装 Docker 引擎或启动 docker 服务）: %v", err)
	}

	lines := strings.Split(strings.ReplaceAll(stdout, "\r\n", "\n"), "\n")
	dockerVer := ""
	composeVer := ""
	if len(lines) > 0 {
		dockerVer = strings.TrimSpace(lines[0])
	}
	if len(lines) > 1 {
		composeVer = strings.TrimSpace(lines[1])
	}
	if dockerVer == "" {
		return false, "Docker 运行环境未就绪：未获取到 Docker 服务端版本"
	}
	if requireCompose && composeVer == "" {
		return false, fmt.Sprintf("已检测到 Docker %s，但缺少 docker compose v2 插件（请安装 docker-compose-plugin）", dockerVer)
	}
	if composeVer != "" {
		return true, fmt.Sprintf("Docker %s / Compose %s 已就绪", dockerVer, composeVer)
	}
	return true, fmt.Sprintf("Docker %s 已就绪", dockerVer)
}

func (c *Client) probeDiskFree(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		Path string `json:"path"`
		Min  string `json:"min"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("disk_free: parse args: %v", err)
	}
	if err := validateRemotePath(a.Path); err != nil {
		return false, fmt.Sprintf("disk_free: %v", err)
	}
	minBytes, err := parseSize(a.Min)
	if err != nil {
		return false, fmt.Sprintf("disk_free: %v", err)
	}

	cmd := fmt.Sprintf(
		`p=%s; while [ ! -e "$p" ] && [ "$p" != "/" ] && [ "$p" != "." ]; do p=$(dirname "$p"); done; df -Pk "$p" | tail -n 1 | awk '{print $4}'`,
		shellQuote(a.Path),
	)
	stdout, stderr, err := c.runPrivSplit(ctx, cmd)
	if err != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(stdout)
		}
		return false, fmt.Sprintf("disk_free: %v (%s)", err, detail)
	}

	availKiB, err := parseDFKiB(stdout)
	if err != nil {
		return false, fmt.Sprintf("disk_free: parse df output %q: %v", strings.TrimSpace(stdout), err)
	}
	avail := availKiB * 1024
	if avail < minBytes {
		return false, fmt.Sprintf("%s: 剩余可用 %s，低于最低要求 %s", a.Path, formatHumanBytes(avail), a.Min)
	}
	return true, fmt.Sprintf("%s: 剩余可用 %s（>= %s）", a.Path, formatHumanBytes(avail), a.Min)
}

func parseDFKiB(out string) (uint64, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		fields := strings.Fields(lines[i])
		if len(fields) == 0 {
			continue
		}
		// Single-column awk output or full `df -Pk` row (4th column = Available).
		token := fields[0]
		if len(fields) >= 4 {
			token = fields[3]
		}
		if v, err := strconv.ParseUint(token, 10, 64); err == nil {
			return v, nil
		}
	}
	return 0, errors.New("no available block count found")
}

func (c *Client) probePortFree(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		Port any `json:"port"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("port_free: parse args: %v", err)
	}
	port, err := parsePortArg(a.Port)
	if err != nil || port < 1 || port > 65535 {
		return false, fmt.Sprintf("port_free: invalid port %v", a.Port)
	}

	cmd := fmt.Sprintf(
		`if command -v ss >/dev/null 2>&1; then ss -H -ltn "sport = :%d"; elif command -v netstat >/dev/null 2>&1; then netstat -ltn 2>/dev/null | awk '$4 ~ /:%d$/'; else echo OPSX_NO_PORT_TOOL; fi`,
		port, port,
	)
	stdout, stderr, err := c.runPrivSplit(ctx, cmd)
	if err != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(stdout)
		}
		return false, fmt.Sprintf("port_free: check port %d: %v (%s)", port, err, detail)
	}
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "OPSX_NO_PORT_TOOL" {
		return false, fmt.Sprintf("port_free: target host lacks both ss and netstat to check port %d", port)
	}
	if trimmed != "" {
		return false, fmt.Sprintf("port %d is in use", port)
	}
	return true, fmt.Sprintf("port %d is free", port)
}

func parsePortArg(v any) (int, error) {
	switch p := v.(type) {
	case float64:
		if p != math.Trunc(p) {
			return 0, fmt.Errorf("non-integer port %v", p)
		}
		return int(p), nil
	case int:
		return p, nil
	case string:
		return strconv.Atoi(strings.TrimSpace(p))
	default:
		return 0, fmt.Errorf("unsupported port type %T", v)
	}
}

func (c *Client) probeKernel(ctx context.Context, raw json.RawMessage) (bool, string) {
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
	out, _, err := c.execSplit(ctx, "uname -r", nil)
	if err != nil {
		return false, fmt.Sprintf("kernel: uname -r: %v", err)
	}
	release := strings.TrimSpace(out)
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

func (c *Client) probeCgroup(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		Mode string `json:"mode"`
	}
	if len(raw) > 0 && strings.TrimSpace(string(raw)) != "null" {
		if err := json.Unmarshal(raw, &a); err != nil {
			return false, fmt.Sprintf("cgroup: parse args: %v", err)
		}
	}
	if a.Mode == "" {
		a.Mode = "v2_or_v1"
	}
	if a.Mode != "v2_or_v1" && a.Mode != "v2" && a.Mode != "v1" {
		return false, fmt.Sprintf("cgroup: unknown mode %q (want v2_or_v1, v2 or v1)", a.Mode)
	}
	out, _, err := c.execSplit(ctx, `if [ -e /sys/fs/cgroup/cgroup.controllers ]; then echo v2; elif [ -e /sys/fs/cgroup/cpu ]; then echo v1; else echo none; fi`, nil)
	if err != nil {
		return false, fmt.Sprintf("cgroup: %v", err)
	}
	detected := strings.TrimSpace(out)
	if detected != "v2" && detected != "v1" {
		return false, fmt.Sprintf("cgroup: no hierarchy detected (mode %s)", a.Mode)
	}
	if a.Mode != "v2_or_v1" && a.Mode != detected {
		return false, fmt.Sprintf("cgroup: detected %s, want %s", detected, a.Mode)
	}
	return true, fmt.Sprintf("cgroup %s detected (mode %s)", detected, a.Mode)
}

func (c *Client) probeConflicts(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		Packages []string `json:"packages"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("conflicts: parse args: %v", err)
	}
	if len(a.Packages) == 0 {
		return true, "no conflicting packages installed"
	}

	quoted := make([]string, 0, len(a.Packages))
	for _, pkg := range a.Packages {
		pkg = strings.TrimSpace(pkg)
		if err := validateRemotePath(pkg); err != nil {
			return false, fmt.Sprintf("conflicts: invalid package name %q", pkg)
		}
		quoted = append(quoted, shellQuote(pkg))
	}
	cmd := fmt.Sprintf(
		`for pkg in %s; do if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q "install ok installed" && echo "$pkg" || true; elif command -v rpm >/dev/null 2>&1; then rpm -q "$pkg" >/dev/null 2>&1 && echo "$pkg" || true; fi; done; true`,
		strings.Join(quoted, " "),
	)
	stdout, stderr, err := c.execSplit(ctx, cmd, nil)
	if err != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(stdout)
		}
		return false, fmt.Sprintf("conflicts: %v (%s)", err, detail)
	}
	var installed []string
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			installed = append(installed, s)
		}
	}
	if len(installed) > 0 {
		return false, "conflicting packages installed: " + strings.Join(installed, ", ")
	}
	return true, "no conflicting packages installed"
}

func (c *Client) probeClock(ctx context.Context) (bool, string) {
	const threshold = 2 * time.Second
	out, _, err := c.execSplit(ctx, `date +%s%3N 2>/dev/null || date +%s`, nil)
	if err != nil {
		return false, fmt.Sprintf("clock: %v", err)
	}
	now := time.Now()
	raw := strings.TrimSpace(out)
	ts, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return false, fmt.Sprintf("clock: parse remote timestamp %q: %v", raw, err)
	}
	var remoteTime time.Time
	if len(raw) <= 10 {
		remoteTime = time.Unix(ts, 0)
	} else {
		remoteTime = time.UnixMilli(ts)
	}
	skew := remoteTime.Sub(now)
	if skew > threshold || skew < -threshold {
		return false, fmt.Sprintf("clock skew %s exceeds threshold %s", skew.Truncate(time.Millisecond), threshold)
	}
	return true, fmt.Sprintf("clock skew %s within threshold %s", skew.Truncate(time.Millisecond), threshold)
}

func (c *Client) probeHTTP(ctx context.Context, raw json.RawMessage) (bool, string) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return false, fmt.Sprintf("http: parse args: %v", err)
	}
	u := strings.TrimSpace(a.URL)
	if u == "" || strings.ContainsAny(u, "\r\n\x00") {
		return false, "http: invalid url"
	}
	out, _, err := c.execSplit(ctx, fmt.Sprintf("curl -fsS -o /dev/null -w '%%{http_code}' --max-time 5 %s", shellQuote(u)), nil)
	code, parseErr := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || parseErr != nil || code < 200 || code > 299 {
		return false, fmt.Sprintf("http: GET %s failed (status %q): %v", u, strings.TrimSpace(out), err)
	}
	return true, fmt.Sprintf("http: GET %s: status %d", u, code)
}

// formatHumanBytes matches internal/agent/probe/probe.go GiB/MiB formatting.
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

// parseSize parses a human-readable size string (5Gi, 512Mi, 10G, 1TiB, 1024, etc.)
// using 1024-based binary units.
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

type kernelVersion struct{ major, minor int }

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
