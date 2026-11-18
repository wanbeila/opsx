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
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/fsutil"
)

// Baseline system-identity modules: hostname.set, user.create,
// sysctl.set and ulimit.set. They only run on Linux; on other platforms
// Execute returns ErrUnsupportedPlatform (shared with the systemd
// modules). System commands and file locations go through package-level
// injection points so tests can mock them and use temporary files.

// baselineGOOS gates execution to Linux. It mirrors runtime.GOOS and is
// a variable so tests can exercise the Linux code path on any platform.
var baselineGOOS = runtime.GOOS

// Command injection points; each returns the command's combined output.
var (
	hostnameCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "hostnamectl", args...).CombinedOutput()
	}
	userIDFn = func(ctx context.Context, name string) ([]byte, error) {
		return exec.CommandContext(ctx, "id", name).CombinedOutput()
	}
	useraddFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "useradd", args...).CombinedOutput()
	}
	sysctlCmdFn = func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "sysctl", args...).CombinedOutput()
	}
	// lookupHostFn checks whether the hostname resolves.
	lookupHostFn = net.LookupHost
)

// File locations touched by the baseline modules; injectable for tests.
var (
	hostsPath      = "/etc/hosts"
	sysctlConfPath = "/etc/sysctl.d/99-opsx.conf"
	limitsConfPath = "/etc/security/limits.d/99-opsx.conf"
)

// readConf reads path, treating a missing file as empty content.
func readConf(path string) (string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// writeConfIfChanged writes content only when it differs from what is
// already on disk, so a repeated baseline run leaves the file (and its
// mtime) untouched.
func writeConfIfChanged(path, content string) error {
	old, err := readConf(path)
	if err != nil {
		return err
	}
	if old == content {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, []byte(content), 0o644)
}

// emitCmdOutput streams a command's combined output line by line.
func emitCmdOutput(emit func(line string), out []byte) {
	if emit == nil {
		return
	}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\r\n"), "\n") {
		if line != "" {
			emit(line)
		}
	}
}

// validValue rejects empty values and values containing whitespace or
// '#', which would break the single-line conf format or start a comment.
func validValue(s string) bool {
	return s != "" && !strings.ContainsAny(s, " \t\r\n\v\f#")
}

// validToken additionally rejects a leading '-', so names and keys can
// never be parsed as command-line flags.
func validToken(s string) bool {
	return validValue(s) && !strings.HasPrefix(s, "-")
}

type hostnameSet struct{}

// NewHostnameSet returns the hostname.set module. Args: {"hostname"}.
// It sets the hostname via hostnamectl, then checks resolution with
// net.LookupHost. When the name does not resolve, /etc/hosts gains an
// opsx-managed marker block (key "hostname") with "127.0.1.1 <hostname>"
// (the single hosts exception allowed by spec 07 §15); when it resolves,
// hosts is left untouched. Result: {"hostname","hosts_entry_added"}
// where hosts_entry_added reports that the fallback entry was ensured.
func NewHostnameSet() Module { return hostnameSet{} }

func (hostnameSet) Name() string { return "hostname.set" }

func (hostnameSet) DefaultTimeout() time.Duration { return time.Minute }

func (hostnameSet) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Hostname string `json:"hostname"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("hostname.set: parse args: %w", err)
	}
	if !validToken(a.Hostname) {
		return nil, fmt.Errorf("hostname.set: invalid hostname %q", a.Hostname)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out, err := hostnameCmdFn(ctx, "set-hostname", a.Hostname)
	emitCmdOutput(emit, out)
	if err != nil {
		return nil, fmt.Errorf("hostname.set: %w", err)
	}
	added := false
	if addrs, lookupErr := lookupHostFn(a.Hostname); lookupErr != nil || len(addrs) == 0 {
		content, err := readConf(hostsPath)
		if err != nil {
			return nil, fmt.Errorf("hostname.set: read hosts: %w", err)
		}
		updated := ApplyMarkerBlock(content, "hostname", "127.0.1.1 "+a.Hostname)
		if err := writeConfIfChanged(hostsPath, updated); err != nil {
			return nil, fmt.Errorf("hostname.set: write hosts: %w", err)
		}
		added = true
		if emit != nil {
			emit(fmt.Sprintf("hostname %q does not resolve; ensured 127.0.1.1 entry in %s", a.Hostname, hostsPath))
		}
	}
	return json.Marshal(struct {
		Hostname        string `json:"hostname"`
		HostsEntryAdded bool   `json:"hosts_entry_added"`
	}{Hostname: a.Hostname, HostsEntryAdded: added})
}

type userCreate struct{}

// NewUserCreate returns the user.create module. Args:
// {"name","system"(default true),"uid"(optional)}. An existing user
// (id succeeds) is skipped, making the step idempotent; otherwise
// useradd --system [--uid N] <name> creates it. Result:
// {"name","created"}.
func NewUserCreate() Module { return userCreate{} }

func (userCreate) Name() string { return "user.create" }

func (userCreate) DefaultTimeout() time.Duration { return time.Minute }

func (userCreate) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Name   string `json:"name"`
		System *bool  `json:"system"`
		UID    *int   `json:"uid"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("user.create: parse args: %w", err)
	}
	if !validToken(a.Name) {
		return nil, fmt.Errorf("user.create: invalid name %q", a.Name)
	}
	if a.UID != nil && *a.UID < 0 {
		return nil, fmt.Errorf("user.create: invalid uid %d", *a.UID)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := userIDFn(ctx, a.Name); err == nil {
		if emit != nil {
			emit("user " + a.Name + " already exists; skipping")
		}
		return json.Marshal(struct {
			Name    string `json:"name"`
			Created bool   `json:"created"`
		}{Name: a.Name, Created: false})
	}
	var cmdArgs []string
	if a.System == nil || *a.System {
		cmdArgs = append(cmdArgs, "--system")
	}
	if a.UID != nil {
		cmdArgs = append(cmdArgs, "--uid", strconv.Itoa(*a.UID))
	}
	cmdArgs = append(cmdArgs, a.Name)
	out, err := useraddFn(ctx, cmdArgs...)
	emitCmdOutput(emit, out)
	if err != nil {
		return nil, fmt.Errorf("user.create: %w", err)
	}
	return json.Marshal(struct {
		Name    string `json:"name"`
		Created bool   `json:"created"`
	}{Name: a.Name, Created: true})
}

type sysctlSet struct{}

// NewSysctlSet returns the sysctl.set module. Args: {"key","value"}.
// It persists "key = value" in the opsx-managed marker block (key
// "sysctl") of /etc/sysctl.d/99-opsx.conf, replacing any previous line
// for the same key, then applies it immediately with sysctl -w.
// Result: {"key","value"}.
func NewSysctlSet() Module { return sysctlSet{} }

func (sysctlSet) Name() string { return "sysctl.set" }

func (sysctlSet) DefaultTimeout() time.Duration { return 30 * time.Second }

func (sysctlSet) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("sysctl.set: parse args: %w", err)
	}
	if !validToken(a.Key) || !validValue(a.Value) {
		return nil, fmt.Errorf("sysctl.set: invalid key %q or value %q", a.Key, a.Value)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	content, err := readConf(sysctlConfPath)
	if err != nil {
		return nil, fmt.Errorf("sysctl.set: read conf: %w", err)
	}
	body, _ := markerBlockBody(content, "sysctl")
	var lines []string
	if body != "" {
		lines = strings.Split(body, "\n")
	}
	newLine := a.Key + " = " + a.Value
	replaced := false
	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if k, _, ok := strings.Cut(trimmed, "="); ok && strings.TrimSpace(k) == a.Key {
			lines[i] = newLine
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, newLine)
	}
	updated := ApplyMarkerBlock(content, "sysctl", strings.Join(lines, "\n"))
	if err := writeConfIfChanged(sysctlConfPath, updated); err != nil {
		return nil, fmt.Errorf("sysctl.set: write conf: %w", err)
	}
	out, err := sysctlCmdFn(ctx, "-w", a.Key+"="+a.Value)
	emitCmdOutput(emit, out)
	if err != nil {
		return nil, fmt.Errorf("sysctl.set: %w", err)
	}
	return json.Marshal(struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	}{Key: a.Key, Value: a.Value})
}

type ulimitSet struct{}

// NewUlimitSet returns the ulimit.set module. Args:
// {"domain","type","item","value"} where type is soft, hard or "-".
// It persists "<domain> <type> <item> <value>" in the opsx-managed
// marker block (key "limits") of /etc/security/limits.d/99-opsx.conf,
// replacing any previous line for the same domain/type/item combo.
// Limits take effect at next login. Result: the args echoed back.
func NewUlimitSet() Module { return ulimitSet{} }

func (ulimitSet) Name() string { return "ulimit.set" }

func (ulimitSet) DefaultTimeout() time.Duration { return 30 * time.Second }

func (ulimitSet) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Domain string `json:"domain"`
		Type   string `json:"type"`
		Item   string `json:"item"`
		Value  string `json:"value"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("ulimit.set: parse args: %w", err)
	}
	if !validToken(a.Domain) || !validToken(a.Item) || !validValue(a.Value) {
		return nil, fmt.Errorf("ulimit.set: invalid domain %q, item %q or value %q", a.Domain, a.Item, a.Value)
	}
	if a.Type != "soft" && a.Type != "hard" && a.Type != "-" {
		return nil, fmt.Errorf("ulimit.set: invalid type %q (want soft, hard or -)", a.Type)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	content, err := readConf(limitsConfPath)
	if err != nil {
		return nil, fmt.Errorf("ulimit.set: read conf: %w", err)
	}
	body, _ := markerBlockBody(content, "limits")
	var lines []string
	if body != "" {
		lines = strings.Split(body, "\n")
	}
	newLine := strings.Join([]string{a.Domain, a.Type, a.Item, a.Value}, " ")
	replaced := false
	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 3 && fields[0] == a.Domain && fields[1] == a.Type && fields[2] == a.Item {
			lines[i] = newLine
			replaced = true
			break
		}
	}
	if !replaced {
		lines = append(lines, newLine)
	}
	updated := ApplyMarkerBlock(content, "limits", strings.Join(lines, "\n"))
	if err := writeConfIfChanged(limitsConfPath, updated); err != nil {
		return nil, fmt.Errorf("ulimit.set: write conf: %w", err)
	}
	if emit != nil {
		emit("updated " + limitsConfPath + ": " + newLine)
	}
	return json.Marshal(a)
}
