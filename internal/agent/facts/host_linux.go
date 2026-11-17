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

//go:build linux

package facts

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// probeTimeout bounds each external command used for optional facts
// (docker, containerd, systemctl).
const probeTimeout = 5 * time.Second

// NewHost returns a Collector that gathers all Facts fields on Linux via
// gopsutil, plus a few command/file probes for container runtimes, SELinux
// and the firewall.
func NewHost() Collector { return hostCollector{} }

type hostCollector struct{}

func (hostCollector) Collect(ctx context.Context) (*agentv1.Facts, error) {
	info, err := host.InfoWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("facts: host info: %w", err)
	}
	cores, err := cpu.CountsWithContext(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("facts: cpu count: %w", err)
	}
	vm, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("facts: memory: %w", err)
	}

	f := &agentv1.Facts{
		Hostname:    info.Hostname,
		Os:          info.OS,
		OsVersion:   info.PlatformVersion,
		Kernel:      info.KernelVersion,
		Arch:        runtime.GOARCH,
		CpuCores:    int32(cores),
		MemoryBytes: vm.Total,
		Timezone:    timezone(),
	}
	if f.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			f.Hostname = h
		}
	}

	// Disks and NICs are best-effort: a partial view is still useful.
	if parts, err := disk.PartitionsWithContext(ctx, false); err == nil {
		for _, p := range parts {
			d := &agentv1.Disk{
				Mountpoint: p.Mountpoint,
				Device:     p.Device,
				Fstype:     p.Fstype,
			}
			if u, err := disk.UsageWithContext(ctx, p.Mountpoint); err == nil {
				d.TotalBytes = u.Total
			}
			f.Disks = append(f.Disks, d)
		}
	}
	if ifaces, err := net.InterfacesWithContext(ctx); err == nil {
		for _, i := range ifaces {
			nic := &agentv1.Nic{Name: i.Name, Mac: i.HardwareAddr}
			for _, a := range i.Addrs {
				nic.Addrs = append(nic.Addrs, a.Addr)
			}
			f.Nics = append(f.Nics, nic)
		}
	}

	f.DockerVersion = commandOutput(ctx, "docker", "version", "--format", "{{.Server.Version}}")
	f.ContainerdVersion = containerdVersion(ctx)
	f.Selinux = selinuxState()
	f.Firewall = firewallState(ctx)
	return f, nil
}

// timezone resolves the system time zone name: /etc/timezone first, then
// the /etc/localtime zoneinfo symlink, then the Go local zone name.
func timezone() string {
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		if tz := strings.TrimSpace(string(data)); tz != "" {
			return tz
		}
	}
	if link, err := os.Readlink("/etc/localtime"); err == nil {
		if i := strings.Index(link, "zoneinfo/"); i >= 0 {
			return link[i+len("zoneinfo/"):]
		}
	}
	return time.Local.String()
}

// selinuxState reads /sys/fs/selinux/enforce: "1" means enforcing, "0"
// permissive; an absent file means SELinux is disabled.
func selinuxState() string {
	data, err := os.ReadFile("/sys/fs/selinux/enforce")
	if err != nil {
		return "disabled"
	}
	switch strings.TrimSpace(string(data)) {
	case "1":
		return "enforcing"
	case "0":
		return "permissive"
	default:
		return "disabled"
	}
}

// firewallState checks firewalld then ufw via systemctl, returning
// "<unit>:active" for the first active one, or "none".
func firewallState(ctx context.Context) string {
	for _, unit := range []string{"firewalld", "ufw"} {
		if commandOutput(ctx, "systemctl", "is-active", unit) == "active" {
			return unit + ":active"
		}
	}
	return "none"
}

// containerdVersion runs "containerd --version" and extracts the version
// token (e.g. "v1.7.0") from its output; empty when containerd is absent.
func containerdVersion(ctx context.Context) string {
	out := commandOutput(ctx, "containerd", "--version")
	if out == "" {
		return ""
	}
	for _, field := range strings.Fields(out) {
		if len(field) > 1 && field[0] == 'v' && field[1] >= '0' && field[1] <= '9' {
			return field
		}
	}
	return out
}

// commandOutput runs name with args and returns its trimmed stdout, or ""
// when the command is missing, fails or times out.
func commandOutput(ctx context.Context, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
