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

package identity

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Collect gathers machine identity features on Linux.
//
// Sources:
//   - MachineID: /etc/machine-id
//   - MACs: physical NICs only (those with /sys/class/net/<name>/device symlink),
//     lowercased and sorted
//   - DiskSerials: /sys/block/*/device/serial, skipping loop*, ram*, dm-*
//   - Hostname: os.Hostname()
func Collect() (Features, error) {
	var f Features

	// machine-id
	data, err := os.ReadFile("/etc/machine-id")
	if err == nil {
		f.MachineID = strings.TrimSpace(string(data))
	}

	// hostname
	if h, err := os.Hostname(); err == nil {
		f.Hostname = h
	}

	// physical NIC MACs
	macs, err := collectMACs()
	if err != nil {
		return f, fmt.Errorf("identity: collect MACs: %w", err)
	}
	f.MACs = macs

	// disk serials
	serials, err := collectDiskSerials()
	if err != nil {
		return f, fmt.Errorf("identity: collect disk serials: %w", err)
	}
	f.DiskSerials = serials

	// non-loopback host IPs (best-effort, used to match pre-registered SSH nodes)
	f.IPs = collectIPs()

	return f, nil
}

// collectMACs returns sorted, lowercased MAC addresses of physical NICs.
// A NIC is considered physical if /sys/class/net/<name>/device exists
// (i.e. it is backed by a real device, not a virtual interface like
// docker0, veth*, bridge, etc.).
func collectMACs() ([]string, error) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return nil, err
	}

	var macs []string
	for _, e := range entries {
		name := e.Name()
		devicePath := filepath.Join("/sys/class/net", name, "device")
		// Only include NICs with a /device symlink (physical devices)
		if _, err := os.Lstat(devicePath); err != nil {
			continue
		}

		// Read the interface's MAC via net package for reliability
		iface, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		mac := iface.HardwareAddr.String()
		if mac == "" {
			continue
		}
		macs = append(macs, strings.ToLower(mac))
	}

	sort.Strings(macs)
	return macs, nil
}

// collectDiskSerials reads serial numbers from /sys/block/*/device/serial,
// skipping virtual block devices (loop*, ram*, dm-*).
func collectDiskSerials() ([]string, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil, err
	}

	var serials []string
	for _, e := range entries {
		name := e.Name()
		// Skip virtual / loopback devices
		if strings.HasPrefix(name, "loop") ||
			strings.HasPrefix(name, "ram") ||
			strings.HasPrefix(name, "dm-") {
			continue
		}

		serialPath := filepath.Join("/sys/block", name, "device", "serial")
		data, err := os.ReadFile(serialPath)
		if err != nil {
			// Not all block devices expose a serial; skip silently
			continue
		}
		serial := strings.TrimSpace(string(data))
		if serial != "" {
			serials = append(serials, serial)
		}
	}

	sort.Strings(serials)
	return serials, nil
}
