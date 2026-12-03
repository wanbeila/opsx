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

// Package identity provides machine identity fingerprint collection and
// clone detection for opsx agent enrollment.
package identity

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"

	"github.com/suaniao-tech/opsx/internal/fsutil"
)

// Features holds the identity fingerprints of a machine.
type Features struct {
	MachineID   string   `json:"machine_id"`
	MACs        []string `json:"macs"`
	Hostname    string   `json:"hostname"`
	DiskSerials []string `json:"disk_serials"`
	IPs         []string `json:"ips,omitempty"`
}

// Changed reports whether the current machine identity differs from the
// recorded identity in a way that indicates a whole-machine clone or
// hardware replacement.
//
// Rules:
//   - machine-id differs → changed
//   - physical NIC MAC sets are both non-empty and have no intersection → changed
//   - hostname and disk serials do NOT trigger a change
//
// Returns (changed, reason). reason is empty when changed is false.
func Changed(recorded, current Features) (bool, string) {
	// machine-id check
	if recorded.MachineID != "" && current.MachineID != "" &&
		recorded.MachineID != current.MachineID {
		return true, "machine-id 已变化"
	}

	// MAC intersection check: only when both sides are non-empty
	if len(recorded.MACs) > 0 && len(current.MACs) > 0 {
		if !hasIntersection(recorded.MACs, current.MACs) {
			return true, "物理网卡 MAC 全部变化"
		}
	}

	return false, ""
}

// hasIntersection reports whether a and b share at least one common element.
func hasIntersection(a, b []string) bool {
	set := make(map[string]struct{}, len(a))
	for _, v := range a {
		set[v] = struct{}{}
	}
	for _, v := range b {
		if _, ok := set[v]; ok {
			return true
		}
	}
	return false
}

// Duplicates returns a list of identity-attribute labels that appear in both
// a and b. Possible labels: "machine-id", "mac", "disk-serial".
// Empty values are not considered duplicates.
func Duplicates(a, b Features) []string {
	var dups []string

	if a.MachineID != "" && b.MachineID != "" && a.MachineID == b.MachineID {
		dups = append(dups, "machine-id")
	}

	if macDup := commonMACs(a.MACs, b.MACs); len(macDup) > 0 {
		dups = append(dups, "mac")
	}

	if diskDup := commonStrings(a.DiskSerials, b.DiskSerials); len(diskDup) > 0 {
		dups = append(dups, "disk-serial")
	}

	return dups
}

// commonMACs returns MACs present in both a and b (case-sensitive, sorted
// inputs expected). Returns nil when no common elements exist.
func commonMACs(a, b []string) []string {
	return commonStrings(a, b)
}

// commonStrings returns elements present in both slices. Empty strings are
// excluded.
func commonStrings(a, b []string) []string {
	set := make(map[string]struct{}, len(a))
	for _, v := range a {
		if v != "" {
			set[v] = struct{}{}
		}
	}
	var result []string
	seen := make(map[string]struct{})
	for _, v := range b {
		if v == "" {
			continue
		}
		if _, ok := set[v]; ok {
			if _, dup := seen[v]; !dup {
				seen[v] = struct{}{}
				result = append(result, v)
			}
		}
	}
	return result
}

// Load reads Features from a JSON file at path.
func Load(path string) (Features, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Features{}, fmt.Errorf("identity: load: %w", err)
	}
	var f Features
	if err := json.Unmarshal(data, &f); err != nil {
		return Features{}, fmt.Errorf("identity: unmarshal: %w", err)
	}
	return f, nil
}

// Save writes Features as JSON to path atomically with permission 0600.
func Save(path string, f Features) error {
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("identity: marshal: %w", err)
	}
	if err := fsutil.WriteFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("identity: save: %w", err)
	}
	return nil
}

// collectIPs returns sorted, unique non-loopback unicast IP addresses of this
// host. Errors are ignored because IP collection is best-effort for matching
// pre-registered SSH nodes during agent enrollment.
func collectIPs() []string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var ips []string
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		s := ip.String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			ips = append(ips, s)
		}
	}
	sort.Strings(ips)
	return ips
}
