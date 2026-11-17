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

package install

import (
	"errors"
	"fmt"
	"strings"
)

// MinCPUCores is the minimum logical CPU core count required to run the
// control plane and an agent on the same host (D-22).
const MinCPUCores = 4

// MinMemoryBytes is the minimum total physical memory (8 GB) required for
// co-located mode (D-22).
const MinMemoryBytes uint64 = 8 << 30

// ErrInsufficientResources reports that the host does not meet the
// co-located mode resource floor.
var ErrInsufficientResources = errors.New("insufficient resources for co-located mode")

// cpuCountFn and memTotalFn collect the host's logical CPU core count and
// total physical memory in bytes. The platform-specific files assign real
// gopsutil collectors on Linux and passing stubs on other platforms;
// tests replace them to simulate arbitrary hosts.
var (
	cpuCountFn func() (int, error)
	memTotalFn func() (uint64, error)
)

// CheckCoLocatedResources verifies that the host meets the co-located
// mode resource floor of MinCPUCores cores and MinMemoryBytes of memory.
// It returns an error wrapping ErrInsufficientResources that lists every
// shortfall with its actual and required value. On non-Linux development
// machines the stub collectors make the check pass.
func CheckCoLocatedResources() error {
	cores, err := cpuCountFn()
	if err != nil {
		return fmt.Errorf("install: detect cpu cores: %w", err)
	}
	total, err := memTotalFn()
	if err != nil {
		return fmt.Errorf("install: detect total memory: %w", err)
	}

	var shortfalls []string
	if cores < MinCPUCores {
		shortfalls = append(shortfalls, fmt.Sprintf("cpu cores %d < required %d", cores, MinCPUCores))
	}
	if total < MinMemoryBytes {
		shortfalls = append(shortfalls, fmt.Sprintf("memory %d bytes < required %d bytes", total, MinMemoryBytes))
	}
	if len(shortfalls) > 0 {
		return fmt.Errorf("%w: %s", ErrInsufficientResources, strings.Join(shortfalls, "; "))
	}
	return nil
}