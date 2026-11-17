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
	"testing"

	"github.com/stretchr/testify/require"
)

// mockCollectors replaces the resource collectors for the duration of the
// test and restores the originals afterwards, so the tests run on every
// platform regardless of the real host resources.
func mockCollectors(t *testing.T, cores int, total uint64) {
	t.Helper()
	origCPU, origMem := cpuCountFn, memTotalFn
	cpuCountFn = func() (int, error) { return cores, nil }
	memTotalFn = func() (uint64, error) { return total, nil }
	t.Cleanup(func() {
		cpuCountFn, memTotalFn = origCPU, origMem
	})
}

func TestCheckCoLocatedResourcesRejectsInsufficient(t *testing.T) {
	mockCollectors(t, 2, 4<<30)

	err := CheckCoLocatedResources()
	require.ErrorIs(t, err, ErrInsufficientResources)
	require.Contains(t, err.Error(), "cpu cores 2 < required 4")
	require.Contains(t, err.Error(),
		fmt.Sprintf("memory %d bytes < required %d bytes", uint64(4<<30), MinMemoryBytes))
}

func TestCheckCoLocatedResourcesAcceptsSufficient(t *testing.T) {
	mockCollectors(t, 8, 16<<30)

	require.NoError(t, CheckCoLocatedResources())
}

func TestCheckCoLocatedResourcesBoundary(t *testing.T) {
	mockCollectors(t, MinCPUCores, MinMemoryBytes)

	require.NoError(t, CheckCoLocatedResources())
}

func TestCheckCoLocatedResourcesMemoryOnlyInsufficient(t *testing.T) {
	mockCollectors(t, 8, 4<<30)

	err := CheckCoLocatedResources()
	require.ErrorIs(t, err, ErrInsufficientResources)
	require.NotContains(t, err.Error(), "cpu cores")
	require.Contains(t, err.Error(), "memory")
}

func TestCheckCoLocatedResourcesPropagatesCollectorErrors(t *testing.T) {
	origCPU, origMem := cpuCountFn, memTotalFn
	t.Cleanup(func() {
		cpuCountFn, memTotalFn = origCPU, origMem
	})
	sentinel := errors.New("collector unavailable")

	cpuCountFn = func() (int, error) { return 0, sentinel }
	memTotalFn = func() (uint64, error) { return 16 << 30, nil }
	err := CheckCoLocatedResources()
	require.ErrorIs(t, err, sentinel)
	require.NotErrorIs(t, err, ErrInsufficientResources)

	cpuCountFn = func() (int, error) { return 8, nil }
	memTotalFn = func() (uint64, error) { return 0, sentinel }
	err = CheckCoLocatedResources()
	require.ErrorIs(t, err, sentinel)
	require.NotErrorIs(t, err, ErrInsufficientResources)
}