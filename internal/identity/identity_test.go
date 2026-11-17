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

package identity

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChangedMachineID(t *testing.T) {
	recorded := Features{MachineID: "aaa", Hostname: "host1"}
	current := Features{MachineID: "bbb", Hostname: "host1"}

	changed, reason := Changed(recorded, current)
	assert.True(t, changed)
	assert.Equal(t, "machine-id 已变化", reason)
}

func TestChangedAllMACsReplaced(t *testing.T) {
	recorded := Features{MachineID: "mid", MACs: []string{"aa:bb:cc:dd:ee:01"}}
	current := Features{MachineID: "mid", MACs: []string{"aa:bb:cc:dd:ee:ff"}}

	changed, reason := Changed(recorded, current)
	assert.True(t, changed)
	assert.Equal(t, "物理网卡 MAC 全部变化", reason)
}

func TestNotChangedOnHostnameChange(t *testing.T) {
	recorded := Features{MachineID: "mid", Hostname: "old-host", MACs: []string{"aa:bb:cc:dd:ee:01"}}
	current := Features{MachineID: "mid", Hostname: "new-host", MACs: []string{"aa:bb:cc:dd:ee:01"}}

	changed, reason := Changed(recorded, current)
	assert.False(t, changed)
	assert.Empty(t, reason)
}

func TestNotChangedWhenNICAdded(t *testing.T) {
	recorded := Features{MachineID: "mid", MACs: []string{"aa:bb:cc:dd:ee:01"}}
	current := Features{MachineID: "mid", MACs: []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"}}

	changed, _ := Changed(recorded, current)
	assert.False(t, changed, "adding a NIC should not trigger a change")
}

func TestNotChangedWhenRecordedMACsEmpty(t *testing.T) {
	recorded := Features{MachineID: "mid", MACs: nil}
	current := Features{MachineID: "mid", MACs: []string{"cc:dd:ee:ff:00:11"}}

	changed, _ := Changed(recorded, current)
	assert.False(t, changed, "empty recorded MACs should not trigger a change")
}

func TestNotChangedOnDiskSerialChange(t *testing.T) {
	recorded := Features{MachineID: "mid", MACs: []string{"aa:bb:cc:dd:ee:01"}, DiskSerials: []string{"SER001"}}
	current := Features{MachineID: "mid", MACs: []string{"aa:bb:cc:dd:ee:01"}, DiskSerials: []string{"SER999"}}

	changed, reason := Changed(recorded, current)
	assert.False(t, changed, "disk serial change should not trigger a change")
	assert.Empty(t, reason)
}

func TestDuplicates(t *testing.T) {
	a := Features{
		MachineID:   "mid-1",
		MACs:        []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"},
		DiskSerials: []string{"SER001"},
	}
	b := Features{
		MachineID:   "mid-1",
		MACs:        []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:ff"},
		DiskSerials: []string{"SER999"},
	}

	dups := Duplicates(a, b)
	assert.Contains(t, dups, "machine-id")
	assert.Contains(t, dups, "mac")
	assert.NotContains(t, dups, "disk-serial")
}

func TestDuplicatesEmptyValuesNotCounted(t *testing.T) {
	a := Features{MachineID: "", MACs: nil, DiskSerials: nil}
	b := Features{MachineID: "", MACs: nil, DiskSerials: nil}

	dups := Duplicates(a, b)
	assert.Empty(t, dups, "empty values should not count as duplicates")
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.json")

	original := Features{
		MachineID:   "test-machine-id",
		MACs:        []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"},
		Hostname:    "testhost",
		DiskSerials: []string{"SER001", "SER002"},
	}

	require.NoError(t, Save(path, original))

	loaded, err := Load(path)
	require.NoError(t, err)
	assert.Equal(t, original.MachineID, loaded.MachineID)
	assert.Equal(t, original.MACs, loaded.MACs)
	assert.Equal(t, original.Hostname, loaded.Hostname)
	assert.Equal(t, original.DiskSerials, loaded.DiskSerials)
}
