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

package terminal

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRecordingCloses stops the append-only recording when the session
// ends. A later write must fail and leave the file the same length.
func TestRecordingCloses(t *testing.T) {
	root := t.TempDir()
	rec := NewRecorder(root)
	require.NoError(t, rec.Open("sess-1", "node-1", "admin"))
	require.NoError(t, rec.Append("sess-1", []byte("hello")))

	path := filepath.Join(root, "terminal-recordings", "sess-1", "recording")
	info, err := os.Stat(path)
	require.NoError(t, err)
	before := info.Size()

	require.NoError(t, rec.Close("sess-1"))
	err = rec.Append("sess-1", []byte("more"))
	require.Error(t, err)

	info, err = os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, before, info.Size())
}
