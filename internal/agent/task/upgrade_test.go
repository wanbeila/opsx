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
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAgentUpgradeReplacesBinaryAndSchedulesRestart(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "opsx-agent")
	nextPath := filepath.Join(dir, ".opsx-agent.next")
	require.NoError(t, os.WriteFile(binPath, []byte("old-binary"), 0o755))
	require.NoError(t, os.WriteFile(nextPath, []byte("new-binary"), 0o644))

	var gotDelay time.Duration
	mod := NewAgentUpgradeModule(func(_ context.Context, delay time.Duration) error {
		gotDelay = delay
		return nil
	})
	require.Equal(t, "agent.upgrade", mod.Name())

	args, err := json.Marshal(AgentUpgradeArgs{
		BinPath:  binPath,
		NextPath: nextPath,
	})
	require.NoError(t, err)
	res, err := mod.Execute(context.Background(), args, nil)
	require.NoError(t, err)
	require.Equal(t, 2*time.Second, gotDelay)
	require.Contains(t, string(res), `"replaced":true`)

	gotBin, err := os.ReadFile(binPath)
	require.NoError(t, err)
	require.Equal(t, "new-binary", string(gotBin))

	gotPrev, err := os.ReadFile(binPath + ".prev")
	require.NoError(t, err)
	require.Equal(t, "old-binary", string(gotPrev))
}

func TestAgentUpgradeRestoresOnScheduleFailure(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "opsx-agent")
	nextPath := filepath.Join(dir, ".opsx-agent.next")
	require.NoError(t, os.WriteFile(binPath, []byte("old-binary"), 0o755))
	require.NoError(t, os.WriteFile(nextPath, []byte("new-binary"), 0o755))

	mod := NewAgentUpgradeModule(func(_ context.Context, _ time.Duration) error {
		return errors.New("systemd unavailable")
	})
	args, err := json.Marshal(AgentUpgradeArgs{
		BinPath:  binPath,
		NextPath: nextPath,
	})
	require.NoError(t, err)
	_, err = mod.Execute(context.Background(), args, nil)
	require.Error(t, err)

	gotBin, err := os.ReadFile(binPath)
	require.NoError(t, err)
	require.Equal(t, "old-binary", string(gotBin))
}
