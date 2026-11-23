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

package cli

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestSeparationDisableCommand(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(context.Background(), store.SeparationSetting, "on"))
	require.NoError(t, st.Close())

	cmd := NewServerCommand()
	cmd.SetArgs([]string{"separation", "disable", "--data-dir", dir})
	require.NoError(t, cmd.Execute())

	st, err = store.Open(context.Background(), filepath.Join(dir, "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	got, err := st.GetSetting(context.Background(), store.SeparationSetting)
	require.NoError(t, err)
	require.Empty(t, got)
	entries, err := audit.ListAction(context.Background(), st, "separation.disable", time.Now().Add(-time.Minute))
	require.NoError(t, err)
	require.NotEmpty(t, entries)
}
