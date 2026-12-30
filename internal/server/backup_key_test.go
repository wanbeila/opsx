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

package server

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestSealedArchiveNeedsMasterKey(t *testing.T) {
	o := testOptions(t)
	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(o.DataDir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	for _, record := range []struct {
		format, digest, wrapped string
		size                    int
	}{
		{"sealed_v1", "def", "wrapped", 90},
		{"sealed_v1", "", "", 0},
		{"plain_v0", "", "wrapped", 0},
		{"unknown", "", "", 0},
	} {
		_, err = st.DB().Exec(`INSERT OR REPLACE INTO instance_backups
			(id,schedule_id,path,sha256,created_at,kind,size_bytes,storage_format,stored_sha256,wrapped_keyset,stored_bytes)
			VALUES ('b','s','sample','abc',123,'postgres_custom',10,?,?,?,?)`,
			record.format, record.digest, record.wrapped, record.size)
		require.NoError(t, err)
		_, err = loadMasterKey(ctx, st, o.MasterKeyFile)
		require.ErrorIs(t, err, ErrMasterKeyMissing)
		require.ErrorIs(t, err, seal.ErrNoMasterKey)
		require.NoFileExists(t, o.MasterKeyFile)
	}
}
