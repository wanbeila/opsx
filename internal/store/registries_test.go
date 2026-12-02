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

package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestContainerRegistryCRUD(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)

	rec := ContainerRegistry{
		ID:           "reg-1",
		Name:         "huawei-swr",
		Server:       "swr.cn-north-4.myhuaweicloud.com",
		Prefix:       "swr.cn-north-4.myhuaweicloud.com/myorg",
		Username:     "cn-north-4@AK123",
		SecretSealed: []byte("sealed-bytes"),
		Description:  "华为云 SWR 北京四",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	require.NoError(t, st.PutContainerRegistry(ctx, rec))

	got, err := st.GetContainerRegistry(ctx, "reg-1")
	require.NoError(t, err)
	require.Equal(t, rec.Name, got.Name)
	require.Equal(t, rec.Prefix, got.Prefix)
	require.Equal(t, rec.SecretSealed, got.SecretSealed)

	list, err := st.ListContainerRegistries(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)

	got.Username = "cn-north-4@AK456"
	got.UpdatedAt = now.Add(time.Second)
	require.NoError(t, st.UpdateContainerRegistry(ctx, got))

	got2, err := st.GetContainerRegistry(ctx, "reg-1")
	require.NoError(t, err)
	require.Equal(t, "cn-north-4@AK456", got2.Username)

	require.NoError(t, st.DeleteContainerRegistry(ctx, "reg-1"))
	_, err = st.GetContainerRegistry(ctx, "reg-1")
	require.ErrorIs(t, err, ErrNotFound)
}
