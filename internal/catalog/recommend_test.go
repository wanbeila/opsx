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

package catalog

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRecommendLoong64Native(t *testing.T) {
	got, ok := Recommend("postgres", "loong64", []string{"systemd", "compose"})
	require.True(t, ok)
	require.Equal(t, "systemd", got)
	got, ok = Recommend("redis", "amd64", []string{"compose", "systemd"})
	require.True(t, ok)
	require.Equal(t, "compose", got)
	got, ok = Recommend("nginx", "", []string{"systemd", "compose"})
	require.True(t, ok)
	require.Equal(t, "compose", got)
}

func TestRecommendSingleRuntime(t *testing.T) {
	got, ok := Recommend("postgresql", "loong64", []string{"systemd", "compose"})
	require.True(t, ok)
	require.Equal(t, "compose", got)
	got, ok = Recommend("postgres", "loong64", []string{"compose"})
	require.True(t, ok)
	require.Equal(t, "compose", got)
	_, ok = Recommend("postgres", "loong64", nil)
	require.False(t, ok)
}
