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

package metrics

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRelaySampleIncludesForwardBytes(t *testing.T) {
	b := &Batch{NodeID: "n1", Samples: []Sample{{Name: "up", Value: 1}}}
	AppendForwardSample(b, "agent", 10)
	require.Len(t, b.Samples, 1)
	AppendForwardSample(b, "relay", 10)
	require.Equal(t, "relay_forward_bytes", b.Samples[1].Name)
	require.Equal(t, 10.0, b.Samples[1].Value)
}
