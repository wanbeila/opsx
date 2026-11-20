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

package adoption

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdvanceOrder(t *testing.T) {
	state := StateDraft
	var ok bool
	state, ok = Advance(state)
	require.True(t, ok)
	require.Equal(t, StateAwaitingData, state)
	state, ok = Advance(state)
	require.True(t, ok)
	require.Equal(t, StateAwaitingSwitch, state)
	state, ok = Advance(state)
	require.True(t, ok)
	require.Equal(t, StateAwaitingRetire, state)
	state, ok = Advance(state)
	require.True(t, ok)
	require.Equal(t, StateDone, state)
	_, ok = Advance(state)
	require.False(t, ok)
}

func TestAdvanceRejectsAborted(t *testing.T) {
	_, ok := Advance(StateAborted)
	require.False(t, ok)
}

func TestCanAbortUntilSwitch(t *testing.T) {
	require.True(t, CanAbort(StateDraft))
	require.True(t, CanAbort(StateAwaitingData))
	require.True(t, CanAbort(StateAwaitingSwitch))
	require.False(t, CanAbort(StateAwaitingRetire))
	require.False(t, CanAbort(StateDone))
}

func TestPreviewMarksCurrentStep(t *testing.T) {
	steps := Preview(StateAwaitingSwitch)
	require.Equal(t, []StepView{
		{Name: "deploy", Status: "done"},
		{Name: "data", Status: "done"},
		{Name: "switch", Status: "current"},
		{Name: "retire", Status: "pending"},
	}, steps)
}
