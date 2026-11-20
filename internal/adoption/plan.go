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

// Package adoption moves a registered external service onto a
// platform-managed deployment. This file is the step machine only: it
// does not read or write the database.
package adoption

// Adoption states. draft has finished nothing. Each later state has
// finished one more of deploy, data, switch, retire.
const (
	StateDraft          = "draft"
	StateAwaitingData   = "awaiting_data"
	StateAwaitingSwitch = "awaiting_switch"
	StateAwaitingRetire = "awaiting_retire"
	StateDone           = "done"
	StateAborted        = "aborted"
)

// StepView is one row of a migration preview.
type StepView struct {
	Name   string
	Status string
}

var advanceOrder = []string{
	StateDraft,
	StateAwaitingData,
	StateAwaitingSwitch,
	StateAwaitingRetire,
	StateDone,
}

var stepNames = []string{"deploy", "data", "switch", "retire"}

// Advance returns the next state. done and aborted, and any unknown
// state, do not advance.
func Advance(state string) (string, bool) {
	for i, cur := range advanceOrder[:len(advanceOrder)-1] {
		if cur == state {
			return advanceOrder[i+1], true
		}
	}
	return "", false
}

// CanAbort reports whether the plan may still be abandoned. After the
// traffic switch is confirmed, abort is closed.
func CanAbort(state string) bool {
	switch state {
	case StateDraft, StateAwaitingData, StateAwaitingSwitch:
		return true
	default:
		return false
	}
}

// Preview lists the four steps for state. The step that state is waiting
// on is current; earlier steps are done; later steps are pending. A
// finished plan is all done. An aborted plan is all pending.
func Preview(state string) []StepView {
	current := -1
	switch state {
	case StateDraft:
		current = 0
	case StateAwaitingData:
		current = 1
	case StateAwaitingSwitch:
		current = 2
	case StateAwaitingRetire:
		current = 3
	case StateDone:
		current = len(stepNames)
	}
	out := make([]StepView, len(stepNames))
	for i, name := range stepNames {
		status := "pending"
		if current == len(stepNames) || i < current {
			status = "done"
		} else if i == current {
			status = "current"
		}
		out[i] = StepView{Name: name, Status: status}
	}
	return out
}
