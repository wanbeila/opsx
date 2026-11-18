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

package e2e

// End-to-end baseline and preflight flow: the built-in server-baseline
// package applied through POST /api/v1/baseline/apply in dry-run mode
// (read-only selinux.check + disk.identify steps) against a real
// manage-mode agent, plus a direct server→agent Probe RPC exercising
// port_free / disk_free / clock items.
//
// Platform note: on Linux the dry-run task executes the two read-only
// modules for real and must succeed (plan Task 9). On non-Linux the
// baseline modules return ErrUnsupportedPlatform per the Task 4/5
// interface contract ("非 Linux Execute 返回 ErrUnsupportedPlatform"),
// so the dry-run task fails at selinux.check; the non-Linux branch
// below pins that documented behavior end to end (preflight passes,
// dispatch, failure events, terminal lock release, re-apply). If the
// read-only modules ever gain non-Linux stub-ok results (the plan's
// Task 9 expectation for development machines), the non-Linux branch
// must be updated to assert success like the Linux branch.

import (
	"context"
	"encoding/json"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/server"
)

// baselineApply posts POST /api/v1/baseline/apply with params and
// returns the created task's ID, initial status and preflight error
// (201). A failed preflight also yields 201 but carries status "failed"
// plus an error; the helper surfaces all three so callers can assert.
func baselineApply(t *testing.T, e *taskEnv, params map[string]any) (string, string, string) {
	t.Helper()
	resp, body := adminCall(t, e.client, http.MethodPost, e.base+"/api/v1/baseline/apply", e.csrf,
		map[string]any{"node_id": e.nodeID, "params": params})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "baseline apply: %s", body)
	var parsed struct {
		TaskID string `json:"task_id"`
		Status string `json:"status"`
		Error  string `json:"error"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &parsed))
	require.NotEmpty(t, parsed.TaskID, "apply must return a task ID: %s", body)
	return parsed.TaskID, parsed.Status, parsed.Error
}

// baselineStepResults collects the step_succeeded result of every step
// in the event stream, keyed by step ID.
func baselineStepResults(t *testing.T, events []e2eTaskEvent) map[string]json.RawMessage {
	t.Helper()
	results := make(map[string]json.RawMessage)
	for _, ev := range events {
		if ev.Type == "step_succeeded" {
			results[ev.StepID] = ev.Result
		}
	}
	return results
}

// requireBaselineReadOnlyEvents checks the event stream of a succeeded
// dry-run baseline task (Linux): unbroken seqs, task_started first,
// task_succeeded last, exactly the selinux.check and disk.identify steps
// (in that order), and well-formed read-only results for both.
func requireBaselineReadOnlyEvents(t *testing.T, events []e2eTaskEvent) map[string]json.RawMessage {
	t.Helper()
	requireSeqUnbroken(t, events)
	require.Equal(t, "task_started", events[0].Type)
	require.Equal(t, "task_succeeded", events[len(events)-1].Type)

	var stepIDs []string
	for _, ev := range events {
		if ev.Type == "step_started" {
			stepIDs = append(stepIDs, ev.StepID)
		}
	}
	require.Equal(t, []string{"selinux.check", "disk.identify"}, stepIDs,
		"dry-run baseline must contain exactly the two read-only steps")

	results := baselineStepResults(t, events)
	require.Len(t, results, 2)

	// selinux.check reports a state and never modifies it; warning is
	// true exactly when SELinux is enforcing.
	var selinux struct {
		Status  string `json:"status"`
		Warning bool   `json:"warning"`
	}
	require.NoError(t, json.Unmarshal(results["selinux.check"], &selinux))
	require.Contains(t, []string{"enforcing", "permissive", "disabled"}, selinux.Status)
	require.Equal(t, selinux.Status == "enforcing", selinux.Warning)

	// disk.identify reports (possibly zero) empty whole disks; it never
	// formats anything, so every entry carries a name and a size.
	var disk struct {
		EmptyDisks []struct {
			Name      string `json:"name"`
			SizeBytes int64  `json:"size_bytes"`
		} `json:"empty_disks"`
	}
	require.NoError(t, json.Unmarshal(results["disk.identify"], &disk))
	require.NotNil(t, disk.EmptyDisks, "disk.identify must report an empty_disks list")
	for _, d := range disk.EmptyDisks {
		require.NotEmpty(t, d.Name)
		require.Positive(t, d.SizeBytes)
	}
	return results
}

// requireBaselineUnsupportedEvents checks the event stream of a dry-run
// baseline task on a non-Linux agent: the preflight passed and the task
// was dispatched, but selinux.check fails with ErrUnsupportedPlatform
// before disk.identify starts, and the task ends failed. It returns the
// step_failed message so callers can compare repeated applies.
func requireBaselineUnsupportedEvents(t *testing.T, events []e2eTaskEvent) string {
	t.Helper()
	requireSeqUnbroken(t, events)
	require.Equal(t, "task_started", events[0].Type)
	require.Equal(t, "task_failed", events[len(events)-1].Type)

	var failedMsg string
	var diskStarted bool
	for _, ev := range events {
		switch {
		case ev.StepID == "selinux.check" && ev.Type == "step_failed":
			failedMsg = ev.Message
		case ev.StepID == "disk.identify" && ev.Type == "step_started":
			diskStarted = true
		}
	}
	require.NotEmpty(t, failedMsg, "selinux.check must have a step_failed event")
	require.Contains(t, failedMsg, "not supported on this platform",
		"non-Linux baseline modules must fail with ErrUnsupportedPlatform")
	require.False(t, diskStarted, "execution must stop at the failed selinux.check step")
	require.Empty(t, baselineStepResults(t, events), "no step may succeed on a non-Linux agent")
	return failedMsg
}

// TestBaselineEndToEnd walks the baseline application loop over the
// management API against a real control plane and a manage-mode agent:
// dry-run apply → preflight clock passes → the task (exactly the
// read-only selinux.check + disk.identify steps) reaches its terminal
// state within 5s → a second apply after the first task went terminal
// (instance lock released) is accepted and settles the same way.
//
// On Linux both tasks succeed with complete read-only results and
// identical results across applies (idempotent re-execution). On
// non-Linux both tasks fail at selinux.check with the documented
// unsupported-platform error (see the platform note above).
func TestBaselineEndToEnd(t *testing.T) {
	e := startTaskEnv(t)
	workDir := t.TempDir()
	e.runAgent(t, workDir, nil)

	// 1. Dry-run apply: only the two read-only steps; the preflight
	// clock check passes against the live agent on every platform.
	firstID, status, applyErr := baselineApply(t, e, map[string]any{"dry_run": true})
	require.Empty(t, applyErr, "preflight must pass on a healthy agent")
	require.NotEqual(t, "failed", status, "preflight failure must not happen on a healthy agent")

	if runtime.GOOS == "linux" {
		// 2. The task succeeds within 5 seconds; events carry the
		// SELinux state and the disk identification result.
		task, events := taskWaitStatus(t, e, firstID, "succeeded", 5*time.Second)
		require.Equal(t, e.nodeID, task.NodeID)
		require.Equal(t, "baseline", task.Instance)
		firstResults := requireBaselineReadOnlyEvents(t, events)

		// 3. Repeat apply: the first task is terminal, so the
		// "baseline" instance lock is released and the second task is
		// accepted (no 409) and succeeds as well.
		secondID, status, applyErr := baselineApply(t, e, map[string]any{"dry_run": true})
		require.Empty(t, applyErr, "second preflight must pass")
		require.NotEqual(t, "failed", status)
		require.NotEqual(t, firstID, secondID, "each apply creates a new task")
		_, secondEvents := taskWaitStatus(t, e, secondID, "succeeded", 5*time.Second)
		secondResults := requireBaselineReadOnlyEvents(t, secondEvents)

		// The read-only modules are idempotent: re-applying the same
		// params yields identical step results (nothing changed).
		require.Equal(t, firstResults["selinux.check"], secondResults["selinux.check"],
			"selinux.check result must be stable across applies")
		require.Equal(t, firstResults["disk.identify"], secondResults["disk.identify"],
			"disk.identify result must be stable across applies")
		return
	}

	// Non-Linux: the read-only modules return ErrUnsupportedPlatform
	// (Task 4/5 contract), so the dispatched task fails at selinux.check.
	task, events := taskWaitStatus(t, e, firstID, "failed", 5*time.Second)
	require.Equal(t, e.nodeID, task.NodeID)
	require.Equal(t, "baseline", task.Instance)
	firstMsg := requireBaselineUnsupportedEvents(t, events)

	// Repeat apply: the failed task is terminal, so the "baseline"
	// instance lock is released and the second task is accepted (no
	// 409) and fails the same way.
	secondID, status, applyErr := baselineApply(t, e, map[string]any{"dry_run": true})
	require.Empty(t, applyErr, "second preflight must pass")
	require.NotEqual(t, "failed", status)
	require.NotEqual(t, firstID, secondID, "each apply creates a new task")
	_, secondEvents := taskWaitStatus(t, e, secondID, "failed", 5*time.Second)
	secondMsg := requireBaselineUnsupportedEvents(t, secondEvents)
	require.Equal(t, firstMsg, secondMsg, "repeated apply must fail identically")
}

// TestProbeEndToEnd exercises the Probe RPC directly over the live
// server→agent gRPC session (the control plane exposes no Probe
// forwarding API): port_free on a reserved-then-released ephemeral port,
// disk_free on a temp directory with a 1Ki minimum, and clock. All
// items must pass and the reported agent time must be within 2s of the
// control plane's clock.
func TestProbeEndToEnd(t *testing.T) {
	e := startTaskEnv(t)
	workDir := t.TempDir()
	e.runAgent(t, workDir, nil)

	// The agent's session must be registered on the control plane.
	var sess *server.Session
	require.Eventually(t, func() bool {
		var ok bool
		sess, ok = e.srv.Session(e.nodeID)
		return ok
	}, 5*time.Second, 50*time.Millisecond, "agent session never registered on the control plane")

	port := freePort(t)
	portArgs, err := json.Marshal(map[string]any{"port": port})
	require.NoError(t, err)
	diskArgs, err := json.Marshal(map[string]any{"path": workDir, "min": "1Ki"})
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := sess.Agent.Probe(ctx, &agentv1.ProbeRequest{Items: []*agentv1.ProbeItem{
		{Id: "port", Type: "port_free", Args: portArgs},
		{Id: "disk", Type: "disk_free", Args: diskArgs},
		{Id: "clock", Type: "clock", Args: []byte(`{}`)},
	}})
	require.NoError(t, err, "Probe RPC")
	require.Len(t, res.GetOutcomes(), 3, "one outcome per item")
	for i, wantID := range []string{"port", "disk", "clock"} {
		o := res.GetOutcomes()[i]
		require.Equal(t, wantID, o.GetId())
		require.True(t, o.GetOk(), "probe %s must pass: %s", wantID, o.GetMessage())
	}

	// The agent's wall clock is within the 2s preflight threshold of
	// the control plane's clock (same machine in this test).
	skew := time.UnixMilli(res.GetAgentTime()).Sub(time.Now())
	if skew < 0 {
		skew = -skew
	}
	require.Less(t, skew, 2*time.Second, "agent clock skew")
}
