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
	"fmt"
	"strings"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// DefaultClockSkewThreshold is the maximum tolerated absolute difference
// between the agent clock and the control-plane clock for the preflight
// clock check.
const DefaultClockSkewThreshold = 2 * time.Second

// PreflightOptions tunes the preflight runner. Zero-valued fields keep
// their defaults.
type PreflightOptions struct {
	ClockSkewThreshold time.Duration // defaults to DefaultClockSkewThreshold
}

// WithPreflightOptions applies preflight settings; zero-valued fields are
// ignored.
func WithPreflightOptions(o PreflightOptions) Option {
	return func(s *Service) {
		if o.ClockSkewThreshold > 0 {
			s.clockSkewThreshold = o.ClockSkewThreshold
		}
	}
}

// WithClockSkewThreshold overrides DefaultClockSkewThreshold for the
// preflight clock check. Non-positive values are ignored.
func WithClockSkewThreshold(d time.Duration) Option {
	return WithPreflightOptions(PreflightOptions{ClockSkewThreshold: d})
}

// PreflightOutcome is the evaluated result of one preflight check item
// executed against a live agent.
type PreflightOutcome struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Args    json.RawMessage `json:"args"`
	OK      bool            `json:"ok"`
	Message string          `json:"message"`
}

// EvaluatePreflight renders and executes the package's preflight checks on the
// node's live agent, returning per-item outcomes. It returns a non-nil error
// only when the node is offline, args fail to render, or the Probe RPC fails.
func (s *Service) EvaluatePreflight(ctx context.Context, nodeID string, items []pkgformat.PreflightItem, ctxData any) ([]PreflightOutcome, error) {
	if len(items) == 0 {
		return nil, nil
	}
	sess, ok := s.sessions.Session(nodeID)
	if !ok {
		return nil, fmt.Errorf("task: preflight: node %s is offline", nodeID)
	}

	req := &agentv1.ProbeRequest{Items: make([]*agentv1.ProbeItem, 0, len(items))}
	for i, item := range items {
		args, err := renderPreflightArgs(item.Type, item.Args, ctxData)
		if err != nil {
			return nil, fmt.Errorf("task: preflight[%d] (%s): %w", i, item.Type, err)
		}
		req.Items = append(req.Items, &agentv1.ProbeItem{
			Id:   fmt.Sprintf("%s-%d", item.Type, i),
			Type: item.Type,
			Args: args,
		})
	}

	res, err := sess.AgentClient().Probe(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("task: preflight probe on node %s: %w", nodeID, err)
	}
	now := time.Now()

	outcomes := make(map[string]*agentv1.ProbeOutcome, len(res.GetOutcomes()))
	for _, o := range res.GetOutcomes() {
		outcomes[o.GetId()] = o
	}

	results := make([]PreflightOutcome, 0, len(req.GetItems()))
	for _, item := range req.GetItems() {
		out := PreflightOutcome{
			ID:   item.GetId(),
			Type: item.GetType(),
			Args: json.RawMessage(item.GetArgs()),
		}
		if item.GetType() == "clock" {
			skew := time.UnixMilli(res.GetAgentTime()).Sub(now)
			if skew > s.clockSkewThreshold || skew < -s.clockSkewThreshold {
				out.OK = false
				out.Message = fmt.Sprintf("clock skew %s exceeds threshold %s",
					skew.Truncate(time.Millisecond), s.clockSkewThreshold)
			} else {
				out.OK = true
				out.Message = fmt.Sprintf("clock skew %s within threshold %s",
					skew.Truncate(time.Millisecond), s.clockSkewThreshold)
			}
			results = append(results, out)
			continue
		}
		o, ok := outcomes[item.GetId()]
		if !ok {
			out.OK = false
			out.Message = "no probe outcome reported"
		} else {
			out.OK = o.GetOk()
			out.Message = o.GetMessage()
		}
		results = append(results, out)
	}
	return results, nil
}

// RunPreflight renders and executes the package's preflight checks on the
// node's live agent. Any failed item aborts with an error naming the item id
// and message.
func (s *Service) RunPreflight(ctx context.Context, nodeID string, items []pkgformat.PreflightItem, ctxData any) error {
	results, err := s.EvaluatePreflight(ctx, nodeID, items, ctxData)
	if err != nil {
		return err
	}
	var failures []string
	for _, r := range results {
		if !r.OK {
			failures = append(failures, fmt.Sprintf("%s: %s", r.ID, r.Message))
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("task: preflight failed on node %s: %s", nodeID, strings.Join(failures, "; "))
	}
	return nil
}

// renderPreflightArgs renders the whole args JSON string once (templates
// sit inside string values) and re-validates the result as JSON, so a
// rendered value that breaks the JSON structure is rejected before the
// probe runs.
func renderPreflightArgs(typ string, args json.RawMessage, ctxData any) ([]byte, error) {
	rendered, err := render.Render(string(args), ctxData)
	if err != nil {
		return nil, fmt.Errorf("render args: %w", err)
	}
	var v any
	if err := json.Unmarshal([]byte(rendered), &v); err != nil {
		return nil, fmt.Errorf("rendered args are not valid JSON: %w", err)
	}
	return pkgformat.NormalizeRenderedPreflightArgs(typ, []byte(rendered))
}

// CreateWithPreflight creates a pending task, runs the preflight checks
// and only dispatches when they pass. A failed preflight marks the task
// failed with a task_failed event carrying the reason (releasing the
// instance lock) and returns the task together with the preflight error.
// An empty item list behaves like Create. It is CreateWithPreflightSecrets
// with no secrets to mask.
func (s *Service) CreateWithPreflight(ctx context.Context, nodeID, instance string, steps []*agentv1.Step, items []pkgformat.PreflightItem, ctxData any) (store.Task, error) {
	return s.CreateWithPreflightSecrets(ctx, nodeID, instance, steps, items, ctxData, nil)
}

// CreateWithPreflightSecrets is CreateWithPreflight plus secret masking:
// the given secret plaintexts are registered for the task right after the
// record is created and before preflight/dispatch, so every event ingested
// for the task (including the preflight failure reason) is masked against
// them. The registration precedes the dispatch goroutine, eliminating the
// race where an early event could be stored before its secrets are known.
// The secrets are cleared when the task reaches a terminal status.
func (s *Service) CreateWithPreflightSecrets(ctx context.Context, nodeID, instance string, steps []*agentv1.Step, items []pkgformat.PreflightItem, ctxData any, secrets []string) (store.Task, error) {
	t, err := s.createRecord(ctx, nodeID, instance, steps)
	if err != nil {
		return store.Task{}, err
	}
	s.RegisterTaskSecrets(t.ID, secrets)
	if err := s.RunPreflight(ctx, nodeID, items, ctxData); err != nil {
		now := time.Now()
		if uerr := s.store.UpdateTaskStatus(ctx, t.ID, store.TaskStatusFailed, now); uerr != nil {
			s.log.Error("task: mark preflight failure", "task_id", t.ID, "err", uerr)
		}
		if _, aerr := s.store.AppendTaskEvents(ctx, []store.TaskEventRecord{{
			TaskID:    t.ID,
			Seq:       1,
			Type:      EventTaskFailed,
			Timestamp: now,
			Message:   s.maskMessage(t.ID, err.Error()),
		}}); aerr != nil {
			s.log.Error("task: record preflight failure event", "task_id", t.ID, "err", aerr)
		}
		s.clearTaskSecrets(t.ID)
		t.Status = store.TaskStatusFailed
		t.UpdatedAt = now
		return t, err
	}
	if sess, ok := s.sessions.Session(nodeID); ok {
		go s.dispatch(t, sess)
	}
	return t, nil
}
