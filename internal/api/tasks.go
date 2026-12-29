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

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// createTaskRequest is the body of POST /api/v1/tasks. Instance is
// optional: an empty instance locks the whole node instead of a single
// (node, instance) pair.
type createTaskRequest struct {
	NodeID   string            `json:"node_id"`
	Instance string            `json:"instance"`
	Steps    []taskStepRequest `json:"steps"`
}

// taskStepRequest is one step of a createTaskRequest. Args is a JSON
// object; it is stored verbatim as the step's raw JSON bytes.
type taskStepRequest struct {
	ID             string          `json:"id"`
	IdempotencyKey string          `json:"idempotency_key"`
	Module         string          `json:"module"`
	Args           json.RawMessage `json:"args"`
	TimeoutSeconds int64           `json:"timeout_seconds"`
}

// taskStepView is the JSON representation of a step in task responses.
// Args is rendered as the original JSON object, not the base64 form the
// protobuf bytes field takes in the stored spec.
type taskStepView struct {
	ID             string          `json:"id"`
	IdempotencyKey string          `json:"idempotency_key"`
	Module         string          `json:"module"`
	Args           json.RawMessage `json:"args"`
	TimeoutSeconds int64           `json:"timeout_seconds"`
}

// taskView is the JSON representation of a task in management API
// responses. Times are RFC3339.
type taskView struct {
	ID        string         `json:"id"`
	NodeID    string         `json:"node_id"`
	Instance  string         `json:"instance"`
	Status    string         `json:"status"`
	Steps     []taskStepView `json:"steps"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// taskEventView is the JSON representation of one task event. Result is
// the raw JSON step result and is omitted for events without one.
type taskEventView struct {
	TaskID    string          `json:"task_id"`
	StepID    string          `json:"step_id"`
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	Timestamp time.Time       `json:"timestamp"`
	Message   string          `json:"message"`
	ExitCode  int32           `json:"exit_code"`
	Result    json.RawMessage `json:"result,omitempty"`
}

// newTaskView converts a stored task to its API representation, decoding
// the stored spec back into step views with JSON-object args.
func newTaskView(t store.Task) (taskView, error) {
	steps, err := taskStepViews(t.Spec)
	if err != nil {
		return taskView{}, err
	}
	return taskView{
		ID:        t.ID,
		NodeID:    t.NodeID,
		Instance:  t.Instance,
		Status:    t.Status,
		Steps:     steps,
		CreatedAt: t.CreatedAt,
		UpdatedAt: t.UpdatedAt,
	}, nil
}

// taskStepViews decodes a stored spec (the JSON-serialized protobuf step
// list, whose args field is base64) into step views carrying the original
// JSON-object args.
func taskStepViews(spec []byte) ([]taskStepView, error) {
	var steps []*agentv1.Step
	if err := json.Unmarshal(spec, &steps); err != nil {
		return nil, err
	}
	views := make([]taskStepView, 0, len(steps))
	for _, s := range steps {
		args := json.RawMessage(s.GetArgs())
		if len(args) == 0 {
			args = json.RawMessage("{}")
		}
		views = append(views, taskStepView{
			ID:             s.GetId(),
			IdempotencyKey: s.GetIdempotencyKey(),
			Module:         s.GetModule(),
			Args:           args,
			TimeoutSeconds: s.GetTimeoutSeconds(),
		})
	}
	return views, nil
}

// createTaskHandler serves POST /api/v1/tasks: it persists a new pending
// task for the node and dispatches it when the node is online. Success
// yields 201 with the task; an active task on the same (node, instance)
// yields 409 and an unknown node 404. When no task service is configured
// the endpoint reports 501.
//
// The AuditLog middleware already records task.create for this route;
// the handler must not write an audit entry itself.
func createTaskHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createTaskRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.NodeID = strings.TrimSpace(req.NodeID)
		if req.NodeID == "" {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return
		}
		if len(req.Steps) == 0 {
			writeError(w, http.StatusBadRequest, "steps must not be empty")
			return
		}
		steps := make([]*agentv1.Step, 0, len(req.Steps))
		for i, s := range req.Steps {
			if strings.TrimSpace(s.ID) == "" {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("steps[%d].id is required", i))
				return
			}
			if s.IdempotencyKey == "" {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("steps[%d].idempotency_key is required", i))
				return
			}
			if strings.TrimSpace(s.Module) == "" {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("steps[%d].module is required", i))
				return
			}
			if strings.TrimSpace(s.Module) == "command.exec" {
				writeError(w, http.StatusBadRequest, "command.exec must use /api/v1/commands")
				return
			}
			if s.TimeoutSeconds < 0 {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("steps[%d].timeout_seconds must not be negative", i))
				return
			}
			args := bytes.TrimSpace(s.Args)
			if len(args) == 0 {
				args = []byte("{}")
			} else if args[0] != '{' || !json.Valid(args) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("steps[%d].args must be a JSON object", i))
				return
			}
			steps = append(steps, &agentv1.Step{
				Id:             s.ID,
				IdempotencyKey: s.IdempotencyKey,
				Module:         s.Module,
				Args:           args,
				TimeoutSeconds: s.TimeoutSeconds,
			})
		}
		n, err := st.GetNode(r.Context(), req.NodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node not found")
				return
			}
			slog.Error("api: get node for task", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		t, err := svc.Create(r.Context(), req.NodeID, req.Instance, steps)
		if errors.Is(err, store.ErrTaskLocked) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			slog.Error("api: create task", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		view, err := newTaskView(t)
		if err != nil {
			slog.Error("api: decode created task spec", "task_id", t.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"task": view})
	}
}

// listTasksHandler serves GET /api/v1/tasks. The optional node_id and
// status query parameters filter the list by exact match; without them
// every in-scope task is returned, newest first. When no task service is
// configured the endpoint reports 501.
func listTasksHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		nodeID := r.URL.Query().Get("node_id")
		if nodeID != "" && st != nil {
			if n, err := st.GetNode(r.Context(), nodeID); err == nil {
				if !hideOutOfScope(w, r, st, n.Group) {
					return
				}
			}
		}
		tasks, err := svc.List(r.Context(), nodeID, r.URL.Query().Get("status"))
		if err != nil {
			slog.Error("api: list tasks", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		// Many historical tasks can share the same deployment and node.
		type target struct{ deployment, node string }
		visible := make(map[target]bool)
		views := make([]taskView, 0, len(tasks))
		for _, t := range tasks {
			key := target{t.DeploymentID, t.NodeID}
			if _, checked := visible[key]; !checked {
				visible[key] = taskAllowed(r.Context(), st, user, t)
			}
			if !visible[key] {
				continue
			}
			view, err := newTaskView(t)
			if err != nil {
				slog.Error("api: decode task spec", "task_id", t.ID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			views = append(views, view)
		}
		writeJSON(w, http.StatusOK, map[string]any{"tasks": views})
	}
}

// Backup and restore tasks are bound to a deployment as well as a node.
// Other tasks retain their original node-group visibility.
func taskAllowed(ctx context.Context, st *store.Store, user store.User, t store.Task) bool {
	if t.DeploymentID != "" {
		return backupSourceAllowed(ctx, st, user, t.DeploymentID, t.NodeID)
	}
	if user.Role == "admin" || len(user.Scope.Groups) == 0 {
		return true
	}
	node, err := st.GetNode(ctx, t.NodeID)
	return err == nil && authz.ScopeAllows(user.Role, user.Scope, authz.Resource{Group: node.Group})
}

func requireTaskScope(w http.ResponseWriter, r *http.Request, st *store.Store, t store.Task) bool {
	user, ok := loadActionUser(w, r, st)
	if !ok {
		return false
	}
	if !taskAllowed(r.Context(), st, user, t) {
		writeError(w, http.StatusNotFound, "task not found")
		return false
	}
	return true
}

// getTaskHandler serves GET /api/v1/tasks/{id}: the task together with
// its events in ascending seq order. Unknown ids yield 404. When no task
// service is configured the endpoint reports 501.
func getTaskHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		t, evs, err := svc.Get(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		if err != nil {
			slog.Error("api: get task", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !requireTaskScope(w, r, st, t) {
			return
		}
		view, err := newTaskView(t)
		if err != nil {
			slog.Error("api: decode task spec", "task_id", t.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		eventViews := make([]taskEventView, 0, len(evs))
		for _, ev := range evs {
			result := ev.Result
			if strings.HasPrefix(t.Instance, "drift-") {
				result = redactDriftResult(result)
			}
			eventViews = append(eventViews, taskEventView{
				TaskID:    ev.TaskID,
				StepID:    ev.StepID,
				Seq:       ev.Seq,
				Type:      ev.Type,
				Timestamp: ev.Timestamp,
				Message:   ev.Message,
				ExitCode:  ev.ExitCode,
				Result:    json.RawMessage(result),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"task": view, "events": eventViews})
	}
}

// redactDriftResult drops file bodies from a drift.check step result so
// the task API cannot bypass drift-record masking. Unparseable results
// are replaced rather than returned.
func redactDriftResult(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	var parsed struct {
		Mismatches []struct {
			Path      string `json:"path"`
			Expected  string `json:"expected"`
			Actual    string `json:"actual"`
			Content   string `json:"content"`
			Truncated bool   `json:"truncated"`
		} `json:"mismatches"`
		Checked int `json:"checked"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return []byte(`{"redacted":true}`)
	}
	for i := range parsed.Mismatches {
		if parsed.Mismatches[i].Content != "" {
			parsed.Mismatches[i].Content = ""
			parsed.Mismatches[i].Truncated = true
		}
	}
	blob, err := json.Marshal(parsed)
	if err != nil {
		return []byte(`{"redacted":true}`)
	}
	return blob
}

// cancelTaskHandler serves POST /api/v1/tasks/{id}/cancel: it asks the
// agent to cancel the task when the node is online, or marks an offline
// task cancelled directly. Success yields 204; unknown ids 404.
// Cancelling an already terminal task is a no-op and still yields 204.
// When no task service is configured the endpoint reports 501.
//
// The AuditLog middleware already records task.cancel for this route;
// the handler must not write an audit entry itself.
func cancelTaskHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		// Local workers register cancellation before publishing the task.
		// Never signal one until the stored target has been authorized.
		t, err := st.GetTask(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		if err != nil {
			slog.Error("api: get task before cancel", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !requireTaskScope(w, r, st, t) {
			return
		}
		cancelSSHTask(id)
		err = svc.Cancel(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		if err != nil {
			slog.Error("api: cancel task", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
