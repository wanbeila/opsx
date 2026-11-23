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
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// commandInstance is the task lock key for ad-hoc commands. It is not
// empty, so a command does not freeze every other task on the node.
const commandInstance = "adhoc"

type commandRequest struct {
	NodeID string   `json:"node_id"`
	Argv   []string `json:"argv"`
}

type commandExecArgs struct {
	Argv     []string `json:"argv"`
	Approved bool     `json:"approved,omitempty"`
}

// createCommandHandler serves POST /api/v1/commands. An allowlisted
// command skips approval. Anything else, including a node that has not
// reported a policy summary, consumes a command.exec approval first.
// The task is still only a request: the agent accepts it only when its
// own policy file agrees.
func createCommandHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req commandRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.NodeID = strings.TrimSpace(req.NodeID)
		if req.NodeID == "" {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return
		}
		if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
			writeError(w, http.StatusBadRequest, "argv is required")
			return
		}
		n, err := st.GetNode(r.Context(), req.NodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "node not found")
				return
			}
			slog.Error("api: get node for command", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		if isShellCommand(req.Argv[0]) {
			auditCommand(r, st, req.NodeID, req.Argv, http.StatusBadRequest)
			writeError(w, http.StatusBadRequest, "不通过 shell 执行")
			return
		}
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "task service not configured")
			return
		}
		allowlisted, err := commandAllowlisted(r, st, req.NodeID, req.Argv[0])
		if err != nil {
			slog.Error("api: read policy summary", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var consumedApproval bool
		var approvalPayload string
		if !allowlisted {
			payload, err := commandApprovalPayload(req.NodeID, req.Argv)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid request body")
				return
			}
			approvalPayload = payload
			if !requireReadyApproval(w, r, st, "command.exec", payload) {
				return
			}
			consumedApproval = commandApprovalConsumed(r, st, payload)
		}
		key, err := auth.GenerateSessionID()
		if err != nil {
			slog.Error("api: command idempotency key", "error", err)
			restoreCommandApproval(r, st, approvalPayload, consumedApproval)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		rawArgs, err := json.Marshal(commandExecArgs{Argv: req.Argv, Approved: !allowlisted})
		if err != nil {
			slog.Error("api: marshal command args", "error", err)
			restoreCommandApproval(r, st, approvalPayload, consumedApproval)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		created, err := svc.Create(r.Context(), req.NodeID, commandInstance, []*agentv1.Step{{
			Id:             "command",
			IdempotencyKey: key,
			Module:         "command.exec",
			Args:           rawArgs,
		}})
		if err != nil {
			restoreCommandApproval(r, st, approvalPayload, consumedApproval)
			if errors.Is(err, store.ErrTaskLocked) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			slog.Error("api: create command task", "node_id", req.NodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		auditCommand(r, st, req.NodeID, req.Argv, http.StatusCreated)
		view, err := newTaskView(created)
		if err != nil {
			slog.Error("api: decode command task", "task_id", created.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"task": view})
	}
}

// commandAllowlisted reports whether the stored policy summary lists
// argv0. A missing summary is not an allowlist: the caller must get
// approval. Matching uses the command basename, so extra arguments do
// not matter and a path prefix does not hide the name.
func commandAllowlisted(r *http.Request, st *store.Store, nodeID, argv0 string) (bool, error) {
	sum, ok, err := st.GetNodePolicySummary(r.Context(), nodeID)
	if err != nil || !ok {
		return false, err
	}
	base := commandArgvBase(argv0)
	for _, name := range sum.ReadonlyAllowlist {
		if commandArgvBase(name) == base {
			return true, nil
		}
	}
	return false, nil
}

func commandApprovalConsumed(r *http.Request, st *store.Store, payload string) bool {
	sess := SessionFromContext(r.Context())
	if sess == nil {
		return false
	}
	id := strings.TrimSpace(r.Header.Get("X-Approval-Id"))
	if id == "" {
		return false
	}
	rec, err := st.GetApproval(r.Context(), id)
	if err != nil {
		return false
	}
	return rec.Status == "consumed" && rec.Requester == sess.Username && rec.Operation == "command.exec" && rec.Payload == payload
}

func restoreCommandApproval(r *http.Request, st *store.Store, payload string, consumed bool) {
	if !consumed {
		return
	}
	sess := SessionFromContext(r.Context())
	if sess == nil {
		return
	}
	id := strings.TrimSpace(r.Header.Get("X-Approval-Id"))
	if id == "" {
		return
	}
	if err := st.RestoreConsumedApproval(r.Context(), id, sess.Username, "command.exec", payload); err != nil {
		slog.Error("api: restore command approval", "id", id, "error", err)
	}
}

func commandApprovalPayload(nodeID string, argv []string) (string, error) {
	raw, err := json.Marshal(commandRequest{NodeID: nodeID, Argv: argv})
	if err != nil {
		return "", err
	}
	return approval.BindPayload("command", nodeID, raw)
}

func commandArgvBase(argv0 string) string {
	base := argv0
	if i := strings.LastIndexAny(argv0, `/\`); i >= 0 {
		base = argv0[i+1:]
	}
	return base
}

// isShellCommand reports sh, bash, cmd, and powershell, including a
// path and one trailing .exe. An allowlist entry does not override it.
func isShellCommand(argv0 string) bool {
	base := strings.ToLower(commandArgvBase(argv0))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "sh", "bash", "cmd", "powershell":
		return true
	default:
		return false
	}
}

// auditCommand records one command.exec row with the full argv and the
// node id. The joined command is included so the argv is readable as
// one line as well as as a JSON array.
func auditCommand(r *http.Request, st *store.Store, nodeID string, argv []string, status int) {
	actor := "anonymous"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	params, err := json.Marshal(struct {
		NodeID  string   `json:"node_id"`
		Argv    []string `json:"argv"`
		Command string   `json:"command"`
	}{NodeID: nodeID, Argv: argv, Command: strings.Join(argv, " ")})
	if err != nil {
		params = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "command.exec",
		TargetType: "node",
		TargetID:   nodeID,
		Params:     string(params),
		Result:     auditResult(status),
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write audit log", "action", "command.exec", "error", err)
	}
}
