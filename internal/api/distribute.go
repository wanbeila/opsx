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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// distributeRequest is the body of POST /api/v1/files. Content is the
// file bytes (base64 in JSON). The audit record keeps path and sha256
// and never the content.
type distributeRequest struct {
	NodeID  string `json:"node_id"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Content []byte `json:"content"`
}

// distributeHandler serves POST /api/v1/files: it creates one
// file.distribute task for the node. The caller needs node.exec.
// Success yields 201 with the task. This handler writes its own audit
// entry so the file bytes are not copied into the audit log.
func distributeHandler(svc *task.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		var req distributeRequest
		defer func() {
			auditFileDistribute(r, st, req.Path, req.SHA256, rec.status)
		}()

		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(rec, http.StatusBadRequest, "invalid request body")
			return
		}
		req.NodeID = strings.TrimSpace(req.NodeID)
		req.Path = strings.TrimSpace(req.Path)
		req.SHA256 = strings.TrimSpace(req.SHA256)
		if req.NodeID == "" {
			writeError(rec, http.StatusBadRequest, "node_id is required")
			return
		}
		if req.Path == "" {
			writeError(rec, http.StatusBadRequest, "path is required")
			return
		}
		if req.SHA256 == "" {
			writeError(rec, http.StatusBadRequest, "sha256 is required")
			return
		}
		if svc == nil {
			writeError(rec, http.StatusNotImplemented, "task service not configured")
			return
		}
		n, err := st.GetNode(r.Context(), req.NodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(rec, http.StatusNotFound, "node not found")
				return
			}
			slog.Error("api: get node for file distribute", "node_id", req.NodeID, "error", err)
			writeError(rec, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(rec, r, st, n.Group) {
			return
		}
		args, err := json.Marshal(struct {
			Path    string `json:"path"`
			SHA256  string `json:"sha256"`
			Content []byte `json:"content"`
		}{Path: req.Path, SHA256: req.SHA256, Content: req.Content})
		if err != nil {
			writeError(rec, http.StatusInternalServerError, "internal error")
			return
		}
		var keyBytes [16]byte
		if _, err := rand.Read(keyBytes[:]); err != nil {
			slog.Error("api: distribute idempotency key", "error", err)
			writeError(rec, http.StatusInternalServerError, "internal error")
			return
		}
		created, err := svc.Create(r.Context(), req.NodeID, "file.distribute", []*agentv1.Step{{
			Id:             "distribute",
			IdempotencyKey: hex.EncodeToString(keyBytes[:]),
			Module:         "file.distribute",
			Args:           args,
			TimeoutSeconds: 60,
		}})
		if errors.Is(err, store.ErrTaskLocked) {
			writeError(rec, http.StatusConflict, err.Error())
			return
		}
		if err != nil {
			slog.Error("api: create file distribute task", "node_id", req.NodeID, "error", err)
			writeError(rec, http.StatusInternalServerError, "internal error")
			return
		}
		view, err := newTaskView(created)
		if err != nil {
			slog.Error("api: decode file distribute task", "task_id", created.ID, "error", err)
			writeError(rec, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(rec, http.StatusCreated, map[string]any{"task": view})
	}
}

// auditFileDistribute records file.distribute with the destination and
// checksum only. A failing write is logged and does not change the
// response the handler already sent.
func auditFileDistribute(r *http.Request, st *store.Store, path, sum string, status int) {
	actor := "anonymous"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	params, err := json.Marshal(map[string]string{
		"path":   path,
		"sha256": sum,
	})
	if err != nil {
		params = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "file.distribute",
		TargetType: "file",
		TargetID:   path,
		Params:     string(params),
		Result:     auditResult(status),
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write audit log", "action", "file.distribute", "error", err)
	}
}
