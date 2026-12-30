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
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/store"
)

// requireReadyApproval is the gate in front of a high-risk side effect.
// It returns true only when the caller may proceed. Otherwise the response
// is already written: 202 when an approval is still needed, or an error.
func requireReadyApproval(w http.ResponseWriter, r *http.Request, st *store.Store, operation, payload string) bool {
	sess := SessionFromContext(r.Context())
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	now := time.Now()
	required, err := approvalRequired(r.Context(), st, operation)
	if err != nil {
		slog.Error("api: read approval policy", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if !required {
		return true
	}
	id := strings.TrimSpace(r.Header.Get("X-Approval-Id"))
	if id == "" {
		writePendingApproval(w, r, st, sess.Username, operation, payload, now)
		return false
	}
	rec, err := st.GetApproval(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "approval not found")
		return false
	}
	if err != nil {
		slog.Error("api: get approval", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if rec.Requester != sess.Username || rec.Operation != operation || rec.Payload != payload {
		writeError(w, http.StatusConflict, "approval does not match this request")
		return false
	}
	if !rec.ExpiresAt.After(now) {
		writeError(w, http.StatusConflict, "approval expired")
		return false
	}
	if rec.Status != "approved" {
		writeError(w, http.StatusConflict, "approval is not approved")
		return false
	}
	// A signed-off uninstall must still be in both users' current scopes.
	if isUninstallApproval(operation, payload) {
		approver, err := st.GetUser(r.Context(), rec.Approver)
		if err != nil || rec.Requester == rec.Approver || !callerMayApprove(r.Context(), st, approver, rec) {
			writeError(w, http.StatusForbidden, "forbidden")
			return false
		}
		now = time.Now() // Scope checks may outlast the remaining approval window.
	}
	if err := st.ConsumeApproval(r.Context(), id, sess.Username, operation, payload, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fresh, gerr := st.GetApproval(r.Context(), id)
			if gerr == nil && !fresh.ExpiresAt.After(time.Now()) {
				writeError(w, http.StatusConflict, "approval expired")
				return false
			}
			writeError(w, http.StatusConflict, "approval is not approved")
			return false
		}
		slog.Error("api: consume approval", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	return true
}

func writePendingApproval(w http.ResponseWriter, r *http.Request, st *store.Store, requester, operation, payload string, now time.Time) {
	rec, err := st.FindOpenApproval(r.Context(), requester, operation, payload, now)
	if errors.Is(err, store.ErrNotFound) {
		id, genErr := auth.GenerateSessionID()
		if genErr != nil {
			slog.Error("api: generate approval id", "error", genErr)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := st.CreateApproval(r.Context(), id, operation, payload, requester, now); err != nil {
			slog.Error("api: create approval", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		rec = store.Approval{ID: id, Operation: operation, Status: "pending"}
	} else if err != nil {
		slog.Error("api: find open approval", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"approval_required": true,
		"id":                rec.ID,
		"operation":         operation,
		"status":            rec.Status,
	})
}

func createApprovalHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		var body struct {
			Operation string `json:"operation"`
			Payload   string `json:"payload"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		action, known := approval.ActionFor(body.Operation)
		if !known {
			writeError(w, http.StatusBadRequest, "unknown operation")
			return
		}
		if isUninstallApproval(body.Operation, body.Payload) && !uninstallAllowed(r.Context(), st, body.Payload, user) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if !authz.Allows(user.Role, action) || (body.Operation == "instance.restore" && !instancebackup.RestoreAllowed(r.Context(), st, body.Payload, user)) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		now := time.Now()
		rec, err := st.FindOpenApproval(r.Context(), user.Username, body.Operation, body.Payload, now)
		if errors.Is(err, store.ErrNotFound) {
			id, genErr := auth.GenerateSessionID()
			if genErr != nil {
				slog.Error("api: generate approval id", "error", genErr)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			if err := st.CreateApproval(r.Context(), id, body.Operation, body.Payload, user.Username, now); err != nil {
				slog.Error("api: create approval", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			writeJSON(w, http.StatusCreated, map[string]string{
				"id": id, "operation": body.Operation, "status": "pending",
			})
			return
		}
		if err != nil {
			slog.Error("api: find open approval", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{
			"id": rec.ID, "operation": rec.Operation, "status": rec.Status,
		})
	}
}

func listApprovalsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		rows, err := st.ListApprovals(r.Context())
		if err != nil {
			slog.Error("api: list approvals", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		out := make([]approvalView, 0)
		for _, rec := range rows {
			if rec.Requester == user.Username {
				if isUninstallApproval(rec.Operation, rec.Payload) && !uninstallAllowed(r.Context(), st, rec.Payload, user) {
					continue
				}
				if rec.Operation == "instance.restore" && !instancebackup.RestoreAllowed(r.Context(), st, rec.Payload, user) {
					continue
				}
			} else if rec.Status != "pending" || !callerMayApprove(r.Context(), st, user, rec) {
				continue
			}

			out = append(out, newApprovalView(rec))
		}
		writeJSON(w, http.StatusOK, map[string]any{"approvals": out})
	}
}

func approveApprovalHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		rec, ok := loadApproval(w, r, st)
		if !ok {
			return
		}
		if rec.Requester == user.Username {
			writeError(w, http.StatusForbidden, "cannot approve your own request")
			return
		}
		if !rec.ExpiresAt.After(time.Now()) {
			writeError(w, http.StatusConflict, "approval expired")
			return
		}
		if rec.Status != "pending" {
			writeError(w, http.StatusConflict, "approval is not pending")
			return
		}
		if !callerMayApprove(r.Context(), st, user, rec) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if err := st.ApproveApproval(r.Context(), rec.ID, user.Username, time.Now()); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusConflict, "approval is not pending")
				return
			}
			slog.Error("api: approve approval", "id", rec.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": rec.ID, "status": "approved"})
	}
}

func rejectApprovalHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		rec, ok := loadApproval(w, r, st)
		if !ok {
			return
		}
		if rec.Requester != user.Username && !callerMayApprove(r.Context(), st, user, rec) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		if !rec.ExpiresAt.After(time.Now()) {
			writeError(w, http.StatusConflict, "approval expired")
			return
		}
		if rec.Status != "pending" {
			writeError(w, http.StatusConflict, "approval is not pending")
			return
		}
		if err := st.RejectApproval(r.Context(), rec.ID, time.Now()); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusConflict, "approval is not pending")
				return
			}
			slog.Error("api: reject approval", "id", rec.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"id": rec.ID, "status": "rejected"})
	}
}

func getApprovalPolicyHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := loadActionUser(w, r, st); !ok {
			return
		}
		ops, err := effectiveOperations(r.Context(), st)
		if err != nil {
			slog.Error("api: read approval policy", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"operations": ops})
	}
}

func putApprovalPolicyHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Operations *[]string `json:"operations"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if body.Operations == nil {
			writeError(w, http.StatusBadRequest, "operations is required")
			return
		}
		seen := map[string]bool{}
		ops := make([]string, 0, len(*body.Operations))
		for _, name := range *body.Operations {
			name = strings.TrimSpace(name)
			if name == "" || seen[name] {
				continue
			}
			if _, ok := approval.ActionFor(name); !ok {
				writeError(w, http.StatusBadRequest, "unknown operation")
				return
			}
			seen[name] = true
			ops = append(ops, name)
		}
		if err := st.PutSetting(r.Context(), store.ApprovalOperationsSetting, strings.Join(ops, ",")); err != nil {
			slog.Error("api: write approval policy", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"operations": ops})
	}
}

type approvalView struct {
	ID        string    `json:"id"`
	Operation string    `json:"operation"`
	Payload   string    `json:"payload"`
	Requester string    `json:"requester"`
	Approver  string    `json:"approver"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func newApprovalView(rec store.Approval) approvalView {
	return approvalView{
		ID: rec.ID, Operation: rec.Operation, Payload: rec.Payload,
		Requester: rec.Requester, Approver: rec.Approver, Status: rec.Status,
		CreatedAt: rec.CreatedAt, ExpiresAt: rec.ExpiresAt,
	}
}

func loadApproval(w http.ResponseWriter, r *http.Request, st *store.Store) (store.Approval, bool) {
	rec, err := st.GetApproval(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "approval not found")
		return store.Approval{}, false
	}
	if err != nil {
		slog.Error("api: get approval", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return store.Approval{}, false
	}
	return rec, true
}

// Unlike deleting only the record (a URL path), uninstall binds the exact
// operation and target set. No SSH credentials are part of this payload.
type uninstallApproval struct {
	Action        string   `json:"action"`
	DeploymentID  string   `json:"deployment_id"`
	NodeIDs       []string `json:"node_ids"`
	RemoveVolumes bool     `json:"remove_volumes"`
}

func isUninstallApproval(operation, payload string) bool {
	return operation == "deployment.delete" && strings.HasPrefix(strings.TrimSpace(payload), "{")
}

func mayUninstallNode(user store.User, dep store.DeploymentRecord, node store.Node) bool {
	return authz.Allows(user.Role, "deployment.apply") && authz.Allows(user.Role, "deployment.delete") &&
		(user.Role == "admin" || len(user.Scope.Groups) == 0 || node.Group != "") &&
		authz.ScopeAllows(user.Role, user.Scope, authz.Resource{DeploymentID: dep.ID, Env: dep.Environment, Group: node.Group})
}

func uninstallAllowed(ctx context.Context, st *store.Store, payload string, users ...store.User) bool {
	var req uninstallApproval
	if json.Unmarshal([]byte(payload), &req) != nil || req.Action != "uninstall" || len(req.NodeIDs) == 0 {
		return false
	}
	canonical, _ := json.Marshal(req)
	if string(canonical) != payload {
		return false
	}
	dep, err := st.GetDeployment(ctx, req.DeploymentID)
	if err != nil || (dep.Runtime != "" && dep.Runtime != "compose") {
		return false
	}
	// GetUser does not include account expiry.
	for _, user := range users {
		expires, err := st.UserExpiresAt(ctx, user.Username)
		if err != nil || (expires != nil && !expires.After(time.Now())) {
			return false
		}
	}
	for i, id := range req.NodeIDs {
		if id == "" || (i > 0 && req.NodeIDs[i-1] >= id) {
			return false
		}
		if _, err := st.GetDeploymentNode(ctx, dep.ID, id); err != nil {
			return false
		}
		node, err := st.GetNode(ctx, id)
		if err != nil {
			return false
		}
		for _, user := range users {
			if !mayUninstallNode(user, dep, node) {
				return false
			}
		}
	}
	return true
}

func callerMayApprove(ctx context.Context, st *store.Store, user store.User, rec store.Approval) bool {
	if isUninstallApproval(rec.Operation, rec.Payload) {
		requester, err := st.GetUser(ctx, rec.Requester)
		return err == nil && uninstallAllowed(ctx, st, rec.Payload, user, requester)
	}
	if rec.Operation == "deployment.delete" && strings.HasSuffix(rec.Payload, "/actions") &&
		strings.Count(strings.TrimPrefix(rec.Payload, "/api/v1/deployments/"), "/") == 1 {
		return false // Old path-only uninstall requests must be resubmitted.
	}
	if rec.Operation == "instance.restore" {
		requester, err := st.GetUser(ctx, rec.Requester)
		return err == nil && instancebackup.RestoreAllowed(ctx, st, rec.Payload, user, requester)
	}
	action, ok := approval.ActionFor(rec.Operation)
	if !ok || !authz.Allows(user.Role, action) {
		return false
	}
	return authz.ScopeAllows(user.Role, user.Scope, approvalResource(rec))
}

// approvalResource is the resource the matching route would check.
// deployment.delete and a scripted change of one deployment carry that
// deployment id. Other operations have no resource column, so the check
// is the same empty resource requireAction uses.
func approvalResource(rec store.Approval) authz.Resource {
	switch rec.Operation {
	case "deployment.delete":
		return authz.Resource{DeploymentID: path.Base(rec.Payload)}
	case "package.script":
		if id, ok := scriptDeploymentID(rec.Payload); ok {
			return authz.Resource{DeploymentID: id}
		}
	default:
	}
	return authz.Resource{}
}

func scriptDeploymentID(payload string) (string, bool) {
	if rest, ok := strings.CutPrefix(payload, "deployment:"); ok && rest != "" && !strings.Contains(rest, "|") {
		return rest, true
	}
	if rest, ok := strings.CutPrefix(payload, "upgrade:"); ok {
		id, _, found := strings.Cut(rest, "|")
		if found && id != "" {
			return id, true
		}
	}
	return "", false
}

func approvalRequired(ctx context.Context, st *store.Store, operation string) (bool, error) {
	ops, err := effectiveOperations(ctx, st)
	if err != nil {
		return false, err
	}
	for _, name := range ops {
		if name == operation {
			return true, nil
		}
	}
	return false, nil
}

func effectiveOperations(ctx context.Context, st *store.Store) ([]string, error) {
	val, err := st.GetSetting(ctx, store.ApprovalOperationsSetting)
	if errors.Is(err, store.ErrNotFound) {
		return approval.DefaultOperations(), nil
	}
	if err != nil {
		return nil, err
	}
	return approval.ParseOperations(val)
}
