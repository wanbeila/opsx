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
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/drift"
	"github.com/suaniao-tech/opsx/internal/store"
)

// driftView is one drift record. expected_content and expected_hint are
// set only on the single-record read: the expected side is a fresh render
// of the file before patches, and the hint explains an empty side.
type driftView struct {
	ID              string     `json:"id"`
	DeploymentID    string     `json:"deployment_id"`
	NodeID          string     `json:"node_id"`
	Path            string     `json:"path"`
	ExpectedSHA     string     `json:"expected_sha"`
	ActualSHA       string     `json:"actual_sha"`
	ActualContent   string     `json:"actual_content"`
	Truncated       bool       `json:"truncated"`
	Status          string     `json:"status"`
	DetectedAt      time.Time  `json:"detected_at"`
	ResolvedAt      *time.Time `json:"resolved_at,omitempty"`
	ResolvedBy      string     `json:"resolved_by,omitempty"`
	ExpectedContent string     `json:"expected_content,omitempty"`
	ExpectedHint    string     `json:"expected_hint,omitempty"`
}

type patchView struct {
	DeploymentID string    `json:"deployment_id"`
	Path         string    `json:"path"`
	Content      string    `json:"content"`
	AcceptedBy   string    `json:"accepted_by"`
	CreatedAt    time.Time `json:"created_at"`
}

func listDriftHandler(svc *drift.Service, deps *deployment.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "drift service not configured")
			return
		}
		q := r.URL.Query()
		recs, err := svc.List(r.Context(), store.DriftFilter{
			DeploymentID: q.Get("deployment_id"),
			NodeID:       q.Get("node_id"),
			Status:       q.Get("status"),
		})
		if err != nil {
			slog.Error("api: list drift", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]driftView, 0, len(recs))
		for _, rec := range recs {
			views = append(views, newDriftView(r.Context(), deps, rec, false))
		}
		writeJSON(w, http.StatusOK, map[string]any{"drift": views})
	}
}

func getDriftHandler(svc *drift.Service, deps *deployment.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "drift service not configured")
			return
		}
		rec, err := svc.Get(r.Context(), chi.URLParam(r, "id"))
		if err != nil {
			writeDriftErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, newDriftView(r.Context(), deps, rec, true))
	}
}

func acceptDriftHandler(svc *drift.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "drift service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		actor := "anonymous"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		if err := svc.Accept(r.Context(), id, actor); err != nil {
			writeDriftErr(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func overwriteDriftHandler(svc *drift.Service, deps *deployment.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "drift service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		rec, err := svc.Get(r.Context(), id)
		if err != nil {
			writeDriftErr(w, err)
			return
		}
		var gate func(context.Context) error
		if deps != nil {
			gate = deps.CheckChange
		}
		if dep, err := st.GetDeployment(r.Context(), rec.DeploymentID); err == nil {
			r = requestInEnvironment(r, dep.Environment)
		}
		if !isDeliveryModeAllowed(r.Context(), st, "direct") {
			writeError(w, http.StatusForbidden, "direct delivery is disabled by control-plane delivery policy")
			return
		}
		ctx, ok := authorizeChange(w, r, st, gate, "deployment", rec.DeploymentID)
		if !ok {
			return
		}
		actor := "anonymous"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		ctx = context.WithoutCancel(ctx)
		go func() {
			if err := svc.Overwrite(ctx, id, actor); err != nil {
				slog.Error("api: overwrite drift", "id", id, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "overwriting"})
	}
}

func checkDriftHandler(svc *drift.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "drift service not configured")
			return
		}
		var body struct {
			NodeID string `json:"node_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		nodeID := strings.TrimSpace(body.NodeID)
		ctx := context.WithoutCancel(r.Context())
		go func() {
			if err := svc.CheckNow(ctx, nodeID); err != nil {
				slog.Error("api: drift check-now", "node_id", nodeID, "error", err)
			}
		}()
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "checking"})
	}
}

func listPatchesHandler(svc *drift.Service, deps *deployment.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "drift service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		patches, err := svc.Patches(r.Context(), id)
		if err != nil {
			slog.Error("api: list patches", "deployment_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]patchView, 0, len(patches))
		for _, p := range patches {
			content := p.Content
			if deps != nil {
				masked, err := deps.MaskKnownSecrets(r.Context(), p.DeploymentID, content)
				if err != nil {
					slog.Error("api: mask patch", "deployment_id", p.DeploymentID, "error", err)
					content = ""
				} else {
					content = masked
				}
			}
			views = append(views, patchView{
				DeploymentID: p.DeploymentID,
				Path:         p.Path,
				Content:      content,
				AcceptedBy:   p.AcceptedBy,
				CreatedAt:    p.CreatedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"patches": views})
	}
}

func deletePatchHandler(svc *drift.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "drift service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		path := "/" + strings.TrimPrefix(chi.URLParam(r, "*"), "/")
		if err := svc.DeletePatch(r.Context(), id, path); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "patch not found")
				return
			}
			slog.Error("api: delete patch", "deployment_id", id, "path", path, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func newDriftView(ctx context.Context, deps *deployment.Service, rec store.DriftRecord, withExpected bool) driftView {
	content := rec.ActualContent
	if deps != nil && content != "" {
		masked, err := deps.MaskKnownSecrets(ctx, rec.DeploymentID, content)
		if err != nil {
			slog.Error("api: mask drift", "id", rec.ID, "error", err)
			content = ""
		} else {
			content = masked
		}
	}
	view := driftView{
		ID:            rec.ID,
		DeploymentID:  rec.DeploymentID,
		NodeID:        rec.NodeID,
		Path:          rec.Path,
		ExpectedSHA:   rec.ExpectedSHA,
		ActualSHA:     rec.ActualSHA,
		ActualContent: content,
		Truncated:     rec.Truncated,
		Status:        rec.Status,
		DetectedAt:    rec.DetectedAt,
		ResolvedBy:    rec.ResolvedBy,
	}
	if !rec.ResolvedAt.IsZero() {
		t := rec.ResolvedAt
		view.ResolvedAt = &t
	}
	if !withExpected || deps == nil {
		return view
	}
	expected, err := deps.ExpectedFileContent(ctx, rec.DeploymentID, rec.Path)
	if err != nil {
		view.ExpectedHint = "期望内容暂时无法重渲染"
		return view
	}
	masked, err := deps.MaskKnownSecrets(ctx, rec.DeploymentID, expected)
	if err != nil {
		slog.Error("api: mask expected drift", "id", rec.ID, "error", err)
		view.ExpectedHint = "期望内容暂时无法重渲染"
		return view
	}
	view.ExpectedContent = masked
	return view
}

func writeDriftErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrDriftNotFound):
		writeError(w, http.StatusNotFound, "drift record not found")
	case errors.Is(err, drift.ErrDriftNotOpen), errors.Is(err, drift.ErrDriftNotAcceptable):
		writeError(w, http.StatusConflict, err.Error())
	default:
		slog.Error("api: drift", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}
