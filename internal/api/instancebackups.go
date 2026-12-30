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

	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Backup routes are scoped to a particular deployment, environment and node,
// even when only a schedule ID or archive ID appears in the URL.
func requireBackupAction(st *store.Store, action string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := loadActionUser(w, r, st)
		if !ok {
			return
		}
		if !authz.Allows(user.Role, action) {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}
		ctx := instancebackup.WithScope(r.Context(), func(deploymentID, nodeID string) bool {
			return backupSourceAllowed(r.Context(), st, user, deploymentID, nodeID)
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func backupSourceAllowed(ctx context.Context, st *store.Store, user store.User, deploymentID, nodeID string) bool {
	if user.Role == "admin" {
		return true
	}
	// Legacy snapshots have no trustworthy source. A schedule name cannot
	// prove where an archive originated, even if it still exists.
	if deploymentID == "" || nodeID == "" {
		return false
	}
	dep, err := st.GetDeployment(ctx, deploymentID)
	if err != nil {
		return false
	}
	node, err := st.GetNode(ctx, nodeID)
	if err != nil || len(user.Scope.Groups) > 0 && node.Group == "" {
		return false
	}
	return authz.ScopeAllows(user.Role, user.Scope, authz.Resource{DeploymentID: dep.ID, Env: dep.Environment, Group: node.Group})
}

func backupForbidden(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, instancebackup.ErrForbidden) {
		return false
	}
	writeError(w, http.StatusForbidden, "forbidden")
	return true
}

type instanceBackupScheduleView struct {
	ID           string `json:"id"`
	Deployment   string `json:"deployment"`
	DeploymentID string `json:"deployment_id"`
	NodeID       string `json:"node_id"`
	PackageID    string `json:"package_id"`
	Database     string `json:"database"`
	EverySeconds int64  `json:"every_seconds"`
	Keep         int    `json:"keep"`
	DestKind     string `json:"dest_kind"`
	DestPath     string `json:"dest_path"`
	DestEndpoint string `json:"dest_endpoint"`
	Verify       bool   `json:"verify"`
	SameDiskAck  bool   `json:"same_disk_ack"`
}

type instanceBackupView struct {
	ID            string `json:"id"`
	ScheduleID    string `json:"schedule_id"`
	Kind          string `json:"kind"`
	DeploymentID  string `json:"deployment_id"`
	NodeID        string `json:"node_id"`
	PackageID     string `json:"package_id"`
	Database      string `json:"database"`
	DestKind      string `json:"dest_kind"`
	SizeBytes     int64  `json:"size_bytes"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	StorageFormat string `json:"storage_format"`
	StoredBytes   int64  `json:"stored_bytes"`
	StoredSHA256  string `json:"stored_sha256"`
	CreatedAt     string `json:"created_at"`
}

func toScheduleView(s instancebackup.Schedule) instanceBackupScheduleView {
	return instanceBackupScheduleView{
		ID:           s.ID,
		Deployment:   s.Deployment,
		DeploymentID: s.DeploymentID,
		NodeID:       s.NodeID,
		PackageID:    s.PackageID,
		Database:     s.Database,
		EverySeconds: int64(s.Every / time.Second),
		Keep:         s.Keep,
		DestKind:     s.Dest.Kind,
		DestPath:     s.Dest.Path,
		DestEndpoint: s.Dest.Endpoint,
		Verify:       s.Verify,
		SameDiskAck:  s.SameDiskAck,
	}
}

func toBackupView(b instancebackup.Backup) instanceBackupView {
	created := ""
	if !b.CreatedAt.IsZero() {
		created = b.CreatedAt.UTC().Format(time.RFC3339)
	}
	return instanceBackupView{
		ID:            b.ID,
		ScheduleID:    b.ScheduleID,
		Kind:          b.Kind,
		DeploymentID:  b.DeploymentID,
		NodeID:        b.NodeID,
		PackageID:     b.PackageID,
		Database:      b.Database,
		DestKind:      b.DestKind,
		SizeBytes:     b.SizeBytes,
		Path:          b.Path,
		SHA256:        b.SHA256,
		StorageFormat: b.StorageFormat,
		StoredBytes:   b.StoredBytes,
		StoredSHA256:  b.StoredSHA256,
		CreatedAt:     created,
	}
}

func listInstanceBackupSourcesHandler(svc *instancebackup.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		rows, err := svc.ListSources(r.Context())
		if err != nil {
			slog.Error("api: list instance backup sources", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		out := make([]map[string]string, 0, len(rows))
		for _, src := range rows {
			out = append(out, map[string]string{
				"deployment_id": src.DeploymentID, "name": src.Name, "node_id": src.NodeID,
				"package_id": src.PackageID, "database": src.Database,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"sources": out})
	}
}

func listInstanceBackupSchedulesHandler(svc *instancebackup.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		rows, err := svc.ListSchedules(r.Context())
		if err != nil {
			slog.Error("api: list instance backup schedules", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		out := make([]instanceBackupScheduleView, 0, len(rows))
		for _, s := range rows {
			out = append(out, toScheduleView(s))
		}
		writeJSON(w, http.StatusOK, map[string]any{"schedules": out, "scheduler_paused": svc.SchedulerPaused()})
	}
}

func saveInstanceBackupScheduleHandler(svc *instancebackup.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		var req struct {
			ID           string `json:"id"`
			Deployment   string `json:"deployment"`
			EverySeconds int64  `json:"every_seconds"`
			Keep         int    `json:"keep"`
			DestKind     string `json:"dest_kind"`
			DestPath     string `json:"dest_path"`
			DestEndpoint string `json:"dest_endpoint"`
			Verify       bool   `json:"verify"`
			SameDiskAck  bool   `json:"same_disk_ack"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		sch := instancebackup.Schedule{
			ID:          strings.TrimSpace(req.ID),
			Deployment:  strings.TrimSpace(req.Deployment),
			Every:       time.Duration(req.EverySeconds) * time.Second,
			Keep:        req.Keep,
			Dest:        instancebackup.Dest{Kind: strings.TrimSpace(req.DestKind), Path: strings.TrimSpace(req.DestPath), Endpoint: strings.TrimSpace(req.DestEndpoint)},
			Verify:      req.Verify,
			SameDiskAck: req.SameDiskAck,
		}
		if sch.Dest.Kind == "" {
			sch.Dest.Kind = "local"
		}
		if err := svc.SaveSchedule(r.Context(), sch, req.SameDiskAck); err != nil {
			if backupForbidden(w, err) {
				return
			}

			if errors.Is(err, instancebackup.ErrSameDiskAckRequired) {
				writeJSON(w, http.StatusConflict, map[string]any{
					"error": err.Error(),
					"code":  "same_disk_ack_required",
				})
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		saved, err := svc.GetSchedule(r.Context(), sch.ID)
		if err != nil {
			if backupForbidden(w, err) {
				return
			}

			slog.Error("api: get saved instance backup schedule", "id", sch.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"schedule": toScheduleView(saved)})
	}
}

func deleteInstanceBackupScheduleHandler(svc *instancebackup.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		if err := svc.DeleteSchedule(r.Context(), id); err != nil {
			if backupForbidden(w, err) {
				return
			}

			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "schedule not found")
				return
			}
			slog.Error("api: delete instance backup schedule", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func runInstanceBackupScheduleHandler(svc *instancebackup.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		b, err := svc.Run(r.Context(), id, time.Now())
		if err != nil {
			if backupForbidden(w, err) {
				return
			}

			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "schedule not found")
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"backup": toBackupView(b)})
	}
}

func listInstanceBackupsHandler(svc *instancebackup.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		scheduleID := strings.TrimSpace(r.URL.Query().Get("schedule_id"))
		rows, err := svc.ListAll(r.Context(), scheduleID)
		if err != nil {
			slog.Error("api: list instance backups", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		out := make([]instanceBackupView, 0, len(rows))
		for _, b := range rows {
			out = append(out, toBackupView(b))
		}
		writeJSON(w, http.StatusOK, map[string]any{"backups": out})
	}
}

func verifyInstanceBackupHandler(svc *instancebackup.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		id := chi.URLParam(r, "id")
		if err := svc.Verify(r.Context(), id); err != nil {
			if backupForbidden(w, err) {
				return
			}

			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "backup not found")
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "verified": true})
	}
}

// Read exactly one case-sensitive key. Decoding into a struct would merge
// duplicate keys and also accept other capitalizations of an approved field.
func decodeRestoreTarget(body io.Reader, field string) (string, bool) {
	d := json.NewDecoder(body)
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return "", false
	}
	if key, err := d.Token(); err != nil || key != field {
		return "", false
	}
	var target string
	if err := d.Decode(&target); err != nil || target == "" {
		return "", false
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return "", false
	}
	_, err := d.Token()
	return target, err == io.EOF
}

// restoreInstanceBackupHandler serves POST /api/v1/instance-backups/{id}/restore.
// Instance restore always requires an approved instance.restore approval
// bound to the source, archive digest and exact restore target. Without
// X-Approval-Id it creates/reuses an open request and responds 202.
func restoreInstanceBackupHandler(svc *instancebackup.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if svc == nil {
			writeError(w, http.StatusNotImplemented, "instance backup service not configured")
			return
		}
		sess := SessionFromContext(r.Context())
		if sess == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		id := chi.URLParam(r, "id")
		b, err := svc.GetBackup(r.Context(), id)
		if err != nil {
			if backupForbidden(w, err) {
				return
			}

			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "backup not found")
				return
			}
			slog.Error("api: get instance backup before restore", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !instancebackup.IsDataKind(b.Kind) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": instancebackup.ErrMetadataOnly.Error(),
				"code":  "metadata_only",
			})
			return
		}
		field := "target_database"
		if b.Kind == instancebackup.KindRedisRDB {
			field = "target_instance"
		} else if b.Kind == instancebackup.KindAppTar {
			field = "target_copy"
		}
		target, ok := decodeRestoreTarget(r.Body, field)
		if !ok {
			writeError(w, http.StatusBadRequest, "请仅指定恢复目标 "+field)
			return
		}
		if err := instancebackup.ValidateRestoreTarget(b, target); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		approvalID := strings.TrimSpace(r.Header.Get("X-Approval-Id"))
		if approvalID == "" {
			payload := instancebackup.RestorePayload(b, target)
			user, ok := loadActionUser(w, r, st)
			if !ok {
				return
			}
			if !instancebackup.RestoreAllowed(r.Context(), st, payload, user) {
				writeError(w, http.StatusForbidden, "forbidden")
				return
			}
			writePendingApproval(w, r, st, sess.Username, "instance.restore", payload, time.Now())
			return
		}
		if err := svc.RestoreTo(r.Context(), id, target, approvalID, sess.Username); err != nil {
			if backupForbidden(w, err) {
				return
			}

			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "backup not found")
				return
			}
			if errors.Is(err, instancebackup.ErrRestoreApproval) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		result := map[string]any{"id": id, field: target, "restored": true}
		if b.Kind == instancebackup.KindRedisRDB {
			result["container"] = instancebackup.RedisRestoreContainer(target)
		} else if b.Kind == instancebackup.KindAppTar {
			dir, volume, _ := instancebackup.AppRestoreTarget(b.Database, target)
			result["directory"], result["storage"] = dir, "bind"
			if volume != "" {
				result["storage"], result["volume"] = "volume", volume
			}
		}
		writeJSON(w, http.StatusOK, result)
	}
}
