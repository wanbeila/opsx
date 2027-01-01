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
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/backup"
)

// backupDir returns the directory holding backup archives for a data dir.
func backupDir(dataDir string) string { return filepath.Join(dataDir, "backups") }

// backupView is the JSON metadata of one backup archive.
type backupView struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

// createBackupHandler serves POST /api/v1/backup: it snapshots the control
// plane data (SQLite via VACUUM INTO + TSDB files) into a tar.gz archive
// under <DataDir>/backups. The master key is never included. Restore is
// intentionally CLI-only (opsx restore) because it replaces the live
// database and must run with the service stopped.
func createBackupHandler(dataDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if dataDir == "" {
			writeError(w, http.StatusNotImplemented, "backup not configured")
			return
		}
		path, err := backup.Create(backup.BackupOptions{DataDir: dataDir, OutputDir: backupDir(dataDir)})
		if err != nil {
			slog.Error("api: create backup", "error", err)
			writeError(w, http.StatusInternalServerError, "backup failed: "+err.Error())
			return
		}
		info, err := os.Stat(path)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusCreated, backupView{
			Name: filepath.Base(path), Size: info.Size(), CreatedAt: info.ModTime(),
		})
	}
}

// listBackupsHandler serves GET /api/v1/backups: the backup archives in
// <DataDir>/backups, newest first.
func listBackupsHandler(dataDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if dataDir == "" {
			writeError(w, http.StatusNotImplemented, "backup not configured")
			return
		}
		entries, err := os.ReadDir(backupDir(dataDir))
		if err != nil {
			if os.IsNotExist(err) {
				writeJSON(w, http.StatusOK, map[string]any{"backups": []backupView{}})
				return
			}
			slog.Error("api: list backups", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		backups := make([]backupView, 0, len(entries))
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".tar.gz") {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			backups = append(backups, backupView{Name: e.Name(), Size: info.Size(), CreatedAt: info.ModTime()})
		}
		sort.Slice(backups, func(i, j int) bool { return backups[i].CreatedAt.After(backups[j].CreatedAt) })
		writeJSON(w, http.StatusOK, map[string]any{"backups": backups})
	}
}

// downloadBackupHandler serves GET /api/v1/backups/{name}/download: it
// streams the named archive. The name is validated to a bare filename so
// it cannot escape the backup directory.
func downloadBackupHandler(dataDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if dataDir == "" {
			writeError(w, http.StatusNotImplemented, "backup not configured")
			return
		}
		name := chi.URLParam(r, "name")
		if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".tar.gz") {
			writeError(w, http.StatusBadRequest, "invalid backup name")
			return
		}
		path := filepath.Join(backupDir(dataDir), name)
		if _, err := os.Stat(path); err != nil {
			writeError(w, http.StatusNotFound, "backup not found")
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		http.ServeFile(w, r, path)
	}
}

// keyEscrowStatusHandler serves GET /api/v1/key-escrow/status: whether the
// master key file is present. Export/import of the escrow material is
// CLI-only (opsx key-export / key-import) because it requires the
// interactive passphrase.
func keyEscrowStatusHandler(masterKeyFile string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if masterKeyFile == "" {
			writeError(w, http.StatusNotImplemented, "master key not configured")
			return
		}
		_, err := os.Stat(masterKeyFile)
		writeJSON(w, http.StatusOK, map[string]any{
			"master_key_present": err == nil,
			"master_key_file":    masterKeyFile,
		})
	}
}
