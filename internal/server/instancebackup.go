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

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/fsutil"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func (s *Server) newInstanceBackupService() *instancebackup.Service {
	dataDir := s.opts.DataDir
	return instancebackup.New(s.store, instancebackup.Options{
		Package: func(deployment string) (*pkgformat.Package, error) {
			ctx := context.Background()
			dep, err := findDeploymentForBackup(ctx, s.store, deployment)
			if err != nil {
				return nil, err
			}
			rec, err := s.store.GetPackage(ctx, dep.PackageID)
			if err != nil {
				return nil, err
			}
			return pkgformat.ParsePackage([]byte(rec.Manifest))
		},
		WriteDeployment: func(ctx context.Context, deployment, dest string) (string, error) {
			dep, err := findDeploymentForBackup(ctx, s.store, deployment)
			if err != nil {
				return "", err
			}
			rec, err := s.store.GetPackage(ctx, dep.PackageID)
			if err != nil {
				return "", err
			}
			snap := struct {
				DeploymentID string `json:"deployment_id"`
				Name         string `json:"name"`
				PackageID    string `json:"package_id"`
				Runtime      string `json:"runtime"`
				Environment  string `json:"environment"`
				Targets      string `json:"targets"`
				Values       string `json:"values"`
				Bind         string `json:"bind"`
				Rollout      string `json:"rollout"`
				Manifest     string `json:"manifest"`
				CapturedAt   string `json:"captured_at"`
			}{
				DeploymentID: dep.ID,
				Name:         dep.Name,
				PackageID:    dep.PackageID,
				Runtime:      dep.Runtime,
				Environment:  dep.Environment,
				Targets:      dep.Targets,
				Values:       dep.Values,
				Bind:         dep.Bind,
				Rollout:      dep.Rollout,
				Manifest:     string(rec.Manifest),
				CapturedAt:   time.Now().UTC().Format(time.RFC3339),
			}
			raw, err := json.MarshalIndent(snap, "", "  ")
			if err != nil {
				return "", err
			}
			if err := fsutil.WriteFileAtomic(dest, raw, 0o600); err != nil {
				return "", err
			}
			sum := sha256.Sum256(raw)
			return hex.EncodeToString(sum[:]), nil
		},
		SameDisk: func(dest string) bool {
			return isInsideDir(dataDir, dest)
		},
		InstanceDir: func(deployment string) string {
			safe := strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(deployment)
			return filepath.Join(dataDir, "instance-backups", "restored", safe)
		},
		VerifyRoot: filepath.Join(dataDir, "instance-backups", "verify"),
		S3Key:      os.Getenv("OPSX_BACKUP_S3_KEY"),
		S3Secret:   os.Getenv("OPSX_BACKUP_S3_SECRET"),
	})
}

func findDeploymentForBackup(ctx context.Context, st *store.Store, key string) (store.DeploymentRecord, error) {
	dep, err := st.GetDeployment(ctx, key)
	if err == nil {
		return dep, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return store.DeploymentRecord{}, err
	}
	all, listErr := st.ListDeployments(ctx)
	if listErr != nil {
		return store.DeploymentRecord{}, listErr
	}
	for _, d := range all {
		if d.Name == key {
			return d, nil
		}
	}
	return store.DeploymentRecord{}, fmt.Errorf("未找到部署 %s", key)
}

func isInsideDir(baseDir, target string) bool {
	if strings.TrimSpace(baseDir) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func (s *Server) runInstanceBackups(svc *instancebackup.Service) {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			if err := svc.RunDue(s.ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				s.logger.Warn("server: scheduled instance backup", "error", err)
			}
		}
	}
}
