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

package instancebackup

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// Restore takes a fresh backup of the same schedule, then replaces the
// instance marker with the chosen archive. An empty approval id does not
// touch the instance. A failed fresh backup leaves the instance as it was.
func (s *Service) Restore(ctx context.Context, backupID, approvalID, actor string) error {
	if approvalID == "" {
		return fmt.Errorf("恢复需要批准")
	}
	rec, err := s.st.GetApproval(ctx, approvalID)
	if err != nil || rec.Status != "approved" || rec.Operation != "instance.restore" || rec.Payload != backupID || rec.Requester != actor || !rec.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("批准不可用")
	}
	var scheduleID, path, sum string
	err = s.db.QueryRowContext(ctx, `SELECT schedule_id, path, sha256 FROM instance_backups WHERE id=?`, backupID).Scan(&scheduleID, &path, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	sch, err := s.load(ctx, scheduleID)
	if err != nil {
		return err
	}
	data, err := s.readArchive(ctx, sch, path)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != sum {
		return fmt.Errorf("备份校验失败")
	}
	if _, err := s.Run(ctx, scheduleID, time.Now()); err != nil {
		return fmt.Errorf("恢复前备份失败")
	}
	if err := s.st.ConsumeApproval(ctx, approvalID, actor, "instance.restore", backupID, time.Now()); err != nil {
		return err
	}
	if s.instanceDir == nil {
		return fmt.Errorf("实例目录未知")
	}
	dir := s.instanceDir(sch.Deployment)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	marker := filepath.Join(dir, "marker")
	return os.WriteFile(marker, data, 0o644)
}

// Verify extracts the archive into a fresh directory and checks its
// sha256. It does not replace the instance and does not listen.
func (s *Service) Verify(ctx context.Context, backupID string) error {
	var scheduleID, path, sum string
	err := s.db.QueryRowContext(ctx, `SELECT schedule_id, path, sha256 FROM instance_backups WHERE id=?`, backupID).Scan(&scheduleID, &path, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	sch, err := s.load(ctx, scheduleID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	data, err := s.readArchive(ctx, sch, path)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != sum {
		return fmt.Errorf("备份校验失败")
	}
	if s.verifyRoot != "" {
		if err := os.MkdirAll(s.verifyRoot, 0o700); err != nil {
			return err
		}
	}
	dir, err := os.MkdirTemp(s.verifyRoot, "verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "marker"), data, 0o644); err != nil {
		return err
	}
	back, err := os.ReadFile(filepath.Join(dir, "marker"))
	if err != nil {
		return err
	}
	if string(back) != string(data) {
		return fmt.Errorf("备份校验失败")
	}
	return nil
}

func (s *Service) readArchive(ctx context.Context, sch Schedule, path string) ([]byte, error) {
	if sch.Dest.Kind == "s3" {
		return NewS3(sch.Dest.Endpoint, s.s3Key, s.s3Secret).Get(ctx, path)
	}
	return os.ReadFile(path)
}
