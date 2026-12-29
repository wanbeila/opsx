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
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrMetadataOnly means the snapshot contains no restorable application data.
var ErrMetadataOnly = errors.New("部署元数据不包含可恢复的业务数据")

// Restore takes a fresh backup of the same schedule, then replaces the
// instance marker with the chosen archive. An empty approval id does not
// touch the instance. A failed fresh backup leaves the instance as it was.
func (s *Service) Restore(ctx context.Context, backupID, approvalID, actor string) error {
	b, err := s.GetBackup(ctx, backupID)
	if err != nil {
		return err
	}
	if b.Kind != KindPostgresCustom {
		return ErrMetadataOnly
	}
	if s.resolve != nil || s.dump != nil {
		return errors.New("未配置 PostgreSQL 新库恢复")
	}
	if approvalID == "" {
		return fmt.Errorf("恢复需要批准")
	}
	rec, err := s.st.GetApproval(ctx, approvalID)
	if err != nil || rec.Status != "approved" || rec.Operation != "instance.restore" || rec.Payload != backupID || rec.Requester != actor || !rec.ExpiresAt.After(time.Now()) {
		return fmt.Errorf("批准不可用")
	}
	sch, err := s.load(ctx, b.ScheduleID)
	if err != nil {
		return err
	}
	data, err := s.readArchive(ctx, sch, b)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != b.SHA256 {
		return fmt.Errorf("备份校验失败")
	}
	if _, err := s.Run(ctx, b.ScheduleID, time.Now()); err != nil {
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
	b, err := s.GetBackup(ctx, backupID)
	if err != nil {
		return err
	}
	if b.Kind == KindPostgresCustom && s.archiveRoot != "" {
		root, err := s.openArchiveRoot()
		if err != nil {
			return err
		}
		defer root.Close()
		name, err := s.archiveName(b)
		if err != nil {
			return err
		}
		return verifyPostgres(root, name, b.SHA256, b.SizeBytes, nil)
	}
	// A local archive is self-contained. Its schedule may now be assigned
	// to a different deployment outside the archive owner's scope.
	var sch Schedule
	if b.DestKind != "local" {
		sch, err = s.load(ctx, b.ScheduleID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	data, err := s.readArchive(ctx, sch, b)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != b.SHA256 {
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

func (s *Service) readArchive(ctx context.Context, sch Schedule, b Backup) ([]byte, error) {
	if b.DestKind == "s3" || (b.DestKind == "" && sch.Dest.Kind == "s3") {
		return NewS3(sch.Dest.Endpoint, s.s3Key, s.s3Secret).Get(ctx, b.Path)
	}
	return os.ReadFile(b.Path)
}
