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

// Package instancebackup schedules backups of deployment data, checks
// each archive, and keeps a fixed number of successful copies.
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
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrSameDiskAckRequired is returned when a local destination sits on the
// same disk as business data and the caller has not acknowledged it.
var ErrSameDiskAckRequired = errors.New("备份位置与业务数据同盘，需要确认")

// Schedule is one deployment's backup plan.
type Schedule struct {
	ID          string
	Deployment  string
	Every       time.Duration
	Keep        int
	Dest        Dest
	Verify      bool
	SameDiskAck bool
}

// Dest is where a successful archive is stored.
type Dest struct {
	Kind     string
	Path     string
	Endpoint string
}

// Backup is one verified archive.
type Backup struct {
	ID         string
	ScheduleID string
	Path       string
	SHA256     string
	CreatedAt  time.Time
}

// Options supplies the package lookup and the writer that produces an
// archive. Write (or WriteDeployment) returns the sha256 it claims to have
// written. The service hashes the file again and rejects a mismatch.
// SameDisk reports whether the destination sits on the data disk.
type Options struct {
	Package         func(deployment string) (*pkgformat.Package, error)
	Write           func(dest string) (declaredSHA string, err error)
	WriteDeployment func(ctx context.Context, deployment, dest string) (declaredSHA string, err error)
	SameDisk        func(dest string) bool
	InstanceDir     func(deployment string) string
	VerifyRoot      string
	S3Key           string
	S3Secret        string
}

// Service stores schedules and runs them.
type Service struct {
	st          *store.Store
	db          *sql.DB
	pkg         func(string) (*pkgformat.Package, error)
	write       func(string) (string, error)
	writeDep    func(context.Context, string, string) (string, error)
	sameDisk    func(dest string) bool
	instanceDir func(deployment string) string
	verifyRoot  string
	s3Key       string
	s3Secret    string
}

// New binds the service to the control-plane store.
func New(st *store.Store, opts Options) *Service {
	return &Service{
		st:          st,
		db:          st.DB(),
		pkg:         opts.Package,
		write:       opts.Write,
		writeDep:    opts.WriteDeployment,
		sameDisk:    opts.SameDisk,
		instanceDir: opts.InstanceDir,
		verifyRoot:  opts.VerifyRoot,
		s3Key:       opts.S3Key,
		s3Secret:    opts.S3Secret,
	}
}

// SaveSchedule inserts or replaces a schedule. The interval cannot be
// shorter than one minute, and at least one copy is kept.
func (s *Service) SaveSchedule(ctx context.Context, sch Schedule, sameDiskAck bool) error {
	sch.ID = strings.TrimSpace(sch.ID)
	sch.Deployment = strings.TrimSpace(sch.Deployment)
	sch.Dest.Kind = strings.TrimSpace(sch.Dest.Kind)
	sch.Dest.Path = strings.TrimSpace(sch.Dest.Path)
	sch.Dest.Endpoint = strings.TrimSpace(sch.Dest.Endpoint)
	if sch.ID == "" {
		return fmt.Errorf("调度 ID 不能为空")
	}
	if sch.Deployment == "" {
		return fmt.Errorf("关联部署不能为空")
	}
	if sch.Dest.Kind == "" {
		sch.Dest.Kind = "local"
	}
	if sch.Dest.Kind != "local" && sch.Dest.Kind != "s3" {
		return fmt.Errorf("不支持的存放类型: %s", sch.Dest.Kind)
	}
	if sch.Dest.Path == "" {
		return fmt.Errorf("备份路径不能为空")
	}
	if sch.Dest.Kind == "s3" && sch.Dest.Endpoint == "" {
		return fmt.Errorf("S3 存储必须填写 Endpoint")
	}
	if sch.Every < time.Minute {
		return fmt.Errorf("备份间隔不能小于 1 分钟")
	}
	if sch.Keep < 1 {
		return fmt.Errorf("保留份数至少为 1")
	}
	if sch.Dest.Kind != "s3" && s.sameDisk != nil && s.sameDisk(sch.Dest.Path) && !sameDiskAck {
		return ErrSameDiskAckRequired
	}
	ack := 0
	if sameDiskAck {
		ack = 1
	}
	verify := 0
	if sch.Verify {
		verify = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO backup_schedules (id, deployment, every_ms, keep, dest_kind, dest_path, dest_endpoint, verify, same_disk_ack)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			deployment=excluded.deployment, every_ms=excluded.every_ms, keep=excluded.keep,
			dest_kind=excluded.dest_kind, dest_path=excluded.dest_path, dest_endpoint=excluded.dest_endpoint,
			verify=excluded.verify, same_disk_ack=excluded.same_disk_ack`,
		sch.ID, sch.Deployment, sch.Every.Milliseconds(), sch.Keep, sch.Dest.Kind, sch.Dest.Path, sch.Dest.Endpoint, verify, ack)
	if err != nil {
		return fmt.Errorf("保存备份调度: %w", err)
	}
	return nil
}

// Run produces one archive for the schedule, keeps it only when the
// on-disk sha256 matches the writer, then drops older copies past Keep.
func (s *Service) Run(ctx context.Context, scheduleID string, now time.Time) (Backup, error) {
	sch, err := s.load(ctx, scheduleID)
	if err != nil {
		return Backup{}, err
	}
	pkg, err := s.pkg(sch.Deployment)
	if err != nil {
		return Backup{}, err
	}
	ok, err := backupable(pkg)
	if err != nil {
		return Backup{}, err
	}
	if !ok {
		return Backup{}, fmt.Errorf("这个实例没有可备份的内容")
	}
	localDir := sch.Dest.Path
	if sch.Dest.Kind == "s3" {
		localDir = os.TempDir()
	}
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		return Backup{}, err
	}
	id := fmt.Sprintf("%s-%d", sch.ID, now.UnixNano())
	path := filepath.Join(localDir, id)
	declared, err := s.writeArchive(ctx, sch.Deployment, path)
	if err != nil {
		os.Remove(path)
		return Backup{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Backup{}, err
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != declared {
		os.Remove(path)
		return Backup{}, fmt.Errorf("备份校验失败")
	}
	if sch.Dest.Kind == "s3" {
		object := strings.Trim(sch.Dest.Path, "/") + "/" + id
		if err := NewS3(sch.Dest.Endpoint, s.s3Key, s.s3Secret).Put(ctx, object, data); err != nil {
			os.Remove(path)
			return Backup{}, err
		}
		os.Remove(path)
		path = object
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO instance_backups (id, schedule_id, path, sha256, created_at) VALUES (?, ?, ?, ?, ?)`,
		id, sch.ID, path, got, now.UnixMilli())
	if err != nil {
		return Backup{}, err
	}
	if err := s.prune(ctx, sch.ID, sch.Keep); err != nil {
		return Backup{}, err
	}
	b := Backup{ID: id, ScheduleID: sch.ID, Path: path, SHA256: got, CreatedAt: now.UTC()}
	if sch.Verify {
		if err := s.Verify(ctx, id); err != nil {
			return b, err
		}
	}
	return b, nil
}

func (s *Service) writeArchive(ctx context.Context, deployment, dest string) (string, error) {
	if s.writeDep != nil {
		return s.writeDep(ctx, deployment, dest)
	}
	if s.write != nil {
		return s.write(dest)
	}
	return "", fmt.Errorf("未配置实例备份写入器")
}

// ListSchedules returns all saved backup schedules ordered by id.
func (s *Service) ListSchedules(ctx context.Context) ([]Schedule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, deployment, every_ms, keep, dest_kind, dest_path, dest_endpoint, verify, same_disk_ack FROM backup_schedules ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Schedule, 0)
	for rows.Next() {
		var sch Schedule
		var every int64
		var verify, ack int
		if err := rows.Scan(&sch.ID, &sch.Deployment, &every, &sch.Keep, &sch.Dest.Kind, &sch.Dest.Path, &sch.Dest.Endpoint, &verify, &ack); err != nil {
			return nil, err
		}
		sch.Every = time.Duration(every) * time.Millisecond
		sch.Verify = verify == 1
		sch.SameDiskAck = ack == 1
		out = append(out, sch)
	}
	return out, rows.Err()
}

// GetSchedule loads a single schedule by id.
func (s *Service) GetSchedule(ctx context.Context, id string) (Schedule, error) {
	return s.load(ctx, id)
}

// DeleteSchedule removes a backup schedule by id. Existing backup records
// are preserved so previously taken snapshots remain restorable.
func (s *Service) DeleteSchedule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM backup_schedules WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// List returns the kept copies of a schedule, oldest first.
func (s *Service) List(ctx context.Context, scheduleID string) ([]Backup, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, schedule_id, path, sha256, created_at FROM instance_backups WHERE schedule_id=? ORDER BY created_at ASC, id ASC`, scheduleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Backup
	for rows.Next() {
		var b Backup
		var createdMs int64
		if err := rows.Scan(&b.ID, &b.ScheduleID, &b.Path, &b.SHA256, &createdMs); err != nil {
			return nil, err
		}
		b.CreatedAt = time.UnixMilli(createdMs).UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}

// ListAll returns backups newest first, optionally filtered by scheduleID.
func (s *Service) ListAll(ctx context.Context, scheduleID string) ([]Backup, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if strings.TrimSpace(scheduleID) != "" {
		rows, err = s.db.QueryContext(ctx, `SELECT id, schedule_id, path, sha256, created_at FROM instance_backups WHERE schedule_id=? ORDER BY created_at DESC, id DESC`, scheduleID)
	} else {
		rows, err = s.db.QueryContext(ctx, `SELECT id, schedule_id, path, sha256, created_at FROM instance_backups ORDER BY created_at DESC, id DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Backup, 0)
	for rows.Next() {
		var b Backup
		var createdMs int64
		if err := rows.Scan(&b.ID, &b.ScheduleID, &b.Path, &b.SHA256, &createdMs); err != nil {
			return nil, err
		}
		b.CreatedAt = time.UnixMilli(createdMs).UTC()
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetBackup loads one backup record by id.
func (s *Service) GetBackup(ctx context.Context, backupID string) (Backup, error) {
	var b Backup
	var createdMs int64
	err := s.db.QueryRowContext(ctx, `SELECT id, schedule_id, path, sha256, created_at FROM instance_backups WHERE id=?`, backupID).
		Scan(&b.ID, &b.ScheduleID, &b.Path, &b.SHA256, &createdMs)
	if errors.Is(err, sql.ErrNoRows) {
		return Backup{}, store.ErrNotFound
	}
	if err != nil {
		return Backup{}, err
	}
	b.CreatedAt = time.UnixMilli(createdMs).UTC()
	return b, nil
}

// RunDue executes any schedule whose interval has elapsed since its last
// recorded backup (or that has not run yet). Failures are collected and
// returned without stopping other due schedules.
func (s *Service) RunDue(ctx context.Context, now time.Time) error {
	schedules, err := s.ListSchedules(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, sch := range schedules {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var latestMs sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT MAX(created_at) FROM instance_backups WHERE schedule_id=?`, sch.ID).Scan(&latestMs); err != nil {
			errs = append(errs, fmt.Errorf("schedule %s: %w", sch.ID, err))
			continue
		}
		if latestMs.Valid && now.Sub(time.UnixMilli(latestMs.Int64)) < sch.Every {
			continue
		}
		if _, err := s.Run(ctx, sch.ID, now); err != nil {
			errs = append(errs, fmt.Errorf("schedule %s: %w", sch.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) load(ctx context.Context, id string) (Schedule, error) {
	var sch Schedule
	var every int64
	var verify, ack int
	err := s.db.QueryRowContext(ctx, `SELECT id, deployment, every_ms, keep, dest_kind, dest_path, dest_endpoint, verify, same_disk_ack FROM backup_schedules WHERE id=?`, id).
		Scan(&sch.ID, &sch.Deployment, &every, &sch.Keep, &sch.Dest.Kind, &sch.Dest.Path, &sch.Dest.Endpoint, &verify, &ack)
	if errors.Is(err, sql.ErrNoRows) {
		return Schedule{}, store.ErrNotFound
	}
	if err != nil {
		return Schedule{}, err
	}
	sch.Every = time.Duration(every) * time.Millisecond
	sch.Verify = verify == 1
	sch.SameDiskAck = ack == 1
	return sch, nil
}

func (s *Service) prune(ctx context.Context, scheduleID string, keep int) error {
	list, err := s.List(ctx, scheduleID)
	if err != nil {
		return err
	}
	if len(list) <= keep {
		return nil
	}
	drop := list[:len(list)-keep]
	for _, b := range drop {
		os.Remove(b.Path)
		if _, err := s.db.ExecContext(ctx, `DELETE FROM instance_backups WHERE id=?`, b.ID); err != nil {
			return err
		}
	}
	return nil
}

func backupable(pkg *pkgformat.Package) (bool, error) {
	if pkg == nil {
		return false, nil
	}
	name, err := pkgformat.HookBuiltin(pkg.Hooks, "backup")
	if err != nil {
		return false, err
	}
	if name != "" {
		return true, nil
	}
	if pkg.Params.Kind == 0 {
		return false, nil
	}
	specs, err := pkgformat.ParseParamSpecs(pkg.Params)
	if err != nil {
		return false, err
	}
	for _, spec := range specs {
		if spec.Backup == "required" {
			return true, nil
		}
	}
	return false, nil
}
