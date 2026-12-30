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
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrSameDiskAckRequired is returned when a local destination sits on the
// same disk as business data and the caller has not acknowledged it.
var ErrSameDiskAckRequired = errors.New("备份位置与业务数据同盘，需要确认")

// Schedule is one deployment's backup plan.
type Schedule struct {
	ID             string
	Deployment     string
	DeploymentID   string
	NodeID         string
	PackageID      string
	Database       string
	SourceIdentity string
	Every          time.Duration
	Keep           int
	Dest           Dest
	Verify         bool
	SameDiskAck    bool
}

// Dest is where a successful archive is stored.
type Dest struct {
	Kind     string
	Path     string
	Endpoint string
}

const (
	KindMetadata       = "metadata"
	KindPostgresCustom = "postgres_custom"
	KindMySQLSQL       = "mysql_sql"
	KindRedisRDB       = "redis_rdb"
	KindAppTar         = "app_tar"

	StoragePlainV0  = "plain_v0"
	StorageSealedV1 = "sealed_v1"
)

// IsDataKind reports whether the archive format contains instance data.
func IsDataKind(kind string) bool {
	return kind == KindPostgresCustom || kind == KindMySQLSQL || kind == KindRedisRDB || kind == KindAppTar
}

// Backup records the archive and its source at the time of capture.
type Backup struct {
	ID             string
	ScheduleID     string
	Kind           string
	DeploymentID   string
	NodeID         string
	PackageID      string
	Database       string
	SourceIdentity string
	DestKind       string
	SizeBytes      int64
	Path           string
	SHA256         string
	CreatedAt      time.Time
	StorageFormat  string
	StoredSHA256   string
	StoredBytes    int64
	wrappedKeyset  string
}

// storageStats identifies the bytes on disk. Legacy records have only
// the native size and digest, and must have no encryption fields.
func (b Backup) storageStats() (int64, string, error) {
	switch b.StorageFormat {
	case StoragePlainV0:
		if b.StoredBytes == 0 && b.StoredSHA256 == "" && b.wrappedKeyset == "" {
			return b.SizeBytes, b.SHA256, nil
		}
	case StorageSealedV1:
		if IsDataKind(b.Kind) && b.SizeBytes > 0 && validSHA256(b.SHA256) &&
			b.StoredBytes > 0 && validSHA256(b.StoredSHA256) && strings.TrimSpace(b.wrappedKeyset) != "" {
			return b.StoredBytes, b.StoredSHA256, nil
		}
	}
	return 0, "", errors.New("备份存储格式未知或记录不完整")
}

func validSHA256(digest string) bool {
	if len(digest) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// Options supplies the package lookup and the writer that produces an
// archive. Write (or WriteDeployment) returns the sha256 it claims to have
// written. The service hashes the file again and rejects a mismatch.
// SameDisk reports whether the destination sits on the data disk.
type Options struct {
	MasterKey            *seal.Key
	PauseInstanceBackups bool
	// LeaderContext returns the current leadership term, or nil on a standby.
	LeaderContext func() context.Context
	// RegisterCancel connects a local task to the task cancellation API.
	RegisterCancel func(string, context.CancelFunc) func()
	// ArchiveKind selects the data format for a trusted package ID. A nil
	// selector preserves the original PostgreSQL-only resolver contract.
	ArchiveKind func(packageID string) (string, error)
	// CheckDump must parse the entire saved archive without executing its SQL.
	// MySQL checks are local and must only require fields pinned in Backup.
	CheckDump       func(context.Context, Source, io.Reader) error
	Dump            func(context.Context, Source, io.Writer) error
	ArchiveRoot     string
	Resolve         func(context.Context, string) (Source, error)
	InspectApp      func(context.Context, Source) (Source, error)
	Package         func(deployment string) (*pkgformat.Package, error)
	Write           func(dest string) (declaredSHA string, err error)
	WriteDeployment func(ctx context.Context, deployment, dest string) (declaredSHA string, err error)
	SameDisk        func(dest string) bool
	RestoreNew      func(context.Context, Source, string, io.Reader) error
	RestoreRedis    func(context.Context, Source, Backup, string, io.Reader) error
	RestoreApp      func(context.Context, Source, Backup, string, io.Reader) error
	S3Key           string
	S3Secret        string
}

// Service stores schedules and runs them.
type Service struct {
	masterKey            *seal.Key
	pauseInstanceBackups bool

	leaderContext  func() context.Context
	dueTimeout     time.Duration
	registerCancel func(string, context.CancelFunc) func()
	archiveKind    func(string) (string, error)
	checkDump      func(context.Context, Source, io.Reader) error
	dump           func(context.Context, Source, io.Writer) error
	archiveRoot    string
	resolve        func(context.Context, string) (Source, error)
	inspectApp     func(context.Context, Source) (Source, error)
	st             *store.Store
	db             *sql.DB
	pkg            func(string) (*pkgformat.Package, error)
	write          func(string) (string, error)
	writeDep       func(context.Context, string, string) (string, error)
	sameDisk       func(dest string) bool
	restoreNew     func(context.Context, Source, string, io.Reader) error
	restoreRedis   func(context.Context, Source, Backup, string, io.Reader) error
	restoreApp     func(context.Context, Source, Backup, string, io.Reader) error
	s3Key          string
	s3Secret       string
}

// New binds the service to the control-plane store.
func New(st *store.Store, opts Options) *Service {
	return &Service{
		masterKey:            opts.MasterKey,
		pauseInstanceBackups: opts.PauseInstanceBackups,

		leaderContext:  opts.LeaderContext,
		dueTimeout:     time.Hour,
		registerCancel: opts.RegisterCancel,
		resolve:        opts.Resolve,
		inspectApp:     opts.InspectApp,
		archiveKind:    opts.ArchiveKind,
		checkDump:      opts.CheckDump,
		dump:           opts.Dump,
		archiveRoot:    opts.ArchiveRoot,
		st:             st,
		db:             st.DB(),
		pkg:            opts.Package,
		write:          opts.Write,
		writeDep:       opts.WriteDeployment,
		sameDisk:       opts.SameDisk,
		restoreNew:     opts.RestoreNew,
		restoreRedis:   opts.RestoreRedis,
		restoreApp:     opts.RestoreApp,
		s3Key:          opts.S3Key,
		s3Secret:       opts.S3Secret,
	}
}

func unsafeScheduleID(id string) bool {
	return id == "." || id == ".." || strings.ContainsAny(id, "/\\\x00\r\n")
}

// SaveSchedule inserts or replaces a schedule. The interval cannot be
// shorter than one minute, and at least one copy is kept.
func (s *Service) SaveSchedule(ctx context.Context, sch Schedule, sameDiskAck bool) error {
	sch.ID = strings.TrimSpace(sch.ID)
	sch.Deployment = strings.TrimSpace(sch.Deployment)
	sch.Dest.Kind = strings.TrimSpace(sch.Dest.Kind)
	sch.Dest.Path = strings.TrimSpace(sch.Dest.Path)
	sch.Dest.Endpoint = strings.TrimSpace(sch.Dest.Endpoint)
	if unsafeScheduleID(sch.ID) {
		return errors.New("调度 ID 不能包含路径")
	}
	if sch.ID == "" {
		return fmt.Errorf("调度 ID 不能为空")
	}
	if sch.Deployment == "" {
		return fmt.Errorf("关联部署不能为空")
	}
	old, err := s.load(ctx, sch.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if s.resolve != nil {
		if err := s.pinSource(ctx, &sch, old); err != nil {
			return err
		}
	}
	if !inScope(ctx, sch.DeploymentID, sch.NodeID) {
		return ErrForbidden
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
	dest := sch.Dest.Path
	if s.dump != nil {
		if err := validateArchiveDestination(sch); err != nil {
			return err
		}
		dest = s.archiveRoot
	}
	if sch.Dest.Kind != "s3" && s.sameDisk != nil && s.sameDisk(dest) && !sameDiskAck {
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
	// Do not overwrite a different target if another request replaced the row
	// between scope validation and this upsert.
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO backup_schedules (`+scheduleColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			deployment=excluded.deployment, every_ms=excluded.every_ms, keep=excluded.keep,
			dest_kind=excluded.dest_kind, dest_path=excluded.dest_path, dest_endpoint=excluded.dest_endpoint,
			verify=excluded.verify, same_disk_ack=excluded.same_disk_ack,
			deployment_id=excluded.deployment_id, node_id=excluded.node_id,
			package_id=excluded.package_id, database_name=excluded.database_name,
			source_identity=excluded.source_identity
		WHERE backup_schedules.id=? AND backup_schedules.deployment_id=? AND backup_schedules.node_id=?
			AND backup_schedules.source_identity=?`,
		sch.ID, sch.Deployment, sch.Every.Milliseconds(), sch.Keep, sch.Dest.Kind, sch.Dest.Path, sch.Dest.Endpoint, verify, ack,
		sch.DeploymentID, sch.NodeID, sch.PackageID, sch.Database, sch.SourceIdentity, old.ID, old.DeploymentID, old.NodeID, old.SourceIdentity)
	if err != nil {
		return fmt.Errorf("保存备份调度: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errors.New("计划来源已变更，请刷新后重试")
	}
	return nil
}

// Run produces one archive for the schedule, keeps it only when the
// on-disk sha256 matches the writer, then drops older copies past Keep.
func (s *Service) Run(ctx context.Context, scheduleID string, now time.Time) (Backup, error) {
	work, cancel := s.taskContext(ctx)
	defer cancel()
	sch, err := s.load(work, scheduleID)
	if err != nil {
		return Backup{}, err
	}
	if s.resolve != nil {
		kind, err := s.dataKind(sch.PackageID)
		if err != nil {
			return Backup{}, err
		}
		if kind == KindRedisRDB || kind == KindAppTar {
			ctx = work
		}
	}
	return s.runSchedule(ctx, sch, now, false)
}

func (s *Service) runSchedule(ctx context.Context, sch Schedule, now time.Time, scheduled bool) (Backup, error) {
	if s.resolve != nil {
		src, err := s.resolveSchedule(ctx, sch)
		if err != nil {
			return Backup{}, err
		}
		var b Backup
		err = s.withInstanceTask(ctx, src, func(ctx context.Context) error {
			current, err := s.load(ctx, sch.ID)
			if err != nil {
				return err
			}
			if current != sch {
				return errors.New("备份计划已变更，请重试")
			}
			// A manual run may have finished since the scheduler first checked.
			if scheduled {
				if due, err := s.due(ctx, sch, now); err != nil || !due {
					return err
				}
			}
			b, err = s.runLocked(ctx, sch, src, now, "")
			return err
		})
		return b, err
	}
	if unsafeScheduleID(sch.ID) {
		return Backup{}, errors.New("调度 ID 不能包含路径")
	}
	if s.pkg == nil {
		return Backup{}, errors.New("未配置实例备份来源")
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
	b := Backup{
		ID: id, ScheduleID: sch.ID, Path: path, SHA256: got, CreatedAt: now.UTC(),
		Kind: KindMetadata, DestKind: sch.Dest.Kind, SizeBytes: int64(len(data)), StorageFormat: StoragePlainV0,
	}
	// Only the writer still has the original S3 endpoint. Do not resolve a
	// historic object against a later revision of the schedule.
	if sch.Verify && b.DestKind == "s3" {
		stored, err := NewS3(sch.Dest.Endpoint, s.s3Key, s.s3Secret).Get(ctx, b.Path)
		if err != nil {
			return Backup{}, err
		}
		if sha256.Sum256(stored) != sum {
			return Backup{}, errors.New("备份校验失败")
		}
	}
	if err := s.insertBackup(ctx, b); err != nil {
		return Backup{}, err
	}
	return b, s.pruneMetadata(ctx, b, sch.Keep)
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
	rows, err := s.db.QueryContext(ctx, `SELECT `+scheduleColumns+` FROM backup_schedules ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Schedule, 0)
	for rows.Next() {
		sch, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sch)
	}
	// Release the cursor before scope checks query the same SQLite store.
	out = slices.DeleteFunc(out, func(sch Schedule) bool { return !inScope(ctx, sch.DeploymentID, sch.NodeID) })
	return out, rows.Err()
}

// GetSchedule loads a single schedule by id.
func (s *Service) GetSchedule(ctx context.Context, id string) (Schedule, error) {
	return s.load(ctx, id)
}

// DeleteSchedule removes a backup schedule by id. Existing backup records
// are preserved so previously taken snapshots remain restorable.
func (s *Service) DeleteSchedule(ctx context.Context, id string) error {
	sch, err := s.load(ctx, id)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM backup_schedules WHERE id=? AND deployment_id=? AND node_id=?`, id, sch.DeploymentID, sch.NodeID)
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

const backupColumns = `id, schedule_id, path, sha256, created_at, kind,
	deployment_id, node_id, package_id, database_name, source_identity, dest_kind, size_bytes,
	storage_format, stored_sha256, stored_bytes, wrapped_keyset`

func (s *Service) insertBackup(ctx context.Context, b Backup) error {
	if _, _, err := b.storageStats(); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO instance_backups (`+backupColumns+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.ID, b.ScheduleID, b.Path, b.SHA256, b.CreatedAt.UnixMilli(), b.Kind,
		b.DeploymentID, b.NodeID, b.PackageID, b.Database, b.SourceIdentity, b.DestKind, b.SizeBytes,
		b.StorageFormat, b.StoredSHA256, b.StoredBytes, b.wrappedKeyset)
	return err
}

func scanBackup(row interface{ Scan(...any) error }) (Backup, error) {
	var b Backup
	var createdMs int64
	err := row.Scan(&b.ID, &b.ScheduleID, &b.Path, &b.SHA256, &createdMs, &b.Kind,
		&b.DeploymentID, &b.NodeID, &b.PackageID, &b.Database, &b.SourceIdentity, &b.DestKind, &b.SizeBytes,
		&b.StorageFormat, &b.StoredSHA256, &b.StoredBytes, &b.wrappedKeyset)
	if err != nil {
		return Backup{}, err
	}
	b.CreatedAt = time.UnixMilli(createdMs).UTC()
	return b, nil
}

// List returns the kept copies of a schedule, oldest first.
func (s *Service) List(ctx context.Context, scheduleID string) ([]Backup, error) {
	return s.listBackups(ctx, "WHERE schedule_id=? ORDER BY created_at ASC, id ASC", scheduleID)
}

// ListAll returns backups newest first, optionally filtered by scheduleID.
func (s *Service) ListAll(ctx context.Context, scheduleID string) ([]Backup, error) {
	if strings.TrimSpace(scheduleID) != "" {
		return s.listBackups(ctx, "WHERE schedule_id=? ORDER BY created_at DESC, id DESC", scheduleID)
	}
	return s.listBackups(ctx, "ORDER BY created_at DESC, id DESC")
}

func (s *Service) listBackups(ctx context.Context, clause string, args ...any) ([]Backup, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+backupColumns+` FROM instance_backups `+clause, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Backup, 0)
	for rows.Next() {
		b, err := scanBackup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	out = slices.DeleteFunc(out, func(b Backup) bool { return !inScope(ctx, b.DeploymentID, b.NodeID) })
	return out, rows.Err()
}

// GetBackup loads one backup record by id.
func (s *Service) GetBackup(ctx context.Context, backupID string) (Backup, error) {
	return getBackup(ctx, s.db, backupID)
}

func getBackup(ctx context.Context, db *sql.DB, backupID string) (Backup, error) {
	b, err := scanBackup(db.QueryRowContext(ctx, `SELECT `+backupColumns+` FROM instance_backups WHERE id=?`, backupID))
	if errors.Is(err, sql.ErrNoRows) {
		return Backup{}, store.ErrNotFound
	}
	if err != nil {
		return Backup{}, err
	}
	if !inScope(ctx, b.DeploymentID, b.NodeID) {
		return Backup{}, ErrForbidden
	}
	// Keep unsupported rows visible in listings, but never use them.
	if _, _, err := b.storageStats(); err != nil {
		return Backup{}, err
	}
	return b, nil
}

func (s *Service) load(ctx context.Context, id string) (Schedule, error) {
	sch, err := scanSchedule(s.db.QueryRowContext(ctx, `SELECT `+scheduleColumns+` FROM backup_schedules WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Schedule{}, store.ErrNotFound
	}
	if err == nil && !inScope(ctx, sch.DeploymentID, sch.NodeID) {
		return Schedule{}, ErrForbidden
	}
	return sch, err
}

const scheduleColumns = `id, deployment, every_ms, keep, dest_kind, dest_path, dest_endpoint, verify, same_disk_ack,
	deployment_id, node_id, package_id, database_name, source_identity`

func scanSchedule(row interface{ Scan(...any) error }) (Schedule, error) {
	var sch Schedule
	var every int64
	var verify, ack int
	err := row.Scan(&sch.ID, &sch.Deployment, &every, &sch.Keep, &sch.Dest.Kind, &sch.Dest.Path, &sch.Dest.Endpoint, &verify, &ack,
		&sch.DeploymentID, &sch.NodeID, &sch.PackageID, &sch.Database, &sch.SourceIdentity)
	if err != nil {
		return Schedule{}, err
	}
	sch.Every = time.Duration(every) * time.Millisecond
	sch.Verify = verify == 1
	sch.SameDiskAck = ack == 1
	return sch, nil
}

func (b Backup) sameSource(other Backup) bool {
	return b.Kind == other.Kind && b.DestKind == other.DestKind && b.DeploymentID == other.DeploymentID &&
		b.NodeID == other.NodeID && b.PackageID == other.PackageID && b.Database == other.Database &&
		b.SourceIdentity == other.SourceIdentity
}

func (s *Service) pruneMetadata(ctx context.Context, current Backup, keep int) error {
	// Unpinned legacy paths and remote object keys cannot safely be removed.
	if s.pauseInstanceBackups || current.DestKind != "local" {
		return nil
	}
	list, err := s.List(ctx, current.ScheduleID)
	if err != nil {
		return err
	}
	list = slices.DeleteFunc(list, func(b Backup) bool {
		return !current.sameSource(b)
	})
	if len(list) <= keep {
		return nil
	}
	drop := list[:len(list)-keep]
	for _, b := range drop {
		if err := ctx.Err(); err != nil {
			return err
		}
		root, err := os.OpenRoot(filepath.Dir(b.Path))
		if err != nil {
			return err
		}
		err = s.pruneLocal(ctx, root, filepath.Base(b.Path), b)
		root.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// The metadata store may be shared between leaders with separate disks.
// An empty directory beside the dump records a local deletion in progress.
// Only that disk may retry a missing file after a failed database cleanup.
func (s *Service) pruneLocal(ctx context.Context, root *os.Root, name string, b Backup) error {
	size, digest, err := b.storageStats()
	if err != nil {
		return err
	}
	pending := fmt.Sprintf(".pruning-%x", sha256.Sum256([]byte(b.ID+"\x00"+digest)))
	mark, err := root.Lstat(pending)
	retry := err == nil
	if retry && !mark.IsDir() {
		return errors.New("归档裁剪标记无效")
	}
	if !retry && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fi, err := root.Lstat(name)
	if err == nil {
		if !fi.Mode().IsRegular() || fi.Size() != size {
			return errors.New("待裁剪归档不是原备份文件")
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !os.SameFile(fi, info) {
			return errArchiveIntegrity
		}
		h := sha256.New()
		n, err := io.Copy(h, archiveReader{ctx, io.LimitReader(f, size)})
		if err != nil {
			return err
		}
		if n != size || hex.EncodeToString(h.Sum(nil)) != digest {
			return errArchiveIntegrity
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !retry {
			if err := root.Mkdir(pending, 0700); err != nil {
				return err
			}
		}
		if err := checkArchivePath(root, name, fi); err != nil {
			return errors.Join(err, root.Remove(pending))
		}
		if err := root.Remove(name); err != nil {
			return errors.Join(err, root.Remove(pending))
		}
	} else if !retry || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := s.finishPrune(ctx, b.ID); err != nil {
		return err
	}
	return root.Remove(pending)
}

// Once the file has gone, finish the matching row even on cancellation.
func (s *Service) finishPrune(ctx context.Context, id string) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(cleanup, "DELETE FROM instance_backups WHERE id=?", id)
	return err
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
