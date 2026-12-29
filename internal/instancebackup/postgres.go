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
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/google/uuid"
)

// PostgresDestination is the only local destination accepted from the API.
// The actual location is set by the control plane, independently of the plan.
const PostgresDestination = "instance-backups"

func validatePostgresDestination(sch Schedule) error {
	if sch.Dest != (Dest{Kind: "local", Path: PostgresDestination}) {
		return errors.New("PostgreSQL 归档仅支持控制面本地目录 instance-backups")
	}
	if sch.ID == "" || unsafeScheduleID(sch.ID) || sch.Keep < 1 {
		return errors.New("无效的 PostgreSQL 备份计划")
	}
	return nil
}

func (s *Service) openArchiveRoot() (*os.Root, error) {
	if s.archiveRoot == "" {
		return nil, errors.New("未配置 PostgreSQL 归档目录")
	}
	parent, err := os.OpenRoot(filepath.Dir(s.archiveRoot))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	name := filepath.Base(s.archiveRoot)
	if err := parent.Mkdir(name, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	fi, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, errors.New("归档目录必须为仅所有者可访问的独立目录")
	}
	return parent.OpenRoot(name)
}

// Never use a database-provided path directly for reads or retention.
func (s *Service) archiveName(b Backup) (string, error) {
	name := b.ID + ".dump"
	id, err := uuid.Parse(b.ID)
	if err != nil || id.String() != b.ID || b.Kind != KindPostgresCustom || b.DestKind != "local" || b.Path != filepath.Join(s.archiveRoot, name) {
		return "", errors.New("归档路径无效")
	}
	return name, nil
}

// runLocked requires the caller to hold the instance task through pruning.
// During restore, protectedID is the archive about to be imported.
func (s *Service) runLocked(ctx context.Context, sch Schedule, src Source, now time.Time, protectedID string) (Backup, error) {
	if !sch.matches(src) {
		return Backup{}, errors.New("备份来源已变更")
	}
	if s.dump == nil {
		return Backup{}, errors.New("未配置 PostgreSQL 备份写入器")
	}
	if s.checkDump == nil {
		return Backup{}, errors.New("未配置 PostgreSQL 归档校验器")
	}
	if err := validatePostgresDestination(sch); err != nil {
		return Backup{}, err
	}
	if s.sameDisk != nil && s.sameDisk(s.archiveRoot) && !sch.SameDiskAck {
		return Backup{}, ErrSameDiskAckRequired
	}
	root, err := s.openArchiveRoot()
	if err != nil {
		return Backup{}, err
	}
	defer root.Close()
	id, err := uuid.NewV7()
	if err != nil {
		return Backup{}, err
	}
	name := id.String() + ".dump"
	tmp := name + ".part"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return Backup{}, err
	}
	defer root.Remove(tmp)
	h := sha256.New()
	if err = s.dump(ctx, src, io.MultiWriter(f, h)); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return Backup{}, err
	}
	if closeErr != nil {
		return Backup{}, closeErr
	}
	b := Backup{
		ID: id.String(), ScheduleID: sch.ID, Kind: KindPostgresCustom, DestKind: "local",
		DeploymentID: src.DeploymentID, NodeID: src.NodeID, PackageID: src.PackageID, Database: src.Database, SourceIdentity: src.Identity,
		Path: filepath.Join(s.archiveRoot, name), SHA256: hex.EncodeToString(h.Sum(nil)), CreatedAt: now.UTC(),
	}
	fi, err := root.Lstat(tmp)
	if err != nil {
		return Backup{}, err
	}
	b.SizeBytes = fi.Size()
	check := func(in io.Reader) error { return s.checkDump(ctx, src, in) }
	if err := verifyPostgres(root, tmp, b.SHA256, b.SizeBytes, check); err != nil {
		return Backup{}, err
	}
	if err := ctx.Err(); err != nil {
		return Backup{}, err
	}
	if err := root.Rename(tmp, name); err != nil {
		return Backup{}, err
	}
	if err := s.insertBackup(ctx, b); err != nil {
		_ = root.Remove(name)
		return Backup{}, err
	}
	return b, s.prunePostgres(ctx, root, sch, b, protectedID)
}

const postgresHeader = "PGDMP\x01\x0f\x00\x04\x08\x01"

// Reopen the closed file and validate the PG16 custom-format header, size,
// and independent digest. This is an integrity check, not a restore drill.
func verifyPostgres(root *os.Root, name, wantSHA string, size int64, check func(io.Reader) error) error {
	f, err := openPostgresFile(root, name, size)
	if err != nil {
		return err
	}
	defer f.Close()
	return verifyPostgresFile(f, wantSHA, check)
}

func openPostgresFile(root *os.Root, name string, size int64) (*os.File, error) {
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() != size || size <= int64(len(postgresHeader)) {
		return nil, errors.New("无效的 PostgreSQL 归档文件")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(fi, info) {
		_ = f.Close()
		return nil, errors.New("PostgreSQL 归档已更换")
	}
	return f, nil
}

func verifyPostgresFile(f *os.File, wantSHA string, check func(io.Reader) error) error {
	h := sha256.New()
	var prefix [len(postgresHeader)]byte
	if _, err := f.ReadAt(prefix[:], 0); err != nil || string(prefix[:]) != postgresHeader {
		return errors.New("PostgreSQL 归档格式错误")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// Hash the same bytes supplied to pg_restore. A checker that stops
	// reading early cannot produce the digest of the whole archive.
	if check != nil {
		if err := check(io.TeeReader(f, h)); err != nil {
			return err
		}
	} else if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return errors.New("备份校验失败")
	}
	return nil
}

func (s *Service) prunePostgres(ctx context.Context, root *os.Root, sch Schedule, current Backup, protectedID string) error {
	list, err := s.List(ctx, sch.ID)
	if err != nil {
		return err
	}
	// Count the just-written copy even if the control-plane clock moved back.
	list = slices.DeleteFunc(list, func(b Backup) bool {
		return b.ID == current.ID || !current.sameSource(b)
	})
	for _, b := range list[:max(0, len(list)-(sch.Keep-1))] {
		if b.ID == protectedID {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		name, err := s.archiveName(b)
		if err != nil {
			return err
		}
		if err := s.pruneLocal(ctx, root, name, b); err != nil {
			return err
		}
	}
	return nil
}
