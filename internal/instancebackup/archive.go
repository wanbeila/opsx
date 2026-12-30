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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/suaniao-tech/opsx/internal/apparchive"
)

// PostgresDestination is the shared local destination accepted from the API.
// The actual location is set by the control plane, independently of the plan.
const PostgresDestination = "instance-backups"

const sealedExtension = ".opsxbk"

func validateArchiveDestination(sch Schedule) error {
	if sch.Dest != (Dest{Kind: "local", Path: PostgresDestination}) {
		return errors.New("数据库归档仅支持控制面本地目录 instance-backups")
	}
	if sch.ID == "" || unsafeScheduleID(sch.ID) || sch.Keep < 1 {
		return errors.New("无效的数据库备份计划")
	}
	return nil
}

func (s *Service) openArchiveRoot() (*os.Root, error) {
	if s.archiveRoot == "" {
		return nil, errors.New("未配置数据库归档目录")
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

func archiveExtension(kind string) string {
	switch kind {
	case KindPostgresCustom:
		return ".dump"
	case KindMySQLSQL:
		return ".sql"
	case KindRedisRDB:
		return ".rdb"
	case KindAppTar:
		return ".tar"
	default:
		return ""
	}
}

// Never use a database-provided path directly for reads or retention.
func (s *Service) archiveName(b Backup) (string, error) {
	name := b.ID + archiveExtension(b.Kind)
	if b.StorageFormat == StorageSealedV1 {
		name = b.ID + sealedExtension
	}
	id, err := uuid.Parse(b.ID)
	if err != nil || id.String() != b.ID || !IsDataKind(b.Kind) || b.DestKind != "local" || b.Path != filepath.Join(s.archiveRoot, name) {
		return "", errors.New("归档路径无效")
	}
	return name, nil
}

// Never expose local filenames or transport diagnostics in responses or
// audit records. Keep cancellation and the consent error recognizable.
func appArchiveError(err error, fallback string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(err, ErrSameDiskAckRequired):
		return ErrSameDiskAckRequired
	case errors.Is(err, os.ErrPermission):
		return errors.New("控制面应用归档读写权限不足，请检查本地备份目录和文件权限")
	case errors.Is(err, syscall.ENOSPC):
		return errors.New("控制面应用归档存储空间不足")
	case errors.Is(err, os.ErrNotExist):
		return errors.New("控制面应用归档目录或文件不存在")
	default:
		return errors.New(fallback)
	}
}

func archiveReadError(kind string, err error) error {
	if kind != KindAppTar {
		return err
	}
	return appArchiveError(err, "应用归档校验失败，请检查文件完整性、权限和原始范围")
}

// runLocked requires the caller to hold the instance task through pruning.
// During restore, protectedID is the archive about to be imported.
func (s *Service) runLocked(ctx context.Context, sch Schedule, src Source, now time.Time, protectedID string) (result Backup, failure error) {
	if !sch.matches(src) {
		return Backup{}, errors.New("备份来源已变更")
	}
	kind, err := s.dataKind(sch.PackageID)
	if err != nil {
		return Backup{}, err
	}
	message := "应用归档写入或校验失败，请检查控制面目录权限、存储空间及归档完整性"
	if kind == KindAppTar {
		defer func() { failure = appArchiveError(failure, message) }()
	}
	if s.dump == nil {
		return Backup{}, errors.New("未配置数据库备份写入器")
	}
	if kind != KindAppTar && s.checkDump == nil {
		return Backup{}, errors.New("未配置数据库归档校验器")
	}
	if err := validateArchiveDestination(sch); err != nil {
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
	name := id.String() + sealedExtension
	tmp := name + ".part"
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return Backup{}, err
	}
	owner, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return Backup{}, err
	}
	defer func() {
		if tmp != "" {
			_ = removeOwned(root, tmp, owner)
		}
	}()
	b, err := s.writeSealed(ctx, Backup{
		ID: id.String(), ScheduleID: sch.ID, Kind: kind, DestKind: "local",
		DeploymentID: src.DeploymentID, NodeID: src.NodeID, PackageID: src.PackageID, Database: src.Database, SourceIdentity: src.Identity,
		Path: filepath.Join(s.archiveRoot, name), CreatedAt: now.UTC(),
	}, f, func(out io.Writer) error {
		err := s.dump(ctx, src, out)
		if err != nil && kind == KindAppTar {
			message = "Nginx 站点导出失败，请检查 SSH 连接、来源挂载、静态文件权限及并发写入"
		}
		return err
	})
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return Backup{}, err
	}
	if closeErr != nil {
		return Backup{}, closeErr
	}
	check := func(in io.Reader) error { return s.checkDump(ctx, src, in) }
	if kind == KindAppTar {
		check = s.localChecker(ctx, b)
	}
	verified, err := s.verifyArchive(ctx, root, tmp, b, check)
	if err != nil {
		return Backup{}, err
	}
	if !os.SameFile(owner, verified) {
		return Backup{}, errArchiveIntegrity
	}
	if err := ctx.Err(); err != nil {
		return Backup{}, err
	}
	// Link atomically fails if another file already owns the final name.
	if err := root.Link(tmp, name); err != nil {
		return Backup{}, err
	}
	if err := checkArchivePath(root, name, verified); err != nil {
		return Backup{}, errors.Join(err, removeOwned(root, name, owner))
	}
	// Retention only knows the final name. Drop the extra link before
	// recording a copy that a later pruning pass must be able to reclaim.
	if err := removeOwned(root, tmp, owner); err != nil {
		return Backup{}, errors.Join(err, removeOwned(root, name, owner))
	}
	tmp = ""
	if err := s.insertBackup(ctx, b); err != nil {
		return Backup{}, errors.Join(err, removeOwned(root, name, owner))
	}
	// The INSERT may have waited. Forget a changed copy before it can
	// count toward retention or delay a retry, leaving the path untouched.
	if err := checkArchivePath(root, name, verified); err != nil {
		return b, errors.Join(err, s.finishPrune(ctx, b.ID))
	}
	// Protection and maintenance are additive for every engine.
	if protectedID != "" || s.pauseInstanceBackups {
		return b, nil
	}
	message = "应用归档已保存，旧归档裁剪失败，请检查控制面备份目录权限"
	return b, s.pruneArchive(ctx, root, sch, b)
}

func removeOwned(root *os.Root, name string, owner os.FileInfo) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !os.SameFile(owner, info) {
		return errArchiveIntegrity
	}
	return root.Remove(name)
}

// Both the file descriptor and os.Root survive renames. Check the directory
// and file are still reachable by their original names.
func checkArchivePath(root *os.Root, name string, expected os.FileInfo) error {
	dir, err := root.Stat(".")
	if err != nil {
		return err
	}
	if current, err := os.Lstat(root.Name()); err != nil || !os.SameFile(dir, current) {
		return errArchiveIntegrity
	}
	info, err := root.Lstat(name)
	if err != nil || !os.SameFile(expected, info) || info.Mode() != expected.Mode() ||
		info.Size() != expected.Size() || !info.ModTime().Equal(expected.ModTime()) {
		return errArchiveIntegrity
	}
	return nil
}

func (s *Service) verifyArchive(ctx context.Context, root *os.Root, name string, b Backup, check func(io.Reader) error) (os.FileInfo, error) {
	f, info, err := openArchiveFile(root, name, b)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := s.consumeArchive(ctx, f, b, check); err != nil {
		return nil, err
	}
	return info, checkArchivePath(root, name, info)
}

func openArchiveFile(root *os.Root, name string, b Backup) (*os.File, os.FileInfo, error) {
	size, _, err := b.storageStats()
	if err != nil {
		return nil, nil, err
	}
	fi, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() != size || size <= 0 {
		return nil, nil, errors.New("无效的数据库归档文件")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(fi, info) {
		_ = f.Close()
		return nil, nil, errors.New("数据库归档已更换")
	}
	return f, fi, nil
}

var errArchiveIntegrity = errors.New("备份校验失败")

// Expose only Read, so io.Copy cannot bypass cancellation through WriteTo.
type archiveReader struct {
	ctx context.Context
	in  io.Reader
}

func (r archiveReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.in.Read(p)
}

// Read only the required prefix, then replay it for the checker or importer.
// Count only bytes the callback reads, never bytes prefetched by the decoder.
func consumeNative(ctx context.Context, in io.Reader, b Backup, consume func(io.Reader) error) error {
	prefix := func(n int) string {
		p := make([]byte, n)
		if _, err := io.ReadFull(in, p); err != nil {
			return ""
		}
		in = io.MultiReader(bytes.NewReader(p), in)
		return string(p)
	}
	h := sha256.New()
	var digest io.Writer = h
	var tail redisTrailer
	switch b.Kind {
	case KindPostgresCustom:
		if err := checkPostgresHeader(prefix(len(postgresHeader)), b.SizeBytes); err != nil {
			return err
		}
	case KindMySQLSQL:
		if p := prefix(2); p != "--" && p != "/*" {
			return errors.New("MySQL 归档格式错误")
		}
		if consume == nil {
			return errors.New("未配置 MySQL 归档校验器")
		}
	case KindRedisRDB:
		if prefix(len(redisHeader)) != redisHeader || consume == nil ||
			b.Database != RedisDatabase || b.SizeBytes < int64(len(redisHeader)+len(tail)) {
			return errRedisFormat
		}
		digest = io.MultiWriter(h, &tail)
	case KindAppTar:
		if consume == nil || b.SizeBytes > apparchive.MaxArchiveBytes ||
			(b.Database != apparchive.ScopeBind && b.Database != apparchive.ScopeVolume) {
			return errors.New("应用归档格式或范围不符")
		}
	default:
		return errors.New("未知归档格式")
	}
	limited := &io.LimitedReader{R: archiveReader{ctx, io.TeeReader(in, digest)}, N: b.SizeBytes}
	if consume != nil {
		if err := consume(limited); err != nil {
			return err
		}
	} else if _, err := io.Copy(io.Discard, limited); err != nil {
		return err
	}
	if limited.N != 0 || hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		return errArchiveIntegrity
	}
	if b.Kind == KindRedisRDB && !tail.valid() {
		return errRedisFormat
	}
	// Force the final authentication tag or gzip checksum and reject overflow.
	if _, err := io.ReadFull(in, make([]byte, 1)); err != io.EOF {
		return errArchiveIntegrity
	}
	return nil
}

func (s *Service) pruneArchive(ctx context.Context, root *os.Root, sch Schedule, current Backup) error {
	list, err := s.List(ctx, sch.ID)
	if err != nil {
		return err
	}
	// Count the just-written copy even if the control-plane clock moved back.
	list = slices.DeleteFunc(list, func(b Backup) bool {
		return b.ID == current.ID || !current.sameSource(b)
	})
	for _, b := range list[:max(0, len(list)-(sch.Keep-1))] {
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

func (s *Service) checkKindBinding(b Backup) error {
	kind, err := s.dataKind(b.PackageID)
	if err != nil {
		return err
	}
	if kind != b.Kind {
		return errors.New("归档格式与软件包不匹配")
	}
	return nil
}

// PostgreSQL needs a remote client for full validation only at publication.
// MySQL, Redis and Nginx validate local bytes without contacting the source.
func (s *Service) localChecker(ctx context.Context, b Backup) func(io.Reader) error {
	if b.Kind != KindAppTar && b.Kind != KindRedisRDB && (b.Kind != KindMySQLSQL || s.checkDump == nil) {
		return nil
	}
	return func(in io.Reader) error {
		if err := s.checkKindBinding(b); err != nil {
			return err
		}
		if b.Kind == KindRedisRDB {
			return CheckRedisRDBContext(ctx, in)
		}
		if b.Kind == KindAppTar {
			return apparchive.Check(ctx, b.Database, in)
		}
		src := Source{DeploymentID: b.DeploymentID, NodeID: b.NodeID, PackageID: b.PackageID, Database: b.Database, Identity: b.SourceIdentity}
		return s.checkDump(ctx, src, in)
	}
}
