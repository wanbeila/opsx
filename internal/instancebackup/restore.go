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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/suaniao-tech/opsx/internal/approval"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/mysqlarchive"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

// ErrMetadataOnly means the snapshot contains no restorable application data.
var ErrMetadataOnly = errors.New("部署元数据不包含可恢复的业务数据")

// ErrRestoreApproval indicates that no matching single-use grant is available.
var ErrRestoreApproval = errors.New("恢复批准不可用或与本次请求不符")
var targetName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
var redisTargetName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// RedisRestoreContainer names the isolated container for a validated short name.
func RedisRestoreContainer(target string) string { return "opsx-redis-restore-" + target }

// ValidateRestoreTarget accepts an isolated copy name or a new SQL database.
func ValidateRestoreTarget(b Backup, target string) error {
	if b.Kind == KindAppTar {
		_, _, err := AppRestoreTarget(b.Database, target)
		return err
	}
	if b.Kind == KindRedisRDB {
		if !redisTargetName.MatchString(target) {
			return errors.New("请指定 Redis 隔离实例名，以小写字母开头，仅含小写字母、数字和连字符，最长 32 个字符")
		}
		return nil
	}
	if b.Kind == KindMySQLSQL {
		if !mysqlarchive.ValidTarget(b.Database, target) {
			return errors.New("请指定与源库和系统库不同的 MySQL 新库名，以小写字母开头，仅含小写字母、数字和下划线，最长 64 个字符")
		}
		return nil
	}
	if b.Kind != KindPostgresCustom {
		return ErrMetadataOnly
	}
	if !targetName.MatchString(target) || target == b.Database || target == "postgres" || target == "template0" || target == "template1" {
		return errors.New("请指定与源库和系统库不同的新库名，以小写字母开头，仅含小写字母、数字和下划线，最长 63 个字符")
	}
	return nil
}

type restoreRequest struct {
	Kind           string `json:"kind,omitempty"`
	BackupID       string `json:"backup_id"`
	SHA256         string `json:"sha256"`
	DeploymentID   string `json:"deployment_id"`
	NodeID         string `json:"node_id"`
	SourceIdentity string `json:"source_identity,omitempty"`
	Scope          string `json:"scope,omitempty"`
	Copy           string `json:"target_copy,omitempty"`
	Database       string `json:"target_database,omitempty"`
	Instance       string `json:"target_instance,omitempty"`
	StorageFormat  string `json:"storage_format,omitempty"`
	StoredSHA256   string `json:"stored_sha256,omitempty"`
	StoredBytes    int64  `json:"stored_bytes,omitempty"`
}

// RestorePayload is the exact string shown to the reviewer and consumed once.
func RestorePayload(b Backup, target string) string {
	req := restoreRequest{BackupID: b.ID, SHA256: b.SHA256, DeploymentID: b.DeploymentID, NodeID: b.NodeID}
	if b.Kind == KindAppTar {
		req.Kind, req.SourceIdentity, req.Scope, req.Copy = b.Kind, b.SourceIdentity, b.Database, target
	} else if b.Kind == KindRedisRDB {
		req.Kind, req.Instance = b.Kind, target
	} else {
		// Preserve the exact SQL payload, including field order.
		req.Database = target
	}
	if b.StorageFormat == StorageSealedV1 {
		req.StorageFormat, req.StoredSHA256, req.StoredBytes = b.StorageFormat, b.StoredSHA256, b.StoredBytes
	}
	data, _ := json.Marshal(req)
	return string(data)
}

// RestoreAllowed verifies even generic approval requests against the immutable
// archive record. Old backup-ID-only approvals cannot identify the target.
func RestoreAllowed(ctx context.Context, st *store.Store, payload string, users ...store.User) bool {
	var req restoreRequest
	if json.Unmarshal([]byte(payload), &req) != nil {
		return false
	}
	b, err := getBackup(ctx, st.DB(), req.BackupID)
	target := req.Database
	if b.Kind == KindRedisRDB {
		target = req.Instance
	} else if b.Kind == KindAppTar {
		target = req.Copy
	}
	return err == nil && payload == RestorePayload(b, target) && ValidateRestoreTarget(b, target) == nil && mayRestore(ctx, st, b, users...)
}

func mayRestore(ctx context.Context, st *store.Store, b Backup, users ...store.User) bool {
	action, ok := approval.ActionFor("instance.restore")
	if !ok || len(users) == 0 {
		return false
	}
	if (b.Kind == KindAppTar) != (b.PackageID == builtin.NginxPackageID) {
		return false
	}
	if b.Kind == KindRedisRDB && b.Database != RedisDatabase {
		return false
	}
	if b.DeploymentID == "" || b.PackageID == "" || b.NodeID == "" || b.Database == "" || b.SourceIdentity == "" || b.DestKind != "local" {
		return false
	}
	dep, err := st.GetDeployment(ctx, b.DeploymentID)
	if err != nil || dep.PackageID != b.PackageID {
		return false
	}
	nodes, err := st.ListDeploymentNodes(ctx, b.DeploymentID)
	if err != nil || len(nodes) != 1 || nodes[0].NodeID != b.NodeID {
		return false
	}
	node, err := st.GetNode(ctx, b.NodeID)
	if err != nil {
		return false
	}
	resource := authz.Resource{DeploymentID: dep.ID, Env: dep.Environment, Group: node.Group}
	for _, user := range users {
		if !authz.Allows(user.Role, action) ||
			(user.Role != "admin" && len(user.Scope.Groups) > 0 && node.Group == "") || !authz.ScopeAllows(user.Role, user.Scope, resource) {
			return false
		}
		// GetUser omits expires_at. Recheck both accounts before consuming
		// an approval, even when they were valid before the protective dump.
		expires, err := st.UserExpiresAt(ctx, user.Username)
		if err != nil || (expires != nil && !expires.After(time.Now())) {
			return false
		}
	}
	return true
}

func (s *Service) checkRestoreApproval(ctx context.Context, b Backup, payload, id, actor string) error {
	current, err := s.GetBackup(ctx, b.ID)
	if err != nil {
		return err
	}
	if current != b {
		return ErrRestoreApproval
	}
	rec, err := s.st.GetApproval(ctx, id)
	if err != nil || id == "" || rec.Status != "approved" || rec.Operation != "instance.restore" || rec.Payload != payload ||
		rec.Requester != actor || rec.Approver == "" || rec.Approver == actor || !rec.ExpiresAt.After(time.Now()) {
		return ErrRestoreApproval
	}
	requester, err := s.st.GetUser(ctx, actor)
	if err != nil {
		return ErrForbidden
	}
	reviewer, err := s.st.GetUser(ctx, rec.Approver)
	if err != nil || !mayRestore(ctx, s.st, b, requester, reviewer) {
		return ErrForbidden
	}
	return nil
}

// Restore never infers a database for callers of the old API.
func (s *Service) Restore(ctx context.Context, backupID, approvalID, actor string) error {
	return s.RestoreTo(ctx, backupID, "", approvalID, actor)
}

// RestoreTo holds the same task lock as deployment and scheduled backups.
// A failed or interrupted import never authorizes cleanup of a named database.
func (s *Service) RestoreTo(ctx context.Context, backupID, target, approvalID, actor string) (err error) {
	work, cancel := s.taskContext(ctx)
	defer cancel()
	b, err := s.GetBackup(work, backupID)
	if err != nil {
		return err
	}
	if !IsDataKind(b.Kind) {
		return ErrMetadataOnly
	}
	if err := s.checkKindBinding(b); err != nil {
		return err
	}
	if b.Kind == KindAppTar {
		ctx = work
		if s.resolve == nil || s.restoreApp == nil {
			return errors.New("未配置应用隔离恢复")
		}
	} else if b.Kind == KindRedisRDB {
		ctx = work
		if s.resolve == nil || s.restoreRedis == nil {
			return errors.New("未配置 Redis 隔离恢复")
		}
	} else if s.resolve == nil || s.restoreNew == nil {
		return errors.New("未配置数据库新库恢复")
	}
	if err := ValidateRestoreTarget(b, target); err != nil {
		return err
	}
	payload := RestorePayload(b, target)
	var protection Backup
	var taskID, dir, volume string
	if b.Kind == KindAppTar {
		dir, volume, _ = AppRestoreTarget(b.Database, target)
	}
	var importStarted, importVerified bool
	withImportHint := func(failure error) error {
		if !importStarted {
			return failure
		}
		if b.Kind == KindAppTar {
			status := "Nginx 恢复失败"
			if importVerified {
				status = "Nginx 隔离恢复已完成，但任务收尾失败"
			}
			location := "目录 " + dir
			if volume != "" {
				location += " 和卷 " + volume
			}
			return fmt.Errorf("%s，请人工核查%s的归属和残留，%w", status, location, failure)
		}
		status := "Redis 恢复失败"
		if importVerified {
			status = "Redis 隔离恢复已完成，但任务收尾失败"
		}
		return fmt.Errorf("%s，请人工核查容器 %s 和目录 /var/lib/opsx-redis-restores/%s，%w", status, RedisRestoreContainer(target), target, failure)
	}
	logRestore := func(action, result string, failure error) error {
		params := map[string]string{
			"backup_id": b.ID, "deployment_id": b.DeploymentID, "node_id": b.NodeID,
			"approval_id": approvalID, "protection_backup_id": protection.ID,
		}
		if b.Kind == KindAppTar {
			params["task_id"], params["target_copy"], params["scope"], params["directory"] = taskID, target, b.Database, dir
			if volume != "" {
				params["volume"] = volume
			}
		} else if b.Kind == KindRedisRDB {
			params["target_instance"] = target
			params["container"] = RedisRestoreContainer(target)
		} else {
			params["target_database"] = target
		}
		if failure != nil {
			params["reason"] = withImportHint(failure).Error()
		}
		data, _ := json.Marshal(params)
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return audit.Log(cleanup, s.st, audit.Entry{Timestamp: time.Now(), Actor: actor, Action: action, TargetType: "instance_backup", TargetID: b.ID, Params: string(data), Result: result})
	}
	defer func() {
		result := "success"
		if err != nil {
			result = "failed"
		}
		if auditErr := logRestore("instance.restore", result, err); auditErr != nil {
			err = errors.Join(err, auditErr)
		}
		if err != nil {
			err = withImportHint(err)
		}
	}()

	// Every published M1 archive already required same-disk consent. Carry
	// that consent only to the same local destination. Never borrow a new
	// plan's retention policy or prune other recovery points during restore.
	sch := Schedule{ID: b.ScheduleID, Deployment: b.DeploymentID, DeploymentID: b.DeploymentID, NodeID: b.NodeID, PackageID: b.PackageID,
		Database: b.Database, SourceIdentity: b.SourceIdentity, Dest: Dest{Kind: b.DestKind, Path: PostgresDestination}, SameDiskAck: true, Keep: math.MaxInt}
	src, err := s.resolveSchedule(ctx, sch)
	if err != nil {
		return err
	}
	return s.withTrackedInstanceTask(ctx, src, &taskID, func(ctx context.Context) error {
		if err := s.checkRestoreApproval(ctx, b, payload, approvalID, actor); err != nil {
			return err
		}
		root, err := s.openArchiveRoot()
		if err != nil {
			return archiveReadError(b.Kind, err)
		}
		defer root.Close()
		name, err := s.archiveName(b)
		if err != nil {
			return archiveReadError(b.Kind, err)
		}
		file, info, err := openArchiveFile(root, name, b)
		if err != nil {
			return archiveReadError(b.Kind, err)
		}
		defer file.Close()
		if err := s.consumeArchive(ctx, file, b, s.localChecker(ctx, b)); err != nil {
			return archiveReadError(b.Kind, err)
		}
		protection, err = s.runLocked(ctx, sch, src, time.Now(), b.ID)
		if err != nil {
			return fmt.Errorf("恢复前备份失败，%w", err)
		}

		// Recheck the bytes after the potentially long dump, then stream from
		// that same open file, even if its pathname is subsequently replaced.
		if err := s.consumeArchive(ctx, file, b, s.localChecker(ctx, b)); err != nil {
			return archiveReadError(b.Kind, err)
		}
		current, err := s.resolveSource(ctx, b.DeploymentID)
		if err != nil {
			return err
		}
		if current != src {
			return errors.New("备份来源已变更，请重试")
		}
		if err := change.CheckOverride(ctx, s.st, time.Now()); err != nil {
			return err
		}
		if err := s.checkRestoreApproval(ctx, b, payload, approvalID, actor); err != nil {
			return err
		}
		if err := s.checkKindBinding(b); err != nil {
			return err
		}
		if err := checkArchivePath(root, name, info); err != nil {
			return archiveReadError(b.Kind, err)
		}
		if err := s.st.ConsumeApproval(ctx, approvalID, actor, "instance.restore", payload, time.Now()); err != nil {
			return ErrRestoreApproval
		}
		if err := logRestore("instance.restore.create", "started", nil); err != nil {
			return err
		}
		if b.Kind == KindRedisRDB || b.Kind == KindAppTar {
			err = s.consumeArchive(ctx, file, b, func(in io.Reader) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				importStarted = true
				if b.Kind == KindRedisRDB {
					return s.restoreRedis(ctx, src, b, target, in)
				}
				if err := s.restoreApp(ctx, src, b, target, in); err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					// The transport error can contain private remote diagnostics.
					return errors.New("请检查 SSH 连接、来源、目标占用、权限、空间及回读结果")
				}
				return nil
			})
			if err != nil {
				return err
			}
			// Both the remote checks and the actual stream matched. A later
			// cancellation or bookkeeping error does not undo that import.
			importVerified = true
			return ctx.Err()
		}
		// A successful client exit alone cannot prove the whole stream arrived.
		err = s.consumeArchive(ctx, file, b, func(in io.Reader) error {
			return s.restoreNew(ctx, src, target, in)
		})
		if err != nil {
			return fmt.Errorf("恢复失败，目标库 %s 可能已存在或残留，请人工核查，%w", target, err)
		}
		return nil
	})
}

// Verify checks file integrity independently of the current schedule.
func (s *Service) Verify(ctx context.Context, backupID string) error {
	b, err := s.GetBackup(ctx, backupID)
	if err != nil {
		return err
	}
	if IsDataKind(b.Kind) {
		root, err := s.openArchiveRoot()
		if err != nil {
			return archiveReadError(b.Kind, err)
		}
		defer root.Close()
		name, err := s.archiveName(b)
		if err != nil {
			return archiveReadError(b.Kind, err)
		}
		_, err = s.verifyArchive(ctx, root, name, b, s.localChecker(ctx, b))
		return archiveReadError(b.Kind, err)
	}
	data, err := readLocalArchive(b)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != b.SHA256 || (b.SizeBytes > 0 && int64(len(data)) != b.SizeBytes) {
		return errors.New("备份校验失败")
	}
	return nil
}

func readLocalArchive(b Backup) ([]byte, error) {
	// Legacy rows do not identify an endpoint. Never use a mutable plan
	// to select a remote host, or treat an S3 key as a local file.
	if b.DestKind == "s3" || (b.DestKind == "" && !filepath.IsAbs(b.Path)) {
		return nil, errors.New("旧归档未记录原始存储位置，无法安全校验")
	}
	return os.ReadFile(b.Path)
}
