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
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

func (s *Server) newInstanceBackupService() *instancebackup.Service {
	return instancebackup.New(s.store, s.instanceBackupOptions())
}

func (s *Server) instanceBackupOptions() instancebackup.Options {
	dataDir := s.opts.DataDir
	return instancebackup.Options{
		PauseInstanceBackups: s.opts.PauseInstanceBackups,

		MasterKey:      &s.masterKey,
		LeaderContext:  s.backupLeaderContext,
		RegisterCancel: s.tasks.RegisterLocalCancel,
		Resolve:        s.resolveBackupSource,
		InspectApp:     s.inspectAppSource,
		ArchiveKind:    backupArchiveKind,
		Dump:           s.dumpBackup,
		CheckDump:      s.checkBackupDump,
		RestoreNew:     s.restoreBackup,
		RestoreRedis:   s.restoreRedis,
		RestoreApp:     s.restoreApp,
		ArchiveRoot:    filepath.Join(dataDir, instancebackup.PostgresDestination),
		SameDisk: func(dest string) bool {
			return isInsideDir(dataDir, dest)
		},
	}
}

// Each leadership term has its own cancellation signal. Renewals must not
// restart work, and a quick re-election must not revive a demoted task.
func (s *Server) setLeader(leader bool) {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if leader && s.leaderCtx == nil {
		s.leaderCtx, s.endTerm = context.WithCancel(s.ctx)
	}
	if !leader && s.leaderCtx != nil {
		s.endTerm()
		s.leaderCtx, s.endTerm = nil, nil
	}
	s.leader.Store(leader)
}

func (s *Server) backupLeaderContext() context.Context {
	s.leaderMu.Lock()
	defer s.leaderMu.Unlock()
	if !s.leader.Load() {
		return nil
	}
	return s.leaderCtx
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

type backupEngine struct {
	hookPrefix string
	kind       string
	validate   func(database, image string) error
}

// Package IDs, never a user-supplied engine or hook name, select the format.
func backupEngineFor(packageID string) (backupEngine, error) {
	switch packageID {
	case builtin.NginxPackageID:
		return backupEngine{hookPrefix: "nginx.files", kind: instancebackup.KindAppTar}, nil
	case builtin.PostgresPackageID:
		return backupEngine{"postgres", instancebackup.KindPostgresCustom, validatePostgresBackup}, nil
	case builtin.MySQLPackageID:
		return backupEngine{"mysql", instancebackup.KindMySQLSQL, validateMySQLBackup}, nil
	case builtin.RedisPackageID:
		return backupEngine{"redis", instancebackup.KindRedisRDB, validateRedisBackup}, nil
	default:
		return backupEngine{}, errors.New("该软件包不支持实例备份")
	}
}

func backupArchiveKind(packageID string) (string, error) {
	engine, err := backupEngineFor(packageID)
	return engine.kind, err
}

// resolveBackupSource reads only the deployment ledger. The SSH
// operation must still check the live container and database before dumping.
func (s *Server) resolveBackupSource(ctx context.Context, id string) (instancebackup.Source, error) {
	var zero instancebackup.Source
	dep, err := s.store.GetDeployment(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return zero, errors.New("未找到原部署，仅支持平台托管的实例")
	}
	if err != nil {
		return zero, err
	}
	return s.managedBackupSource(ctx, dep)
}

func (s *Server) managedBackupSource(ctx context.Context, dep store.DeploymentRecord) (instancebackup.Source, error) {
	var zero instancebackup.Source
	engine, err := backupEngineFor(dep.PackageID)
	if err != nil {
		return zero, err
	}
	if engine.kind == instancebackup.KindAppTar {
		return s.appBackupSource(ctx, dep.ID)
	}
	dn, err := s.singleBackupNode(ctx, dep)
	if err != nil {
		return zero, err
	}
	rec, err := s.store.GetPackage(ctx, dep.PackageID)
	if err != nil {
		return zero, fmt.Errorf("无法读取数据库包清单: %v", err)
	}
	if rec.Trust != builtin.TrustBuiltin || rec.SignerKeyID != builtin.TrustBuiltin {
		return zero, errors.New("仅支持受信任的内置数据库包")
	}
	pkg, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil || pkg.ID() != rec.ID || pkg.Metadata.Version != dn.CurrentVersion || rec.Version != dn.CurrentVersion {
		return zero, errors.New("数据库版本与内置包不一致")
	}
	dump, errDump := pkgformat.HookBuiltin(pkg.Hooks, "backup")
	restore, errRestore := pkgformat.HookBuiltin(pkg.Hooks, "restore")
	if errDump != nil || errRestore != nil || dump != engine.hookPrefix+".dump" || restore != engine.hookPrefix+".restore" {
		return zero, errors.New("此版本未声明数据库备份和恢复能力")
	}
	var values struct {
		Database string `json:"database"`
		Image    string `json:"image"`
		DataDir  string `json:"data_dir"`
	}
	if json.Unmarshal([]byte(dep.Values), &values) != nil {
		return zero, errors.New("数据库部署参数无效")
	}
	if err := engine.validate(values.Database, values.Image); err != nil {
		return zero, err
	}
	if dep.PackageID == builtin.RedisPackageID {
		if !builtin.IsRedisPackage(rec) {
			return zero, errors.New("仅支持原始内置 Redis 包")
		}
		if err := s.checkRedisRegistry(ctx, values.Image); err != nil {
			return zero, err
		}
		if err := s.requireRedisPasswordBinding(ctx, dep.ID); err != nil {
			return zero, err
		}
		values.Database = instancebackup.RedisDatabase
	}
	if !path.IsAbs(values.DataDir) || path.Clean(values.DataDir) != values.DataDir || values.DataDir == "/" || strings.ContainsAny(values.DataDir, ":\r\n\x00") {
		return zero, errors.New("部署缺少有效的数据目录")
	}
	node, err := s.store.GetNode(ctx, dn.NodeID)
	if err != nil {
		return zero, fmt.Errorf("无法读取部署节点: %v", err)
	}
	root := node.SSH.DeployRoot
	if !path.IsAbs(root) || path.Clean(root) != root || root == "/" || dep.Name == "" || dep.Name == "." ||
		strings.ContainsAny(dep.Name, "/\\") || strings.ContainsAny(dn.ReleaseDir, "\r\n\x00") ||
		strings.Contains(dn.ReleaseDir, "..") || dn.ReleaseDir != path.Join(root, dep.Name) {
		return zero, errors.New("实际部署目录与 SSH 实例目录不一致")
	}
	conn, err := api.StoredSSHConnParams(node, s.masterKey)
	if err != nil {
		return zero, err
	}
	return instancebackup.Source{
		DeploymentID: dep.ID, Environment: dep.Environment, NodeID: node.ID, PackageID: dep.PackageID, Database: values.Database,
		ReleaseDir: dn.ReleaseDir, DataDir: values.DataDir, Identity: backupSourceIdentity(dn.ReleaseDir, values.DataDir, conn.HostKeyFP),
	}, nil
}

func (s *Server) singleBackupNode(ctx context.Context, dep store.DeploymentRecord) (store.DeploymentNode, error) {
	var zero store.DeploymentNode
	if dep.Runtime != "compose" {
		return zero, errors.New("仅支持内置包的 Compose 实例")
	}
	nodes, err := s.store.ListDeploymentNodes(ctx, dep.ID)
	if err != nil {
		return zero, err
	}
	if len(nodes) != 1 || dep.Replicas > 1 {
		return zero, errors.New("备份仅支持单节点部署")
	}
	dn := nodes[0]
	if dn.Status != store.DeploymentNodeStatusRunning {
		return zero, errors.New("请先启动实例")
	}
	var targets struct {
		Nodes []string `json:"nodes"`
		Group string   `json:"group"`
	}
	if json.Unmarshal([]byte(dep.Targets), &targets) != nil || targets.Group != "" || len(targets.Nodes) != 1 || targets.Nodes[0] != dn.NodeID {
		return zero, errors.New("部署目标与实际运行节点不一致")
	}
	return dn, nil
}

// Use a fixed-order encoding of nonsecret fields. Credential rotation
// should not change the identity of the database.
func backupSourceIdentity(dir, dataDir, hostKey string) string {
	return backupDigest(dir, dataDir, hostKey)
}

func backupDigest(fields ...string) string {
	identity, _ := json.Marshal(fields)
	return fmt.Sprintf("%x", sha256.Sum256(identity))
}
