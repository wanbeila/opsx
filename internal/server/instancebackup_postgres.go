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
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
)

var (
	postgres16Image  = regexp.MustCompile(`(^|/)postgres:16([.-][A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$`)
	postgresDatabase = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,62}$`)
)

// resolvePostgresBackupSource reads only the deployment ledger. The SSH
// operation must still check the live container and database before dumping.
func (s *Server) resolvePostgresBackupSource(ctx context.Context, id string) (instancebackup.Source, error) {
	var zero instancebackup.Source
	dep, err := s.store.GetDeployment(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return zero, errors.New("未找到原部署，仅支持平台托管的 PostgreSQL 实例")
	}
	if err != nil {
		return zero, err
	}
	if dep.PackageID != builtin.PostgresPackageID || dep.Runtime != "compose" {
		return zero, errors.New("仅支持内置 PostgreSQL 16 Compose 实例")
	}
	nodes, err := s.store.ListDeploymentNodes(ctx, id)
	if err != nil {
		return zero, err
	}
	if len(nodes) != 1 || dep.Replicas > 1 {
		return zero, errors.New("备份仅支持单节点部署")
	}
	dn := nodes[0]
	if dn.Status != store.DeploymentNodeStatusRunning {
		return zero, errors.New("请先启动 PostgreSQL 实例")
	}
	var targets struct {
		Nodes []string `json:"nodes"`
		Group string   `json:"group"`
	}
	if json.Unmarshal([]byte(dep.Targets), &targets) != nil || targets.Group != "" || len(targets.Nodes) != 1 || targets.Nodes[0] != dn.NodeID {
		return zero, errors.New("部署目标与实际运行节点不一致")
	}
	rec, err := s.store.GetPackage(ctx, dep.PackageID)
	if err != nil {
		return zero, fmt.Errorf("无法读取 PostgreSQL 包清单: %v", err)
	}
	if rec.Trust != builtin.TrustBuiltin || rec.SignerKeyID != builtin.TrustBuiltin {
		return zero, errors.New("仅支持受信任的内置 PostgreSQL 包")
	}
	pkg, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil || pkg.ID() != rec.ID || pkg.Metadata.Version != dn.CurrentVersion || rec.Version != dn.CurrentVersion {
		return zero, errors.New("PostgreSQL 版本与内置包不一致")
	}
	dump, errDump := pkgformat.HookBuiltin(pkg.Hooks, "backup")
	restore, errRestore := pkgformat.HookBuiltin(pkg.Hooks, "restore")
	if errDump != nil || errRestore != nil || dump != "postgres.dump" || restore != "postgres.restore" {
		return zero, errors.New("此版本未声明 PostgreSQL 备份和恢复能力")
	}
	var values struct {
		Database string `json:"database"`
		Image    string `json:"image"`
		DataDir  string `json:"data_dir"`
	}
	if json.Unmarshal([]byte(dep.Values), &values) != nil || !postgresDatabase.MatchString(values.Database) {
		return zero, errors.New("部署缺少有效的 PostgreSQL 数据库名")
	}
	if !path.IsAbs(values.DataDir) || path.Clean(values.DataDir) != values.DataDir || values.DataDir == "/" || strings.ContainsAny(values.DataDir, ":\r\n\x00") {
		return zero, errors.New("部署缺少有效的 PostgreSQL 数据目录")
	}
	if values.Image != "" && !postgres16Image.MatchString(values.Image) {
		return zero, errors.New("仅支持 PostgreSQL 16 镜像")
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
		ReleaseDir: dn.ReleaseDir, DataDir: values.DataDir, Identity: postgresIdentity(dn.ReleaseDir, values.DataDir, conn.HostKeyFP),
	}, nil
}

// Use a fixed-order encoding of nonsecret fields. Credential rotation
// should not change the identity of the database.
func postgresIdentity(dir, dataDir, hostKey string) string {
	identity, _ := json.Marshal([]string{dir, dataDir, hostKey})
	return fmt.Sprintf("%x", sha256.Sum256(identity))
}

func (s *Server) dialPostgres(ctx context.Context, src instancebackup.Source) (*sshdeploy.Client, error) {
	node, err := s.store.GetNode(ctx, src.NodeID)
	if err != nil {
		return nil, err
	}
	conn, err := api.StoredSSHConnParams(node, s.masterKey)
	if err != nil {
		return nil, err
	}
	if postgresIdentity(src.ReleaseDir, src.DataDir, conn.HostKeyFP) != src.Identity {
		return nil, errors.New("PostgreSQL 节点身份已变更")
	}
	client, observed, err := sshdeploy.Dial(ctx, conn)
	if err != nil {
		return nil, errors.New("无法建立 PostgreSQL 节点 SSH 连接，请检查节点、凭据和指纹")
	}
	if observed != conn.HostKeyFP || (conn.Jump != nil && client.JumpHostKeyFP() != conn.Jump.HostKeyFP) {
		_ = client.Close()
		return nil, errors.New("PostgreSQL 节点指纹已变更")
	}
	return client.ForPostgres(src.Database, src.DataDir), nil
}

func (s *Server) dumpPostgres(ctx context.Context, src instancebackup.Source, out io.Writer) error {
	client, err := s.dialPostgres(ctx, src)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.DumpPostgres(ctx, src.ReleaseDir, src.Database, out)
}

func (s *Server) checkPostgresDump(ctx context.Context, src instancebackup.Source, in io.Reader) error {
	client, err := s.dialPostgres(ctx, src)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.CheckPostgresDump(ctx, src.ReleaseDir, in)
}

func (s *Server) restorePostgres(ctx context.Context, src instancebackup.Source, target string, in io.Reader) error {
	client, err := s.dialPostgres(ctx, src)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.RestorePostgres(ctx, src.ReleaseDir, target, in)
}
