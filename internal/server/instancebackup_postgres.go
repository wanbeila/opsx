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
	"errors"
	"io"
	"regexp"

	"github.com/suaniao-tech/opsx/internal/api"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
)

var (
	postgres16Image  = regexp.MustCompile(`(^|/)postgres:16([.-][A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$`)
	postgresDatabase = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,62}$`)
)

func validatePostgresBackup(database, image string) error {
	if !postgresDatabase.MatchString(database) {
		return errors.New("部署缺少有效的 PostgreSQL 数据库名")
	}
	if image != "" && !postgres16Image.MatchString(image) {
		return errors.New("仅支持 PostgreSQL 16 镜像")
	}
	return nil
}

// Keep the production service PostgreSQL-only until both MySQL export
// and restore are connected.
func (s *Server) resolvePostgresBackupSource(ctx context.Context, id string) (instancebackup.Source, error) {
	src, err := s.resolveBackupSource(ctx, id)
	if err == nil && src.PackageID != builtin.PostgresPackageID {
		return instancebackup.Source{}, errors.New("仅支持内置 PostgreSQL 16 Compose 实例")
	}
	return src, err
}

func (s *Server) dialPostgres(ctx context.Context, src instancebackup.Source) (*sshdeploy.Client, error) {
	client, err := s.dialBackup(ctx, src, "PostgreSQL")
	if err != nil {
		return nil, err
	}
	return client.ForPostgres(src.Database, src.DataDir), nil
}

func (s *Server) dialBackup(ctx context.Context, src instancebackup.Source, engine string) (*sshdeploy.Client, error) {
	node, err := s.store.GetNode(ctx, src.NodeID)
	if err != nil {
		return nil, err
	}
	conn, err := api.StoredSSHConnParams(node, s.masterKey)
	if err != nil {
		return nil, err
	}
	if backupSourceIdentity(src.ReleaseDir, src.DataDir, conn.HostKeyFP) != src.Identity {
		return nil, errors.New(engine + " 节点身份已变更")
	}
	client, observed, err := sshdeploy.Dial(ctx, conn)
	if err != nil {
		return nil, errors.New("无法建立 " + engine + " 节点 SSH 连接，请检查节点、凭据和指纹")
	}
	if observed != conn.HostKeyFP || (conn.Jump != nil && client.JumpHostKeyFP() != conn.Jump.HostKeyFP) {
		_ = client.Close()
		return nil, errors.New(engine + " 节点指纹已变更")
	}
	return client, nil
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
