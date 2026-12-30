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
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
)

var (
	// Allow a registry (including a port) and repository path before the
	// exact image name. Compose still needs to verify the live container.
	mysql8040Image = regexp.MustCompile(`^([A-Za-z0-9]+([.-]+[A-Za-z0-9]+)*(:[0-9]+)?/([a-z0-9]+([._-]+[a-z0-9]+)*/)*)?mysql:8\.0\.40$`)
	mysqlDatabase  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
)

func validateMySQLBackup(database, image string) error {
	if !mysqlDatabase.MatchString(database) {
		return errors.New("部署缺少有效的 MySQL 数据库名")
	}
	switch strings.ToLower(database) {
	case "mysql", "information_schema", "performance_schema", "sys":
		return errors.New("不能备份 MySQL 系统库")
	}
	if !mysql8040Image.MatchString(image) {
		return errors.New("仅支持 MySQL 8.0.40 镜像")
	}
	return nil
}

func (s *Server) dialMySQL(ctx context.Context, src instancebackup.Source) (*sshdeploy.Client, error) {
	dep, err := s.store.GetDeployment(ctx, src.DeploymentID)
	if err != nil {
		return nil, err
	}
	var values struct {
		Image, Database string
		DataDir         string `json:"data_dir"`
	}
	if dep.PackageID != builtin.MySQLPackageID || dep.PackageID != src.PackageID || json.Unmarshal([]byte(dep.Values), &values) != nil ||
		values.Database != src.Database || values.DataDir != src.DataDir || validateMySQLBackup(values.Database, values.Image) != nil {
		return nil, errors.New("MySQL 部署参数已变更")
	}
	client, err := s.dialBackup(ctx, src, "MySQL")
	if err != nil {
		return nil, err
	}
	return client.ForMySQL(values.Image), nil
}

func (s *Server) dumpBackup(ctx context.Context, src instancebackup.Source, out io.Writer) error {
	kind, err := backupArchiveKind(src.PackageID)
	if err != nil {
		return err
	}
	switch kind {
	case instancebackup.KindAppTar:
		return s.dumpApp(ctx, src, out)
	case instancebackup.KindRedisRDB:
		return s.dumpRedis(ctx, src, out)
	case instancebackup.KindPostgresCustom:
		return s.dumpPostgres(ctx, src, out)
	case instancebackup.KindMySQLSQL:
		client, err := s.dialMySQL(ctx, src)
		if err != nil {
			return err
		}
		defer client.Close()
		return client.DumpMySQL(ctx, src.ReleaseDir, src.DataDir, src.Database, out)
	default:
		return errors.New("不支持此备份格式")
	}
}

func (s *Server) checkBackupDump(ctx context.Context, src instancebackup.Source, in io.Reader) error {
	kind, err := backupArchiveKind(src.PackageID)
	if err != nil {
		return err
	}
	switch kind {
	case instancebackup.KindAppTar:
		return apparchive.Check(ctx, src.Database, in)
	case instancebackup.KindRedisRDB:
		return s.checkRedisDump(ctx, src, in)
	case instancebackup.KindPostgresCustom:
		return s.checkPostgresDump(ctx, src, in)
	case instancebackup.KindMySQLSQL:
		if err := ctx.Err(); err != nil {
			return err
		}
		return instancebackup.CheckMySQLDumpFor(in, src.Database)
	default:
		return errors.New("不支持此备份格式")
	}
}

func (s *Server) restoreBackup(ctx context.Context, src instancebackup.Source, target string, in io.Reader) error {
	kind, err := backupArchiveKind(src.PackageID)
	if err != nil {
		return err
	}
	switch kind {
	case instancebackup.KindPostgresCustom:
		return s.restorePostgres(ctx, src, target, in)
	case instancebackup.KindMySQLSQL:
		client, err := s.dialMySQL(ctx, src)
		if err != nil {
			return err
		}
		defer client.Close()
		return client.RestoreMySQL(ctx, src.ReleaseDir, src.DataDir, src.Database, target, in)
	default:
		return errors.New("不支持此备份格式")
	}
}
