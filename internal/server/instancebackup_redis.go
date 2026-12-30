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
	"slices"
	"strings"

	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
)

var (
	redis74Image        = regexp.MustCompile(`^redis:7\.4(\.[0-9]+)?-alpine$`)
	redisRegistryPrefix = regexp.MustCompile(`^[A-Za-z0-9]+([.-][A-Za-z0-9]+)*(:[0-9]+)?/([a-z0-9]+([._-][a-z0-9]+)*/)*$`)
)

func validateRedisBackup(database, image string) error {
	if database != "" && database != instancebackup.RedisDatabase {
		return errors.New("Redis 仅支持备份全部逻辑库")
	}
	prefix, tag := splitRedisImage(image)
	if !redis74Image.MatchString(tag) || (prefix != "" && !redisRegistryPrefix.MatchString(prefix)) {
		return errors.New("仅支持 Redis 7.4 Alpine 镜像")
	}
	return nil
}

func splitRedisImage(image string) (prefix, tag string) {
	i := strings.LastIndexByte(image, '/') + 1
	return image[:i], image[i:]
}

// Use the same path boundary as the deployment registry matcher. The
// presence of a syntactically valid prefix alone does not establish trust.
func (s *Server) checkRedisRegistry(ctx context.Context, image string) error {
	prefix, _ := splitRedisImage(image)
	switch prefix {
	case "", "library/", "docker.io/", "docker.io/library/":
		return nil
	}
	registries, err := s.store.ListContainerRegistries(ctx)
	if err != nil {
		return err
	}
	for _, reg := range registries {
		p := strings.TrimSpace(reg.Prefix)
		if p == "" {
			p = strings.TrimSpace(reg.Server)
		}
		p = strings.TrimPrefix(strings.TrimPrefix(p, "https://"), "http://")
		p = strings.TrimRight(p, "/")
		if p != "" && strings.HasPrefix(prefix, p+"/") {
			return nil
		}
	}
	return errors.New("请使用官方 Redis 镜像或已配置的镜像源")
}

func (s *Server) redisBackupSource(ctx context.Context, id string) (instancebackup.Source, error) {
	dep, err := s.store.GetDeployment(ctx, id)
	if err != nil {
		return instancebackup.Source{}, err
	}
	if dep.PackageID != builtin.RedisPackageID {
		return instancebackup.Source{}, errors.New("仅支持内置 Redis 实例")
	}
	return s.managedBackupSource(ctx, dep)
}

// List only names. Older SSH deployments without a managed password have
// no usable binding and must not be offered as backup sources.
func (s *Server) requireRedisPasswordBinding(ctx context.Context, id string) error {
	name := "dep:" + id + ":password"
	names, err := s.store.ListSecretNames(ctx, name)
	if err != nil {
		return err
	}
	if !slices.Contains(names, name) {
		return errors.New("部署缺少 Redis 托管密码")
	}
	return nil
}

// Decrypt only for the current operation, never while listing or scheduling.
func (s *Server) redisBackupPassword(ctx context.Context, id string) (string, error) {
	value, err := sitesecret.NewService(s.store, s.masterKey).Get(ctx, sitesecret.Scope{DeploymentID: id, Param: "password"})
	password, ok := value.(string)
	if err != nil || !ok || password == "" || password == "***" || password == "******" {
		return "", errors.New("无法获取有效的 Redis 托管密码")
	}
	return password, nil
}

// Bind the operation to one freshly validated deployment record. Credentials
// are resolved only after the live source matches the authorized source.
func (s *Server) dialRedis(ctx context.Context, src instancebackup.Source) (*sshdeploy.Client, sshdeploy.RedisSource, error) {
	var zero sshdeploy.RedisSource
	dep, err := s.store.GetDeployment(ctx, src.DeploymentID)
	if err != nil {
		return nil, zero, err
	}
	if dep.PackageID != builtin.RedisPackageID {
		return nil, zero, errors.New("Redis 来源已变更")
	}
	live, err := s.managedBackupSource(ctx, dep)
	if err != nil {
		return nil, zero, err
	}
	var values struct{ Image string }
	if live != src || json.Unmarshal([]byte(dep.Values), &values) != nil {
		return nil, zero, errors.New("Redis 来源已变更")
	}
	password, err := s.redisBackupPassword(ctx, src.DeploymentID)
	if err != nil {
		return nil, zero, err
	}
	client, err := s.dialBackup(ctx, src, "Redis")
	if err != nil {
		return nil, zero, err
	}
	return client, sshdeploy.RedisSource{Dir: src.ReleaseDir, DataDir: src.DataDir, Image: values.Image, Password: password}, nil
}

func (s *Server) dumpRedis(ctx context.Context, src instancebackup.Source, out io.Writer) error {
	client, live, err := s.dialRedis(ctx, src)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.DumpRedis(ctx, live, out)
}

func (s *Server) checkRedisDump(ctx context.Context, src instancebackup.Source, in io.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if src.PackageID != builtin.RedisPackageID || src.Database != instancebackup.RedisDatabase {
		return errors.New("Redis 归档来源无效")
	}
	if err := instancebackup.CheckRedisRDBContext(ctx, in); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("Redis RDB 归档校验失败")
	}
	return nil
}

func (s *Server) restoreRedis(ctx context.Context, src instancebackup.Source, b instancebackup.Backup, target string, in io.Reader) error {
	if b.Kind != instancebackup.KindRedisRDB || b.PackageID != builtin.RedisPackageID || b.Database != instancebackup.RedisDatabase {
		return errors.New("Redis 归档来源无效")
	}
	client, live, err := s.dialRedis(ctx, src)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.RestoreRedis(ctx, live, sshdeploy.RedisRestore{
		Target: target, BackupID: b.ID, SHA256: b.SHA256, SizeBytes: b.SizeBytes,
	}, in)
}
