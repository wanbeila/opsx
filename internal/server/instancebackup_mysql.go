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
	"errors"
	"regexp"
	"strings"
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
