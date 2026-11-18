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

package external

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSQLScriptPostgres(t *testing.T) {
	got, err := SQLScript("postgres", []string{"agora", "system-server"})
	require.NoError(t, err)
	want := `-- opsx 建库清单（PostgreSQL）
-- 由客户 DBA 使用管理员账号执行；平台不接触外部数据库管理员账号（D-26）。
-- 执行前请将 :password 占位符替换为交付给使用方的账号口令。
-- 每个消费方生成一个独立库与账号：<consumer> / <consumer>_app。

CREATE DATABASE "agora";
CREATE USER "agora_app" WITH PASSWORD ':password';
GRANT ALL PRIVILEGES ON DATABASE "agora" TO "agora_app";

CREATE DATABASE "system-server";
CREATE USER "system-server_app" WITH PASSWORD ':password';
GRANT ALL PRIVILEGES ON DATABASE "system-server" TO "system-server_app";
`
	require.Equal(t, want, got)
}

func TestSQLScriptMySQL(t *testing.T) {
	got, err := SQLScript("mysql", []string{"agora"})
	require.NoError(t, err)
	want := "-- opsx 建库清单（MySQL）\n" +
		"-- 由客户 DBA 使用管理员账号执行；平台不接触外部数据库管理员账号（D-26）。\n" +
		"-- 执行前请将 :password 占位符替换为交付给使用方的账号口令。\n" +
		"-- 每个消费方生成一个独立库与账号：<consumer> / <consumer>_app。\n" +
		"\n" +
		"CREATE DATABASE `agora` CHARACTER SET utf8mb4;\n" +
		"CREATE USER 'agora_app'@'%' IDENTIFIED BY ':password';\n" +
		"GRANT ALL PRIVILEGES ON `agora`.* TO 'agora_app'@'%';\n" +
		"FLUSH PRIVILEGES;\n"
	require.Equal(t, want, got)
}

func TestSQLScriptUnsupported(t *testing.T) {
	for _, provides := range []string{"redis", "mongodb", ""} {
		_, err := SQLScript(provides, []string{"agora"})
		require.Error(t, err, "provides %q must be rejected", provides)
	}
}

func TestSQLScriptInvalidConsumers(t *testing.T) {
	_, err := SQLScript("postgres", nil)
	require.Error(t, err, "empty consumer list must be rejected")

	for _, name := range []string{`bad"; DROP DATABASE agora; --`, "bad`name", "bad name", "-leading", ""} {
		_, err := SQLScript("postgres", []string{name})
		require.Error(t, err, "consumer %q must be rejected", name)
	}

	_, err = SQLScript("mysql", []string{"agora", "agora"})
	require.Error(t, err, "duplicate consumers must be rejected")
}
