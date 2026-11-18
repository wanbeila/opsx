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
	"fmt"
	"regexp"
	"strings"
)

// consumerName matches consumer names that are safe to embed in quoted SQL
// identifiers: an alphanumeric start followed by letters, digits,
// underscores or dashes (deployment names such as "system-server"). The
// restricted charset keeps quotes, backticks and statement separators out
// of the generated script.
var consumerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// SQLScript generates the database provisioning script for an external
// service (spec 03 section 9.3, decision D-26): one database and one
// account per consumer, with the grants the platform needs. The script is
// executed by the customer DBA with an administrator account — the
// platform never touches administrator credentials. The :password
// placeholder must be replaced with the password handed to the delivery
// engineer before execution. Only postgres and mysql are supported; any
// other provides is rejected.
func SQLScript(provides string, consumers []string) (string, error) {
	var dialect string
	switch provides {
	case "postgres":
		dialect = "PostgreSQL"
	case "mysql":
		dialect = "MySQL"
	default:
		return "", fmt.Errorf("external: sql script: unsupported provides %q (want postgres or mysql)", provides)
	}
	if len(consumers) == 0 {
		return "", fmt.Errorf("external: sql script: no consumers")
	}
	seen := make(map[string]bool, len(consumers))
	for _, c := range consumers {
		if !consumerName.MatchString(c) {
			return "", fmt.Errorf("external: sql script: invalid consumer name %q", c)
		}
		if seen[c] {
			return "", fmt.Errorf("external: sql script: duplicate consumer %q", c)
		}
		seen[c] = true
	}

	var b strings.Builder
	b.WriteString("-- opsx 建库清单（" + dialect + "）\n")
	b.WriteString("-- 由客户 DBA 使用管理员账号执行；平台不接触外部数据库管理员账号（D-26）。\n")
	b.WriteString("-- 执行前请将 :password 占位符替换为交付给使用方的账号口令。\n")
	b.WriteString("-- 每个消费方生成一个独立库与账号：<consumer> / <consumer>_app。\n")
	for _, c := range consumers {
		b.WriteString("\n")
		switch provides {
		case "postgres":
			fmt.Fprintf(&b, "CREATE DATABASE %q;\n", c)
			fmt.Fprintf(&b, "CREATE USER %q WITH PASSWORD ':password';\n", c+"_app")
			fmt.Fprintf(&b, "GRANT ALL PRIVILEGES ON DATABASE %q TO %q;\n", c, c+"_app")
		case "mysql":
			fmt.Fprintf(&b, "CREATE DATABASE `%s` CHARACTER SET utf8mb4;\n", c)
			fmt.Fprintf(&b, "CREATE USER '%s_app'@'%%' IDENTIFIED BY ':password';\n", c)
			fmt.Fprintf(&b, "GRANT ALL PRIVILEGES ON `%s`.* TO '%s_app'@'%%';\n", c, c)
			b.WriteString("FLUSH PRIVILEGES;\n")
		}
	}
	return b.String(), nil
}
