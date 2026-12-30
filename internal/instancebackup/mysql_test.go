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
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/suaniao-tech/opsx/internal/mysqlarchive"
)

func TestMySQLTruncatedDump(t *testing.T) {
	var buffer bytes.Buffer
	m := mysqlarchive.Manifest{Database: "app", Charset: "utf8mb4", Collation: "utf8mb4_bin", Tables: []string{"items"}}
	err := mysqlarchive.Write(m, &buffer, func(w io.Writer) error {
		_, err := fmt.Fprint(w, "-- MySQL dump 10.13\nCREATE TABLE `items` (\n `id` int\n) ENGINE=InnoDB;\n-- Dumping data for table `items`\nINSERT INTO `items` VALUES ('", strings.Repeat("x", 1<<20), "');\n-- Dump completed\n")
		return err
	})
	require.NoError(t, err)
	good := buffer.String()
	require.NoError(t, CheckMySQLDump(strings.NewReader(good)))
	require.Error(t, CheckMySQLDumpFor(strings.NewReader(good), "other"))
	svc, sch := postgresService(t)
	svc.archiveKind = func(string) (string, error) { return KindMySQLSQL, nil }
	svc.checkDump = func(_ context.Context, s Source, r io.Reader) error { return CheckMySQLDumpFor(r, s.Database) }
	body := good
	svc.dump = func(_ context.Context, s Source, w io.Writer) error { _, err := io.WriteString(w, body); return err }
	first, err := svc.Run(t.Context(), sch.ID, time.Now())
	require.NoError(t, err)
	for _, bad := range []string{"", "-- MySQL dump\n", good[:len(good)-1], good[:strings.Index(good, "-- Dump completed")], good + "\n", strings.Replace(good, "xxx", "xyx", 1), strings.Replace(good, "items", "other", 1), "-- OPSX MYSQL 1 " + strings.Repeat("x", 10<<20)} {
		body = bad
		require.Error(t, CheckMySQLDump(strings.NewReader(body)))
		_, err = svc.Run(t.Context(), sch.ID, time.Now())
		require.Error(t, err)
	}
	files, err := os.ReadDir(svc.archiveRoot)
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.NoError(t, svc.Verify(t.Context(), first.ID))
}

func TestMySQLRestoreNewOnly(t *testing.T) {
	b := Backup{Kind: KindMySQLSQL, Database: "Sales_1"}
	for _, name := range []string{"", "sales_1", "sys", "mysql", "information_schema", "performance_schema", "_abc", "Copy", "a-b", strings.Repeat("a", 65)} {
		require.Error(t, ValidateRestoreTarget(b, name))
	}
	for _, name := range []string{"a", "copy_2", "postgres", strings.Repeat("a", 64)} {
		require.NoError(t, ValidateRestoreTarget(b, name))
	}
}
