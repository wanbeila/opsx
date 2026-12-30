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
	"errors"
	"io"

	"github.com/suaniao-tech/opsx/internal/mysqlarchive"
)

// CheckMySQLDump verifies the archive's bytes and object inventory, not
// whether it has been successfully imported in a restore drill.
func CheckMySQLDump(in io.Reader) error { return mysqlarchive.Check(in, "") }

// CheckMySQLDumpFor also requires the source recorded in the backup ledger.
func CheckMySQLDumpFor(in io.Reader, database string) error {
	if !mysqlarchive.ValidDatabase(database) {
		return errors.New("MySQL 归档来源无效")
	}
	return mysqlarchive.Check(in, database)
}
