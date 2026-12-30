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
	"os"
)

const postgresHeader = "PGDMP\x01\x0f\x00\x04\x08\x01"

// PostgreSQL 16 custom archives must contain data after the fixed header.
func checkPostgresHeader(f *os.File, size int64) error {
	var prefix [len(postgresHeader)]byte
	if _, err := f.ReadAt(prefix[:], 0); err != nil || string(prefix[:]) != postgresHeader || size <= int64(len(prefix)) {
		return errors.New("PostgreSQL 归档格式错误")
	}
	return nil
}
