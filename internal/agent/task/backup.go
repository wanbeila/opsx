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

package task

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/suaniao-tech/opsx/internal/fsutil"
)

type backupRun struct{}

// NewBackupRun returns the backup.run module. Args are dest, an optional
// builtin name, and the files to copy. The result carries the sha256 of
// the archive written at dest.
func NewBackupRun() Module { return backupRun{} }

func (backupRun) Name() string { return "backup.run" }

func (backupRun) DefaultTimeout() time.Duration { return 10 * time.Minute }

func (backupRun) Execute(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
	var a struct {
		Dest    string   `json:"dest"`
		Builtin string   `json:"builtin"`
		Paths   []string `json:"paths"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("backup.run: parse args: %w", err)
	}
	if a.Dest == "" {
		return nil, fmt.Errorf("backup.run: dest is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body := []byte(a.Builtin)
	for _, path := range a.Paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("backup.run: read %s: %w", path, err)
		}
		body = append(body, data...)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("这个实例没有可备份的内容")
	}
	if err := fsutil.WriteFileAtomic(a.Dest, body, 0o644); err != nil {
		return nil, fmt.Errorf("backup.run: %w", err)
	}
	if emit != nil {
		emit("backup.run wrote " + a.Dest)
	}
	sum := sha256.Sum256(body)
	return json.Marshal(struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}{Path: a.Dest, SHA256: hex.EncodeToString(sum[:])})
}
