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
)

// defaultDriftMaxBytes is the default and upper bound for the per-file
// content returned with a mismatch (256KB); larger content is truncated
// and flagged. defaultDriftMaxTotal caps the sum of those bodies so a
// node's step result stays under the 4 MiB wire limit.
const (
	defaultDriftMaxBytes = 262144
	defaultDriftMaxTotal = 2 << 20
)

type driftCheck struct{}

// NewDriftCheck returns the drift.check module, a strictly read-only
// comparison of managed files against expected sha256 hashes. Args:
// {"files":[{"path","sha256"}],"max_bytes"(default and cap 262144)}.
// Each file is read and hashed; a mismatch (including a missing file,
// reported with empty actual/content) yields
// {"path","expected","actual","content","truncated"} where content is
// capped at max_bytes. Read errors other than a missing file fail the
// whole step (fail closed). Result: {"mismatches":[...],"checked":N}.
// Progress lines carry only the path and the match/mismatch outcome,
// never file content. Paths are restricted to the writable prefixes by
// Registry.CheckPolicy even though the module only reads. The module
// never writes anything and runs on every platform.
func NewDriftCheck() Module { return driftCheck{} }

func (driftCheck) Name() string { return "drift.check" }

func (driftCheck) DefaultTimeout() time.Duration { return 2 * time.Minute }

func (driftCheck) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a struct {
		Files []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
		MaxBytes int `json:"max_bytes"`
		MaxTotal int `json:"max_total"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("drift.check: parse args: %w", err)
	}
	if len(a.Files) == 0 {
		return nil, fmt.Errorf("drift.check: files is required")
	}
	if a.MaxBytes <= 0 || a.MaxBytes > defaultDriftMaxBytes {
		a.MaxBytes = defaultDriftMaxBytes
	}
	if a.MaxTotal <= 0 || a.MaxTotal > defaultDriftMaxTotal {
		a.MaxTotal = defaultDriftMaxTotal
	}
	mismatches := make([]driftMismatch, 0)
	used := 0
	for _, f := range a.Files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f.Path == "" || f.SHA256 == "" {
			return nil, fmt.Errorf("drift.check: each file requires path and sha256")
		}
		data, err := os.ReadFile(f.Path)
		if err != nil {
			if os.IsNotExist(err) {
				mismatches = append(mismatches, driftMismatch{Path: f.Path, Expected: f.SHA256})
				if emit != nil {
					emit("checked " + f.Path + ": mismatch")
				}
				continue
			}
			return nil, fmt.Errorf("drift.check: read %s: %w", f.Path, err)
		}
		sum := sha256.Sum256(data)
		actual := hex.EncodeToString(sum[:])
		if actual == f.SHA256 {
			if emit != nil {
				emit("checked " + f.Path + ": match")
			}
			continue
		}
		content := string(data)
		truncated := false
		if len(content) > a.MaxBytes {
			content = content[:a.MaxBytes]
			truncated = true
		}
		if used+len(content) > a.MaxTotal {
			content = ""
			truncated = true
		} else {
			used += len(content)
		}
		mismatches = append(mismatches, driftMismatch{
			Path:      f.Path,
			Expected:  f.SHA256,
			Actual:    actual,
			Content:   content,
			Truncated: truncated,
		})
		if emit != nil {
			emit("checked " + f.Path + ": mismatch")
		}
	}
	return json.Marshal(struct {
		Mismatches []driftMismatch `json:"mismatches"`
		Checked    int             `json:"checked"`
	}{Mismatches: mismatches, Checked: len(a.Files)})
}

// driftMismatch describes one file whose on-disk hash differs from the
// expected hash. A missing file carries empty Actual/Content.
type driftMismatch struct {
	Path      string `json:"path"`
	Expected  string `json:"expected"`
	Actual    string `json:"actual"`
	Content   string `json:"content"`
	Truncated bool   `json:"truncated"`
}
