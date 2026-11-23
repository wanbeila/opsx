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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// errPathNotWritable is the Execute error when the cleaned destination
// is not under a writable prefix, including when the prefix list is empty.
const errPathNotWritable = "路径不在允许写入的目录内"

// DistributeArgs is the JSON payload of a file.distribute step.
type DistributeArgs struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Content []byte `json:"content"`
}

type distributeModule struct {
	writable []string
}

// NewFileDistribute returns the file.distribute module. writable is the
// agent-local policy's paths.writable list. The destination is cleaned
// before that list is consulted, and a sha256 mismatch deletes the
// temporary file without creating the destination.
func NewFileDistribute(writable []string) Module {
	cleaned := make([]string, 0, len(writable))
	for _, p := range writable {
		if strings.TrimSpace(p) == "" {
			continue
		}
		cleaned = append(cleaned, filepath.Clean(p))
	}
	return &distributeModule{writable: cleaned}
}

func (m *distributeModule) Name() string { return "file.distribute" }

func (m *distributeModule) DefaultTimeout() time.Duration { return time.Minute }

func (m *distributeModule) Execute(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
	var a DistributeArgs
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("file.distribute: parse args: %w", err)
	}
	clean := filepath.Clean(a.Path)
	if !m.allows(clean) {
		return nil, errors.New(errPathNotWritable)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("file.distribute: mkdir: %w", err)
	}
	f, err := os.CreateTemp(dir, ".opsx-distribute-*")
	if err != nil {
		return nil, fmt.Errorf("file.distribute: create temp: %w", err)
	}
	tmpName := f.Name()
	committed := false
	defer func() {
		if !committed {
			os.Remove(tmpName)
		}
	}()
	if _, err := f.Write(a.Content); err != nil {
		f.Close()
		return nil, fmt.Errorf("file.distribute: write temp: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("file.distribute: close temp: %w", err)
	}
	sum := sha256.Sum256(a.Content)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, strings.TrimSpace(a.SHA256)) {
		return nil, errors.New("校验值不一致")
	}
	if err := os.Rename(tmpName, clean); err != nil {
		return nil, fmt.Errorf("file.distribute: rename: %w", err)
	}
	committed = true
	if emit != nil {
		emit(fmt.Sprintf("distributed %s (%d bytes)", clean, len(a.Content)))
	}
	return json.Marshal(struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}{Path: clean, SHA256: got})
}

// allows reports whether clean, which must already be filepath.Clean'd,
// lies under a writable prefix.
func (m *distributeModule) allows(clean string) bool {
	for _, prefix := range m.writable {
		if withinPrefix(clean, prefix) {
			return true
		}
	}
	return false
}
