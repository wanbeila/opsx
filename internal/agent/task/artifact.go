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
	"encoding/json"
	"fmt"
	"time"
)

// Downloader fetches the artifact addressed by sha (a hex sha256) with
// the declared size in bytes and places it at dest. The implementation
// lives in the agent package so that task does not import agent.
type Downloader interface {
	Fetch(ctx context.Context, sha string, size int64, dest string) error
}

type artifactFetch struct{ dl Downloader }

// NewArtifactFetch returns the artifact.fetch module. Args:
// {"sha256","size","dest"}; size must be positive. The artifact is
// fetched via dl (which verifies the content against sha256) and
// written to dest. Result: {"sha256","dest","size"}. The destination is
// restricted by Registry.CheckPolicy.
func NewArtifactFetch(dl Downloader) Module { return artifactFetch{dl: dl} }

func (artifactFetch) Name() string { return "artifact.fetch" }

func (artifactFetch) DefaultTimeout() time.Duration { return 30 * time.Minute }

func (m artifactFetch) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
		Dest   string `json:"dest"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("artifact.fetch: parse args: %w", err)
	}
	if a.SHA256 == "" || a.Dest == "" {
		return nil, fmt.Errorf("artifact.fetch: sha256 and dest are required")
	}
	if a.Size <= 0 {
		return nil, fmt.Errorf("artifact.fetch: size must be positive")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := m.dl.Fetch(ctx, a.SHA256, a.Size, a.Dest); err != nil {
		return nil, fmt.Errorf("artifact.fetch: %w", err)
	}
	if emit != nil {
		emit(fmt.Sprintf("fetched %s (%d bytes) to %s", a.SHA256, a.Size, a.Dest))
	}
	return json.Marshal(struct {
		SHA256 string `json:"sha256"`
		Dest   string `json:"dest"`
		Size   int64  `json:"size"`
	}{SHA256: a.SHA256, Dest: a.Dest, Size: a.Size})
}
