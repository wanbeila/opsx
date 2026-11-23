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

package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func TestDistributeAuditsPathAndHash(t *testing.T) {
	st := openTestStore(t)
	svc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: svc})
	sess := newSession(t, st)
	createTestNode(t, st, testAPINode("node-1", store.StatusOffline, "prod"))

	const marker = "CONTENT-MARKER-not-for-audit"
	content := []byte("hello " + marker)
	encoded := base64.StdEncoding.EncodeToString(content)
	path := "/opt/opsx/app/config.txt"
	sum := sha256.Sum256(content)
	hash := hex.EncodeToString(sum[:])

	w := postTask(t, h, sess, "/api/v1/files", map[string]any{
		"node_id": "node-1",
		"path":    path,
		"sha256":  hash,
		"content": content,
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	ctx := context.Background()
	entries, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)

	var hit *audit.StoredEntry
	for i := range entries {
		require.NotContains(t, entries[i].Params, marker)
		require.NotContains(t, entries[i].Params, encoded)
		if entries[i].Action == "file.distribute" {
			hit = &entries[i]
		}
	}
	require.NotNil(t, hit, "missing file.distribute audit, got %+v", entries)
	require.Equal(t, "success", hit.Result)
	require.Contains(t, hit.Params, path)
	require.Contains(t, hit.Params, hash)

	tasks, err := st.ListTasks(ctx, "node-1", "")
	require.NoError(t, err)
	require.Len(t, tasks, 1)
	var steps []*agentv1.Step
	require.NoError(t, json.Unmarshal(tasks[0].Spec, &steps))
	require.Len(t, steps, 1)
	require.Equal(t, "file.distribute", steps[0].GetModule())
	require.Contains(t, string(steps[0].GetArgs()), path)
	require.Contains(t, string(steps[0].GetArgs()), hash)
	require.Contains(t, string(steps[0].GetArgs()), encoded)
}
