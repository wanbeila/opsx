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
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestUpgradeDeploymentSSHNodeInheritsValuesAndRedactsAudit(t *testing.T) {
	st := openTestStore(t)
	mk := testMasterKey(t)
	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		MasterKey:   mk,
		Deployments: deployment.NewService(st, nil, nil, nil, nil, nil, nil),
	})
	sess := newSession(t, st)
	now := time.Now()

	// Create an SSH node via the API so credentials are sealed with mk.
	wCreate := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"hostname":        "app-host",
		"host":            "10.0.0.9",
		"port":            22,
		"user":            "ops",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        "ssh-secret-value",
		"deploy_root":     "/opt/apps",
	})
	require.Equal(t, http.StatusCreated, wCreate.Code, wCreate.Body.String())
	var created struct {
		Node struct {
			ID string `json:"id"`
		} `json:"node"`
	}
	require.NoError(t, json.Unmarshal(wCreate.Body.Bytes(), &created))
	nodeID := created.Node.ID
	require.NotEmpty(t, nodeID)

	// Seed v1 and v2 packages for the same app.
	seedPkg := func(id, ver, img string) {
		manifest := `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demo-web, version: "` + ver + `", revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
provides: [demo-web]
params:
  type: object
  properties:
    port:  { type: integer, default: 8080 }
    image: { type: string, default: "` + img + `" }
runtimes:
  compose:
    images:
      - ref: "{{ .Params.image }}"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
`
		tmpls, merr := json.Marshal(map[string]string{
			"templates/docker-compose.yml.tmpl": "services:\n  web:\n    image: {{ .Params.image }}\n    ports:\n      - \"{{ .Params.port }}:80\"\n",
		})
		require.NoError(t, merr)
		require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
			ID:        id,
			Name:      "demo-web",
			Version:   ver,
			Revision:  1,
			Manifest:  []byte(manifest),
			Lock:      []byte("artifacts: {}\n"),
			Templates: tmpls,
			Trust:     "signed",
			CreatedAt: now,
		}))
	}
	seedPkg("demo-web@1.0.0-1", "1.0.0", "nginx:1.25")
	seedPkg("demo-web@1.1.0-1", "1.1.0", "nginx:1.27")

	require.NoError(t, st.CreateDeployment(context.Background(), store.DeploymentRecord{
		ID:        "dep-ssh-upg",
		Name:      "demo-web",
		PackageID: "demo-web@1.0.0-1",
		Runtime:   "compose",
		Targets:   `{"nodes":["` + nodeID + `"]}`,
		Values:    `{"port":9090,"image":"nginx:1.25"}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID:   "dep-ssh-upg",
		NodeID:         nodeID,
		CurrentVersion: "1.0.0-1",
		Status:         store.DeploymentNodeStatusRunning,
		ReleaseDir:     "/opt/apps/demo-web",
		UpdatedAt:      now,
	}))

	// Stub SSH dial so the async SSH upgrade goroutine does not hit the network.
	origDial := sshDeployDialFn
	t.Cleanup(func() { sshDeployDialFn = origDial })
	sshDeployDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (sshDeployClient, string, error) {
		return nil, "", context.Canceled
	}

	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/deployments/dep-ssh-upg/upgrade", map[string]any{
		"package_id": "demo-web@1.1.0-1",
		"ssh_credentials": map[string]any{
			nodeID: map[string]any{
				"auth_type": "password",
				"password":  "one-shot-never-audit",
			},
		},
	})
	require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())

	var resp struct {
		Status string             `json:"status"`
		Tasks  []deployNodeResult `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Equal(t, "upgrading", resp.Status)
	require.Len(t, resp.Tasks, 1)
	require.Empty(t, resp.Tasks[0].Error)
	require.NotEmpty(t, resp.Tasks[0].TaskID)

	// Wait briefly for the background goroutine to settle before TempDir cleanup.
	require.Eventually(t, func() bool {
		tk, err := st.GetTask(context.Background(), resp.Tasks[0].TaskID)
		return err == nil && tk.Status == store.TaskStatusFailed
	}, 3*time.Second, 25*time.Millisecond)

	// Audit log must record deployment.upgrade without any SSH password.
	entries, err := audit.List(context.Background(), st, now.Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	var found bool
	for _, e := range entries {
		if e.Action == "deployment.upgrade" && e.TargetID == "dep-ssh-upg" {
			found = true
			require.NotContains(t, e.Params, "one-shot-never-audit")
			require.NotContains(t, e.Params, "ssh-secret-value")
			require.Contains(t, e.Params, "demo-web@1.1.0-1")
		}
	}
	require.True(t, found, "expected deployment.upgrade audit entry")
}

func TestNodePlatformNormalizesCaseAndArch(t *testing.T) {
	st := openTestStore(t)
	now := time.Now()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID:         "n-linux-upper",
		Hostname:   "ubuntu-vm",
		AccessMode: store.AccessModeSSH,
		Status:     store.StatusOnline,
		CreatedAt:  now,
	}))
	blob, err := proto.Marshal(&agentv1.Facts{Hostname: "ubuntu-vm", Os: "Linux", Arch: "x86_64"})
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), "n-linux-upper", blob, now)
	require.NoError(t, err)

	plat, fallback := nodePlatform(context.Background(), st, "n-linux-upper")
	require.False(t, fallback)
	require.Equal(t, "linux/amd64", plat)
}

func TestInPlaceRedeploySkipsPortFreeCheck(t *testing.T) {
	st := openTestStore(t)
	now := time.Now()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID:         "n-redeploy",
		Hostname:   "ubuntu-vm",
		AccessMode: store.AccessModeSSH,
		Status:     store.StatusOnline,
		CreatedAt:  now,
	}))
	// Fresh install: not an in-place redeploy.
	require.False(t, isInPlaceInstanceRedeploy(context.Background(), st, "n-redeploy", "my-nginx"))

	// Once running on that node: in-place redeploy skips port_free.
	require.NoError(t, st.CreateDeployment(context.Background(), store.DeploymentRecord{
		ID:        "dep-my-nginx",
		Name:      "my-nginx",
		PackageID: "my-nginx-1.0.0-1",
		Runtime:   "compose",
		Targets:   `{"nodes":["n-redeploy"]}`,
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID:   "dep-my-nginx",
		NodeID:         "n-redeploy",
		CurrentVersion: "1.0.0",
		Status:         store.DeploymentNodeStatusRunning,
		UpdatedAt:      now,
	}))
	require.True(t, isInPlaceInstanceRedeploy(context.Background(), st, "n-redeploy", "my-nginx"))
	// Different node still runs port_free.
	require.False(t, isInPlaceInstanceRedeploy(context.Background(), st, "other-node", "my-nginx"))

	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID:   "dep-my-nginx",
		NodeID:         "n-redeploy",
		CurrentVersion: "1.0.0",
		Status:         store.DeploymentNodeStatusDeploying,
		UpdatedAt:      now,
	}))
	require.False(t, isInPlaceInstanceRedeploy(context.Background(), st, "n-redeploy", "my-nginx"), "first-install deploying is not in-place")

	require.NoError(t, st.CreateTask(context.Background(), store.Task{
		ID: "task-nginx-ok", NodeID: "n-redeploy", Instance: "my-nginx",
		Status: store.TaskStatusSucceeded, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID:   "dep-my-nginx",
		NodeID:         "n-redeploy",
		CurrentVersion: "1.0.0",
		Status:         store.DeploymentNodeStatusFailed,
		UpdatedAt:      now,
	}))
	require.True(t, isInPlaceInstanceRedeploy(context.Background(), st, "n-redeploy", "my-nginx"), "failed node with a confirmed version stays in-place")
}
