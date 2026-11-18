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
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/store"
)

// TestDeploymentBindValidation asserts the bind target existence contract:
// create and upgrade reject bindings whose target names neither a
// registered external service nor an existing deployment instance (400),
// and accept bindings that do. The bind section round-trips as a parsed
// JSON object in deployment views.
func TestDeploymentBindValidation(t *testing.T) {
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	v1 := putDeploymentTestPackage(t, st, arts, "testapp", "1.0.0", "true")
	v2 := putDeploymentTestPackage(t, st, arts, "testapp", "2.0.0", "true")
	client := &deploymentAgentClient{baselineAgentClient: &baselineAgentClient{}}
	h, _, _, _, _ := newSecretsTestRouter(t, st, baselineSessions{"node-1": {client: client}})
	sess := newSession(t, st)

	createTestNode(t, st, testAPINode("node-1", store.StatusOnline, "prod"))
	saveNodeFacts(t, st, "node-1", "linux", "amd64")

	// Unknown bind target: 400.
	body := deploymentCreateBody("consumer", v1, map[string]any{"nodes": []string{"node-1"}})
	body["bind"] = map[string]any{"db": "no-such-target"}
	w := postTask(t, h, sess, "/api/v1/deployments", body)
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "no-such-target")

	// Malformed bind sections: 400 (non-object, non-string target, empty
	// target).
	for _, bind := range []any{
		"not-an-object",
		map[string]any{"db": 123},
		map[string]any{"db": ""},
		[]string{"db"},
	} {
		body = deploymentCreateBody("consumer", v1, map[string]any{"nodes": []string{"node-1"}})
		body["bind"] = bind
		w = postTask(t, h, sess, "/api/v1/deployments", body)
		require.Equal(t, http.StatusBadRequest, w.Code, "bind %v → %s", bind, w.Body.String())
	}

	// Register an external service (reachable TCP stub) as a bind target.
	host, port := apiTCPListener(t)
	w = postTask(t, h, sess, "/api/v1/external-services", map[string]any{
		"manifest": externalManifestYAML("customer-db", host, port),
		"secrets":  map[string]string{"password": "s3cret-pw"},
	})
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())

	// Bind to the external service: 201, bind round-trips as an object.
	body = deploymentCreateBody("consumer", v1, map[string]any{"nodes": []string{"node-1"}})
	body["bind"] = map[string]any{"db": "customer-db"}
	w = postTask(t, h, sess, "/api/v1/deployments", body)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	created := decodeDeploymentView(t, w)
	var bind map[string]string
	require.NoError(t, json.Unmarshal(created.Bind, &bind))
	require.Equal(t, map[string]string{"db": "customer-db"}, bind)

	// Bind to another deployment by name: 201.
	w = postTask(t, h, sess, "/api/v1/deployments",
		deploymentCreateBody("provider", v1, map[string]any{"nodes": []string{"node-1"}}))
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	body = deploymentCreateBody("consumer2", v1, map[string]any{"nodes": []string{"node-1"}})
	body["bind"] = map[string]any{"db": "provider"}
	w = postTask(t, h, sess, "/api/v1/deployments", body)
	require.Equal(t, http.StatusCreated, w.Code, "body: %s", w.Body.String())
	depID2 := decodeDeploymentView(t, w).ID

	// List renders bind as a parsed object (default {} when absent).
	w = getTask(t, h, sess, "/api/v1/deployments")
	require.Equal(t, http.StatusOK, w.Code)
	var list struct {
		Deployments []deploymentView `json:"deployments"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	for _, d := range list.Deployments {
		var section map[string]any
		require.NoError(t, json.Unmarshal(d.Bind, &section), "bind must be a parsed object")
		if d.Name == "provider" {
			require.Empty(t, section)
		}
	}

	// Upgrade with a valid bind: 202 (deploy first so the upgrade has a
	// running release to switch from).
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID2+"/deploy", nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	waitDeploymentNode(t, h, sess, depID2, "node-1", store.DeploymentNodeStatusRunning, "1.0.0")
	w = postTask(t, h, sess, "/api/v1/deployments/"+depID2+"/upgrade", map[string]any{"package_id": v2})
	require.Equal(t, http.StatusAccepted, w.Code, "body: %s", w.Body.String())
	waitDeploymentNode(t, h, sess, depID2, "node-1", store.DeploymentNodeStatusRunning, "2.0.0")

	// Delete the external target, then upgrade the instance bound to it:
	// the stored bind no longer resolves → synchronous 400.
	w = deleteWithCSRF(t, h, sess, "/api/v1/external-services/customer-db")
	require.Equal(t, http.StatusNoContent, w.Code)
	w = postTask(t, h, sess, "/api/v1/deployments/"+created.ID+"/upgrade", map[string]any{"package_id": v2})
	require.Equal(t, http.StatusBadRequest, w.Code, "body: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "customer-db")
}
