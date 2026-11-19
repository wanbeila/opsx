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

package deployment

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// maskConsumerManifest is a scope:instance systemd package with one normal
// param (greeting) and one write-only instance secret (api_token), both
// rendered into a config file.
const maskConsumerManifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: webapp, version: 1.0.0, revision: 1 }
platforms: [linux/amd64]
scope: instance
params:
  type: object
  properties:
    greeting: { type: string, default: hello }
    api_token:
      type: string
      secret: true
runtimes:
  systemd:
    files:
      - template: templates/app.conf.tmpl
        dest: shared/app.conf
    unit:
      exec: /bin/true
`

var maskConsumerTemplates = map[string]string{
	"templates/app.conf.tmpl": "greeting={{ .Params.greeting }}\ntoken={{ .Params.api_token }}\n",
}

// newMaskFixture stores the mask consumer package and a deployment carrying
// a secret user value plus a normal value, returning the service, store and
// deployment/package ids.
func newMaskFixture(t *testing.T) (*Service, *store.Store, string, string) {
	t.Helper()
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	saveFactsIP(t, st, "n1", "10.0.0.9")
	pkgID := putManifestPackage(t, st, maskConsumerManifest, maskConsumerTemplates)
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-web", Name: "web", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`,
		Values:  `{"greeting":"howdy","api_token":"super-secret-token"}`,
	}))
	return svc, st, "dep-web", pkgID
}

func TestPreviewMasksSecrets(t *testing.T) {
	svc, _, depID, pkgID := newMaskFixture(t)
	ctx := context.Background()

	plan, err := svc.Preview(ctx, depID, pkgID)
	require.NoError(t, err)

	// The rendered file masks the secret but keeps the normal value.
	var conf string
	for _, f := range plan.Files {
		require.NotContains(t, f.Content, "super-secret-token", "file %s leaks the secret", f.Path)
		if f.Path == "/opt/opsx/apps/web/shared/app.conf" {
			conf = f.Content
		}
	}
	require.Equal(t, "greeting=howdy\ntoken=******\n", conf)

	// The file.write step args are masked too and stay valid JSON.
	for _, s := range plan.Steps {
		require.True(t, json.Valid(s.Args), "step %s args must be JSON", s.ID)
		require.NotContains(t, string(s.Args), "super-secret-token", "step %s leaks the secret", s.ID)
		if s.Module == "file.write" {
			var args map[string]any
			require.NoError(t, json.Unmarshal(s.Args, &args))
			if args["path"] == "/opt/opsx/apps/web/shared/app.conf" {
				require.Equal(t, "greeting=howdy\ntoken=******\n", args["content"])
			}
		}
	}
}

func TestSecretNeverInAPI(t *testing.T) {
	svc, _, depID, _ := newMaskFixture(t)
	ctx := context.Background()

	// Get masks the secret key but preserves the normal value.
	rec, err := svc.Get(ctx, depID)
	require.NoError(t, err)
	require.NotContains(t, rec.Values, "super-secret-token")
	var values map[string]any
	require.NoError(t, json.Unmarshal([]byte(rec.Values), &values))
	require.Equal(t, "******", values["api_token"])
	require.Equal(t, "howdy", values["greeting"])

	// List masks every deployment's secret keys.
	list, err := svc.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NotContains(t, list[0].Values, "super-secret-token")
	require.NoError(t, json.Unmarshal([]byte(list[0].Values), &values))
	require.Equal(t, "******", values["api_token"])
	require.Equal(t, "howdy", values["greeting"])

	// The stored record keeps the real value for rendering (write-only is
	// an output concern); only the API/service output is masked.
	raw, err := svc.store.GetDeployment(ctx, depID)
	require.NoError(t, err)
	require.Contains(t, raw.Values, "super-secret-token")
}

func TestMaskKnownSecretsCoversNestedValues(t *testing.T) {
	svc, st, _, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	manifest := strings.Replace(maskConsumerManifest, `api_token:
      type: string
      secret: true`, `api_token:
      type: object
      secret: true`, 1)
	pkgID := putManifestPackage(t, st, manifest, maskConsumerTemplates)
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-web", Name: "web", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`,
		Values:  `{"api_token":{"pem":"nested-secret-pem","key":"nested-secret-key"}}`,
	}))

	got, err := svc.MaskKnownSecrets(ctx, "dep-web", "pem=nested-secret-pem\nkey=nested-secret-key\n")
	require.NoError(t, err)
	require.NotContains(t, got, "nested-secret-pem")
	require.NotContains(t, got, "nested-secret-key")
	require.Contains(t, got, "******")
}

func TestMaskKnownSecretsIncludesGenerated(t *testing.T) {
	svc, st, secrets, _, _ := newResolveFixture(t)
	ctx := context.Background()
	createNode(t, st, "n1", "g1")
	manifest := strings.Replace(maskConsumerManifest, `api_token:
      type: string
      secret: true`, `api_token:
      type: string
      secret: true
      generate: random32`, 1)
	pkgID := putManifestPackage(t, svc.store, manifest, maskConsumerTemplates)
	require.NoError(t, svc.Create(ctx, store.DeploymentRecord{
		ID: "dep-gen", Name: "web", PackageID: pkgID, Runtime: "systemd",
		Targets: `{"nodes":["n1"]}`,
		Values:  `{}`,
	}))
	spec := pkgformat.ParamSpec{Name: "api_token", Secret: true, Generate: "random32"}
	value, err := secrets.Ensure(ctx, sitesecret.Scope{DeploymentID: "dep-gen", Param: "api_token"}, spec)
	require.NoError(t, err)
	plain, ok := value.(string)
	require.True(t, ok)
	require.NotEmpty(t, plain)

	got, err := svc.MaskKnownSecrets(ctx, "dep-gen", "password="+plain)
	require.NoError(t, err)
	require.NotContains(t, got, plain)
	require.Contains(t, got, "******")
}

func TestMaskKnownSecretsFailClosed(t *testing.T) {
	svc, _, _, _ := newMaskFixture(t)
	got, err := svc.MaskKnownSecrets(context.Background(), "missing-dep", "super-secret-token")
	require.Error(t, err)
	require.NotContains(t, got, "super-secret-token")
}

func TestMaskStepArgs(t *testing.T) {
	secrets := []string{"pw", ""}
	args := json.RawMessage(`{"path":"/x","content":"a pw b","mode":"0600","nested":{"cmd":["echo","pw"]}}`)
	got := maskStepArgs(args, secrets)
	require.True(t, json.Valid(got))
	require.NotContains(t, string(got), `"pw"`)
	var m map[string]any
	require.NoError(t, json.Unmarshal(got, &m))
	require.Equal(t, "a ****** b", m["content"])
	require.Equal(t, "0600", m["mode"])

	// No secrets: args pass through verbatim.
	require.Equal(t, args, maskStepArgs(args, nil))
}
