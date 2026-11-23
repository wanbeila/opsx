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

// Package env tags deployments with an environment and decides which
// deployments a role binding may see. An empty environment list sees
// every environment.
package env

import (
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/store"
)

// VisibleDeployments keeps deployments the role may see. A binding with
// no environments sees every environment. Admin ignores scope.
func VisibleDeployments(role string, scope authz.Scope, deps []store.DeploymentRecord) []store.DeploymentRecord {
	out := make([]store.DeploymentRecord, 0, len(deps))
	for _, d := range deps {
		if authz.ScopeAllows(role, scope, authz.Resource{DeploymentID: d.ID, Env: d.Environment}) {
			out = append(out, d)
		}
	}
	return out
}
