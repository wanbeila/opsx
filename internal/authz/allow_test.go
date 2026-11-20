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

package authz

import "testing"

func TestManagementRole(t *testing.T) {
	for _, role := range []string{"admin", "ops", "release", "sysadmin", "secadmin"} {
		if !ManagementRole(role) {
			t.Fatalf("%s is a management role", role)
		}
	}
	for _, role := range []string{"readonly", "auditor", "auditadmin", "guest"} {
		if ManagementRole(role) {
			t.Fatalf("%s is not a management role", role)
		}
	}
}

func TestAllowsReadonly(t *testing.T) {
	if !Allows("readonly", "node.read") {
		t.Fatal("readonly should read nodes")
	}
	for _, action := range []string{"node.write", "deployment.apply", "secret.use", "audit.read"} {
		if Allows("readonly", action) {
			t.Fatalf("readonly should not %s", action)
		}
	}
}

func TestAllowsAuditor(t *testing.T) {
	if !Allows("auditor", "audit.read") {
		t.Fatal("auditor should read audit")
	}
	for _, action := range []string{
		"node.read", "node.write", "node.exec", "terminal.open",
		"deployment.read", "deployment.apply", "deployment.delete", "deployment.confirm_backup",
		"package.read", "package.upload", "secret.use", "user.manage", "alert.write",
	} {
		if Allows("auditor", action) {
			t.Fatalf("auditor should not %s", action)
		}
	}
}

func TestAllowsUnknown(t *testing.T) {
	if Allows("guest", "node.read") {
		t.Fatal("unknown role")
	}
	if Allows("admin", "node.reboot") {
		t.Fatal("unknown action")
	}
}

func TestScopeAllowsEmptyGroups(t *testing.T) {
	if !ScopeAllows("ops", Scope{}, Resource{Group: "prod"}) {
		t.Fatal("empty groups do not restrict")
	}
}

func TestScopeAllowsListedGroup(t *testing.T) {
	scope := Scope{Groups: []string{"edge"}}
	if ScopeAllows("ops", scope, Resource{Group: "prod"}) {
		t.Fatal("prod is outside edge")
	}
	if !ScopeAllows("ops", scope, Resource{Group: "edge"}) {
		t.Fatal("edge is inside the scope")
	}
}

func TestScopeEnvRejectsUntagged(t *testing.T) {
	scope := Scope{Envs: []string{"prod"}}
	if ScopeAllows("ops", scope, Resource{Env: ""}) {
		t.Fatal("untagged resource is outside an env scope")
	}
}

func TestAdminIgnoresScope(t *testing.T) {
	scope := Scope{Groups: []string{"edge"}}
	if !ScopeAllows("admin", scope, Resource{Group: "prod"}) {
		t.Fatal("admin ignores scope")
	}
}
