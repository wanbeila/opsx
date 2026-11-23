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

// Package authz decides whether a role may perform an action and whether
// a resource sits inside a user's scope. It does not touch the database.
package authz

// Scope is the resource filter stored on a user. An empty list does not
// restrict that dimension. JSON names are the API and the users.scope column.
type Scope struct {
	Groups      []string `json:"groups"`
	Deployments []string `json:"deployments"`
	Envs        []string `json:"envs"`
}

// Resource is one node, deployment, or environment being checked.
type Resource struct {
	Group        string
	DeploymentID string
	Env          string
}

// roleActions is the only copy of the M4-P1 matrix. An action absent from
// a role's set is denied, including unknown action names.
var roleActions = map[string]map[string]struct{}{
	"admin": {
		"node.read": {}, "node.write": {}, "node.exec": {}, "terminal.open": {},
		"deployment.read": {}, "deployment.apply": {}, "deployment.delete": {}, "deployment.confirm_backup": {},
		"package.read": {}, "package.upload": {}, "secret.use": {},
		"audit.read": {}, "user.manage": {}, "alert.write": {},
	},
	"ops": {
		"node.read": {}, "node.write": {}, "node.exec": {}, "terminal.open": {},
		"deployment.read": {}, "deployment.apply": {}, "deployment.confirm_backup": {},
		"package.read": {}, "secret.use": {}, "alert.write": {},
	},
	"release": {
		"node.read":       {},
		"deployment.read": {}, "deployment.apply": {}, "deployment.delete": {}, "deployment.confirm_backup": {},
		"package.read": {}, "package.upload": {},
	},
	"readonly": {
		"node.read": {}, "deployment.read": {}, "package.read": {},
	},
	"auditor": {
		"audit.read": {},
	},
	"sysadmin": {
		"node.read": {}, "node.write": {}, "node.exec": {}, "terminal.open": {},
		"deployment.read": {}, "deployment.apply": {}, "deployment.confirm_backup": {},
		"package.read": {}, "alert.write": {},
	},
	"secadmin": {
		"node.read": {}, "package.upload": {}, "secret.use": {}, "user.manage": {},
	},
	"auditadmin": {
		"audit.read": {},
	},
}

// ManagementRole reports whether role can change the system and therefore
// can be required to enroll TOTP. Unknown roles are not management roles.
func ManagementRole(role string) bool {
	switch role {
	case "admin", "ops", "release", "sysadmin", "secadmin":
		return true
	default:
		return false
	}
}

// SeparationRole reports whether role is one of the three mutually
// exclusive 三权分立 roles.
func SeparationRole(role string) bool {
	switch role {
	case "sysadmin", "secadmin", "auditadmin":
		return true
	default:
		return false
	}
}

// DailyRole reports whether role is a built-in role that is not a
// separation role. Unknown roles are not daily roles.
func DailyRole(role string) bool {
	return KnownRole(role) && !SeparationRole(role)
}

// KnownRole reports whether role is one of the built-in roles.
func KnownRole(role string) bool {
	_, ok := roleActions[role]
	return ok
}

// Allows reports whether role may perform action.
func Allows(role, action string) bool {
	actions, ok := roleActions[role]
	if !ok {
		return false
	}
	_, ok = actions[action]
	return ok
}

// EnvironmentVisible reports whether a binding may see envName.
// A binding with no environments sees every environment. A binding that
// names environments does not see a resource whose environment is empty
// or absent from the list.
func EnvironmentVisible(scope Scope, envName string) bool {
	if len(scope.Envs) == 0 {
		return true
	}
	return listed(scope.Envs, envName)
}

// ScopeAllows reports whether role may touch res. admin ignores scope.
// An empty list skips that dimension. A non-empty Envs list rejects a
// resource whose Env is empty or not listed.
func ScopeAllows(role string, scope Scope, res Resource) bool {
	if role == "admin" {
		return true
	}
	if len(scope.Groups) > 0 && res.Group != "" && !listed(scope.Groups, res.Group) {
		return false
	}
	if len(scope.Deployments) > 0 && res.DeploymentID != "" && !listed(scope.Deployments, res.DeploymentID) {
		return false
	}
	if !EnvironmentVisible(scope, res.Env) {
		return false
	}
	return true
}

func listed(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
