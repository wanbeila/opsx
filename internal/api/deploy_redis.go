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
	"errors"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// The direct SSH path bypasses deployment.resolveContext. Pin the deployment
// created by recordInstalledApp before the remote operation starts, then
// recheck it before updating its credential under the task's instance lock.
func redisDeploymentID(ctx context.Context, st *store.Store, instance, nodeID string) (string, error) {
	dep, err := st.GetDeploymentByName(ctx, instance)
	if err != nil {
		return "", err
	}
	var targets struct {
		Group string   `json:"group"`
		Nodes []string `json:"nodes"`
	}
	if dep.PackageID != builtin.RedisPackageID || dep.Runtime != "compose" || dep.Replicas > 1 ||
		json.Unmarshal([]byte(dep.Targets), &targets) != nil || targets.Group != "" ||
		len(targets.Nodes) != 1 || targets.Nodes[0] != nodeID {
		return "", nil
	}
	nodes, err := st.ListDeploymentNodes(ctx, dep.ID)
	if err != nil {
		return "", err
	}
	if len(nodes) != 1 || nodes[0].NodeID != nodeID {
		return "", nil
	}
	return dep.ID, nil
}

func (job *sshDeployJob) saveRedisPassword(ctx context.Context, st *store.Store) error {
	id, err := redisDeploymentID(ctx, st, job.instance, job.node.ID)
	if err != nil || id != job.redisDeploymentID {
		return errors.New("Redis 部署身份已变更")
	}
	rec, err := st.GetPackage(ctx, builtin.RedisPackageID)
	if err != nil || !builtin.IsRedisPackage(rec) {
		return errors.New("Redis 软件包已变更")
	}
	password := job.mergedParams["password"].(string)
	if password == "" {
		return st.ClearDeploymentPassword(ctx, id, builtin.RedisPackageID)
	}
	scope := sitesecret.Scope{DeploymentID: id, Param: "password"}
	return job.dp.redisSecrets.SetUserValue(ctx, scope, pkgformat.ParamSpec{}, password)
}
