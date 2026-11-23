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

package product

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// lagLimit is the default PostgreSQL promote threshold (16MiB).
const lagLimit = 16 << 20

// PromotePostgres promotes one replica when its lag is within 16MiB.
// A larger lag returns without changing roles or dependent addresses.
// The package must declare hooks.promote; the builtin runs once.
func (s *Service) PromotePostgres(ctx context.Context, replicaDeploymentID string, lagBytes int64) error {
	rec, err := s.memberByDeployment(ctx, replicaDeploymentID)
	if err != nil {
		return err
	}
	if rec.Role != "replica" {
		return fmt.Errorf("product: deployment %s is not a replica", replicaDeploymentID)
	}
	if lagBytes > lagLimit {
		return fmt.Errorf("从库延迟超过 16MiB")
	}
	dep, err := s.store.GetDeployment(ctx, replicaDeploymentID)
	if err != nil {
		return err
	}
	pkgRec, err := s.store.GetPackage(ctx, dep.PackageID)
	if err != nil {
		return err
	}
	pkg, err := pkgformat.ParsePackage(pkgRec.Manifest)
	if err != nil {
		return err
	}
	builtin, err := pkgformat.HookBuiltin(pkg.Hooks, "promote")
	if err != nil {
		return err
	}
	if builtin == "" {
		return fmt.Errorf("这个包没有提升动作")
	}
	final, err := s.dispatchClusterTask(ctx, rec.NodeID, "promote-"+replicaDeploymentID, builtin, "{}", true)
	if err != nil {
		return err
	}
	if final.Status != store.TaskStatusSucceeded {
		return fmt.Errorf("product: promote task %s ended with status %s", final.ID, final.Status)
	}
	members, err := s.listStoredMembers(ctx, rec.Product, rec.Component)
	if err != nil {
		return err
	}
	masterID := ""
	for _, m := range members {
		if m.Role == "master" {
			masterID = m.DeploymentID
			break
		}
	}
	if masterID == "" {
		return fmt.Errorf("product: component %q has no master", rec.Component)
	}
	if err := s.setMemberRole(ctx, masterID, "replica"); err != nil {
		return err
	}
	if err := s.setMemberRole(ctx, replicaDeploymentID, "master"); err != nil {
		return err
	}
	if err := s.refreshDependents(ctx, rec.Product, rec.Component); err != nil {
		return err
	}
	return s.restartDependents(ctx, rec.Product, rec.Component)
}

type memberRecord struct {
	storedMember
	Product   string
	Component string
}

func (s *Service) memberByDeployment(ctx context.Context, depID string) (memberRecord, error) {
	var rec memberRecord
	var ready int
	err := s.store.DB().QueryRowContext(ctx,
		`SELECT deployment_id, product_name, component, role, node_id, member_index, init_builtin, ready
		 FROM cluster_members WHERE deployment_id = ?`, depID).Scan(
		&rec.DeploymentID, &rec.Product, &rec.Component, &rec.Role, &rec.NodeID, &rec.Index, &rec.InitBuiltin, &ready)
	if err != nil {
		return memberRecord{}, fmt.Errorf("product: cluster member %s: %w", depID, err)
	}
	rec.Ready = ready != 0
	return rec, nil
}

func (s *Service) setMemberRole(ctx context.Context, depID, role string) error {
	_, err := s.store.DB().ExecContext(ctx,
		`UPDATE cluster_members SET role = ? WHERE deployment_id = ?`, role, depID)
	if err != nil {
		return fmt.Errorf("product: set role of %s: %w", depID, err)
	}
	return nil
}

// refreshDependents re-renders the cluster host from .Members.master and
// writes that host into each component that binds to this one.
func (s *Service) refreshDependents(ctx context.Context, product, component string) error {
	members, err := s.listStoredMembers(ctx, product, component)
	if err != nil || len(members) == 0 {
		return err
	}
	plain := make([]Member, len(members))
	masterID := ""
	for i, m := range members {
		plain[i] = m.Member
		if m.Role == "master" && masterID == "" {
			masterID = m.DeploymentID
		}
	}
	if masterID == "" {
		return fmt.Errorf("product: component %q has no master", component)
	}
	host, err := s.clusterHost(ctx, masterID, plain)
	if err != nil {
		return err
	}
	if err := s.upsertRendered(ctx, masterID, host, ""); err != nil {
		return err
	}
	deps, err := s.dependentDeployments(ctx, product, component)
	if err != nil {
		return err
	}
	body := "host=" + host + "\n"
	for _, dep := range deps {
		if err := s.upsertRendered(ctx, dep.ID, host, body); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) clusterHost(ctx context.Context, masterID string, members []Member) (string, error) {
	dep, err := s.store.GetDeployment(ctx, masterID)
	if err != nil {
		return "", err
	}
	pkgRec, err := s.store.GetPackage(ctx, dep.PackageID)
	if err != nil {
		return "", err
	}
	pkg, err := pkgformat.ParsePackage(pkgRec.Manifest)
	if err != nil {
		return "", err
	}
	if pkg.Outputs["host"] == "" {
		for _, m := range members {
			if m.Role == "master" {
				ip, _ := s.memberNode(ctx, m.NodeID)
				return ip, nil
			}
		}
		return "", fmt.Errorf("product: cluster has no master address")
	}
	host, err := render.Render(pkg.Outputs["host"], s.memberTemplate(ctx, members))
	if err != nil {
		return "", fmt.Errorf("product: render cluster host: %w", err)
	}
	return host, nil
}

func (s *Service) dependentDeployments(ctx context.Context, product, component string) ([]store.DeploymentRecord, error) {
	comps, err := s.store.ListProductComponents(ctx, product)
	if err != nil {
		return nil, err
	}
	var out []store.DeploymentRecord
	for _, comp := range comps {
		if comp.Component == component || comp.DeploymentID == "" {
			continue
		}
		dep, err := s.store.GetDeployment(ctx, comp.DeploymentID)
		if err != nil {
			return nil, err
		}
		var bind map[string]string
		if err := json.Unmarshal([]byte(dep.Bind), &bind); err != nil {
			return nil, err
		}
		for _, target := range bind {
			if target == component {
				out = append(out, dep)
				break
			}
		}
	}
	return out, nil
}

func (s *Service) restartDependents(ctx context.Context, product, component string) error {
	deps, err := s.dependentDeployments(ctx, product, component)
	if err != nil {
		return err
	}
	for _, dep := range deps {
		var targets struct {
			Nodes []string `json:"nodes"`
		}
		if err := json.Unmarshal([]byte(dep.Targets), &targets); err != nil {
			return err
		}
		if len(targets.Nodes) == 0 {
			return fmt.Errorf("product: dependent %s has no node", dep.Name)
		}
		var body string
		if err := s.store.DB().QueryRowContext(ctx,
			`SELECT body FROM cluster_rendered WHERE deployment_id = ?`, dep.ID).Scan(&body); err != nil {
			return fmt.Errorf("product: rendered output of %s: %w", dep.Name, err)
		}
		raw, err := json.Marshal(map[string]string{"content": body})
		if err != nil {
			return err
		}
		if _, err := s.dispatchClusterTask(ctx, targets.Nodes[0], "restart-"+dep.ID, "systemd.restart", string(raw), false); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) upsertRendered(ctx context.Context, depID, host, body string) error {
	_, err := s.store.DB().ExecContext(ctx,
		`INSERT INTO cluster_rendered (deployment_id, host, body) VALUES (?, ?, ?)
		 ON CONFLICT(deployment_id) DO UPDATE SET host = excluded.host, body = excluded.body`,
		depID, host, body)
	if err != nil {
		return fmt.Errorf("product: store rendered output of %s: %w", depID, err)
	}
	return nil
}

func (s *Service) dispatchClusterTask(ctx context.Context, nodeID, instance, module, args string, wait bool) (store.Task, error) {
	if s.tasks == nil {
		return store.Task{}, fmt.Errorf("product: task creator is not configured")
	}
	created, err := s.tasks.Create(ctx, nodeID, instance, []*agentv1.Step{{
		Id:     module,
		Module: module,
		Args:   []byte(args),
	}})
	if err != nil {
		return store.Task{}, fmt.Errorf("product: dispatch %s: %w", module, err)
	}
	if !wait {
		return created, nil
	}
	return s.awaitClusterTask(ctx, created.ID)
}

func (s *Service) awaitClusterTask(ctx context.Context, taskID string) (store.Task, error) {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		task, err := s.store.GetTask(ctx, taskID)
		if err != nil {
			return store.Task{}, err
		}
		switch task.Status {
		case store.TaskStatusSucceeded, store.TaskStatusFailed, store.TaskStatusCancelled:
			return task, nil
		}
		select {
		case <-ctx.Done():
			return task, ctx.Err()
		case <-ticker.C:
		}
	}
}
