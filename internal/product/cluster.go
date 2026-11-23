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
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

// Member is one placed cluster member. Index is 0-based within the role.
type Member struct {
	Role   string
	NodeID string
	Index  int
}

// placedMember is a Member plus the deployment created for it.
type placedMember struct {
	Member
	DeploymentID string
}

// clusterInstall is the placed membership of one component.
type clusterInstall struct {
	members     []placedMember
	initBuiltin string
	masterID    string
}

// placeCluster spreads each role across nodeIDs. Members of one role use
// distinct nodes until the nodes run out, then repeat. master and replica
// never share a node; a single-node topology cannot hold both.
func placeCluster(roles []pkgformat.RoleCount, nodeIDs []string) ([]Member, error) {
	if len(nodeIDs) == 0 {
		return nil, fmt.Errorf("主从不能放在同一台机器")
	}
	var masters, replicas, others []pkgformat.RoleCount
	masterN, replicaN := 0, 0
	for _, role := range roles {
		if role.Count < 1 {
			continue
		}
		switch role.Name {
		case "master":
			masters = append(masters, role)
			masterN += role.Count
		case "replica":
			replicas = append(replicas, role)
			replicaN += role.Count
		default:
			others = append(others, role)
		}
	}
	if masterN > 0 && replicaN > 0 && len(nodeIDs) < 2 {
		return nil, fmt.Errorf("主从不能放在同一台机器")
	}

	var members []Member
	masterNodes := map[string]bool{}
	for _, role := range masters {
		assigned, err := spreadCount(role.Count, nodeIDs)
		if err != nil {
			return nil, err
		}
		for i, id := range assigned {
			members = append(members, Member{Role: role.Name, NodeID: id, Index: i})
			masterNodes[id] = true
		}
	}
	if replicaN > 0 {
		pool := make([]string, 0, len(nodeIDs))
		for _, id := range nodeIDs {
			if !masterNodes[id] {
				pool = append(pool, id)
			}
		}
		if len(pool) == 0 {
			return nil, fmt.Errorf("主从不能放在同一台机器")
		}
		for _, role := range replicas {
			assigned, err := spreadCount(role.Count, pool)
			if err != nil {
				return nil, err
			}
			for i, id := range assigned {
				if masterNodes[id] {
					return nil, fmt.Errorf("主从不能放在同一台机器")
				}
				members = append(members, Member{Role: role.Name, NodeID: id, Index: i})
			}
		}
	}
	for _, role := range others {
		assigned, err := spreadCount(role.Count, nodeIDs)
		if err != nil {
			return nil, err
		}
		for i, id := range assigned {
			members = append(members, Member{Role: role.Name, NodeID: id, Index: i})
		}
	}
	return members, nil
}

// spreadCount assigns count nodes from nodes, using each node once before
// repeating. The distinct set size is min(count, len(nodes)).
func spreadCount(count int, nodes []string) ([]string, error) {
	if len(nodes) == 0 {
		return nil, fmt.Errorf("主从不能放在同一台机器")
	}
	assigned := make([]string, 0, count)
	seen := map[string]bool{}
	cursor := 0
	for len(assigned) < count {
		if len(seen) < len(nodes) {
			id := nodes[cursor%len(nodes)]
			cursor++
			if seen[id] {
				continue
			}
			seen[id] = true
			assigned = append(assigned, id)
			continue
		}
		assigned = append(assigned, nodes[cursor%len(nodes)])
		cursor++
	}
	return assigned, nil
}

// planClusters resolves every deployable component that declares a cluster.
// Package mode and failover are enforced before topology role counts replace
// the package's own counts.
func planClusters(pkgs map[string]*pkgformat.Package, topo pkgformat.Topology, deployable, nodeIDs []string) (map[string][]Member, map[string]string, error) {
	members := map[string][]Member{}
	inits := map[string]string{}
	for _, comp := range deployable {
		place := topo.Place[comp]
		var pkgNode yaml.Node
		if pkg := pkgs[comp]; pkg != nil {
			pkgNode = pkg.Cluster
		}
		if place.Cluster.Kind == 0 && pkgNode.Kind == 0 {
			continue
		}
		roles, initBuiltin, err := mergeCluster(pkgNode, place.Cluster)
		if err != nil {
			return nil, nil, err
		}
		if len(roles) == 0 {
			return nil, nil, fmt.Errorf("product: component %q cluster has no roles", comp)
		}
		placed, err := placeCluster(roles, nodeIDs)
		if err != nil {
			return nil, nil, err
		}
		members[comp] = placed
		inits[comp] = initBuiltin
	}
	return members, inits, nil
}

func mergeCluster(pkgNode, placeNode yaml.Node) ([]pkgformat.RoleCount, string, error) {
	var roles []pkgformat.RoleCount
	initBuiltin := ""
	if pkgNode.Kind != 0 {
		parsed, builtin, err := pkgformat.ParseCluster(pkgNode)
		if err != nil {
			return nil, "", err
		}
		roles, initBuiltin = parsed, builtin
	}
	if placeNode.Kind != 0 {
		parsed, builtin, err := pkgformat.ParseCluster(placeNode)
		if err != nil {
			return nil, "", err
		}
		if len(parsed) > 0 {
			roles = parsed
		}
		if builtin != "" {
			initBuiltin = builtin
		}
	}
	return roles, initBuiltin, nil
}

func memberNodes(members []Member) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(members))
	for _, m := range members {
		if seen[m.NodeID] {
			continue
		}
		seen[m.NodeID] = true
		out = append(out, m.NodeID)
	}
	return out
}

func (s *Service) insertClusterMember(ctx context.Context, product, component, depID, initBuiltin string, m Member) error {
	_, err := s.store.DB().ExecContext(ctx,
		`INSERT INTO cluster_members
		 (deployment_id, product_name, component, role, node_id, member_index, init_builtin, ready)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
		depID, product, component, m.Role, m.NodeID, m.Index, initBuiltin)
	if err != nil {
		return fmt.Errorf("product: insert cluster member %s/%s: %w", component, m.Role, err)
	}
	return nil
}

func (s *Service) createClusterDeployments(ctx context.Context, product, comp, runtime, packageID string, bind map[string]string, values map[string]any, members []Member, initBuiltin string, pkg *pkgformat.Package, now time.Time) (clusterInstall, error) {
	plan := clusterInstall{initBuiltin: initBuiltin}
	hasMaster := false
	for _, m := range members {
		if m.Role == "master" && m.Index == 0 {
			hasMaster = true
			break
		}
	}
	for i, m := range members {
		u, err := uuid.NewV7()
		if err != nil {
			return clusterInstall{}, fmt.Errorf("product: generate deployment id: %w", err)
		}
		depID := u.String()
		primary := (m.Role == "master" && m.Index == 0) || (!hasMaster && i == 0)
		name := product + "-" + comp
		if !primary {
			name = fmt.Sprintf("%s-%s-%s-%d", product, comp, m.Role, m.Index)
		}
		dep := store.DeploymentRecord{
			ID:        depID,
			Name:      name,
			PackageID: packageID,
			Runtime:   runtime,
			Targets: toJSON(struct {
				Nodes []string `json:"nodes"`
			}{Nodes: []string{m.NodeID}}),
			Values:    toJSON(values),
			Bind:      toJSON(bind),
			Replicas:  1,
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := s.deps.Create(ctx, dep); err != nil {
			return clusterInstall{}, err
		}
		if err := s.insertClusterMember(ctx, product, comp, depID, initBuiltin, m); err != nil {
			return clusterInstall{}, err
		}
		plan.members = append(plan.members, placedMember{Member: m, DeploymentID: depID})
		if primary {
			plan.masterID = depID
		}
	}
	if err := s.storeClusterHost(ctx, pkg, members, plan.masterID); err != nil {
		return clusterInstall{}, err
	}
	return plan, nil
}

func (s *Service) deployCluster(ctx context.Context, plan clusterInstall) error {
	for _, m := range plan.members {
		if err := s.deps.Deploy(ctx, m.DeploymentID); err != nil {
			return err
		}
		if err := s.markMemberReady(ctx, m.DeploymentID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) clusterDeploymentIDs(ctx context.Context, product string) ([]string, error) {
	rows, err := s.store.DB().QueryContext(ctx,
		`SELECT deployment_id FROM cluster_members WHERE product_name = ?`, product)
	if err != nil {
		return nil, fmt.Errorf("product: list cluster members of %q: %w", product, err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

func roleRank(role string) int {
	switch role {
	case "replica":
		return 0
	case "sentinel":
		return 1
	case "master":
		return 2
	default:
		return 1
	}
}

// upgradeOrder returns members replica-first, then sentinel, then master.
// Roles outside that set stay between replica and sentinel. Order within a
// role is preserved.
func upgradeOrder(members []Member) []Member {
	out := append([]Member(nil), members...)
	sort.SliceStable(out, func(i, j int) bool {
		return roleRank(out[i].Role) < roleRank(out[j].Role)
	})
	return out
}

type storedMember struct {
	Member
	DeploymentID string
	InitBuiltin  string
	Ready        bool
}

func (s *Service) listStoredMembers(ctx context.Context, product, component string) ([]storedMember, error) {
	rows, err := s.store.DB().QueryContext(ctx,
		`SELECT deployment_id, role, node_id, member_index, init_builtin, ready
		 FROM cluster_members WHERE product_name = ? AND component = ?`,
		product, component)
	if err != nil {
		return nil, fmt.Errorf("product: list cluster members %s/%s: %w", product, component, err)
	}
	defer rows.Close()
	var out []storedMember
	for rows.Next() {
		var m storedMember
		var ready int
		if err := rows.Scan(&m.DeploymentID, &m.Role, &m.NodeID, &m.Index, &m.InitBuiltin, &ready); err != nil {
			return nil, err
		}
		m.Ready = ready != 0
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) upgradeMembers(ctx context.Context, product, component string, members []storedMember, packageID string) error {
	plain := make([]Member, len(members))
	byKey := make(map[string]storedMember, len(members))
	for i, m := range members {
		plain[i] = m.Member
		byKey[memberKey(m.Member)] = m
	}
	var upgraded []string
	for _, m := range upgradeOrder(plain) {
		stored := byKey[memberKey(m)]
		if err := s.deps.Upgrade(ctx, stored.DeploymentID, packageID); err != nil {
			var rbErrs []error
			for i := len(upgraded) - 1; i >= 0; i-- {
				if rbErr := s.deps.Rollback(ctx, upgraded[i]); rbErr != nil {
					rbErrs = append(rbErrs, rbErr)
				}
			}
			if len(rbErrs) > 0 {
				return fmt.Errorf("%w; %w", err, errors.Join(rbErrs...))
			}
			return err
		}
		upgraded = append(upgraded, stored.DeploymentID)
	}
	if _, err := s.dispatchClusterInit(ctx, product, component); err != nil {
		return err
	}
	return nil
}

func memberKey(m Member) string {
	return m.Role + "\x00" + m.NodeID + "\x00" + strconv.Itoa(m.Index)
}

// dispatchClusterInit sends the package init builtin once, and only after
// every member is ready. A second call dispatches nothing.
func (s *Service) dispatchClusterInit(ctx context.Context, product, component string) (int, error) {
	members, err := s.listStoredMembers(ctx, product, component)
	if err != nil || len(members) == 0 {
		return 0, err
	}
	builtin := ""
	nodeID := members[0].NodeID
	for _, m := range members {
		if !m.Ready {
			return 0, nil
		}
		if m.InitBuiltin != "" {
			builtin = m.InitBuiltin
		}
		if m.Role == "master" {
			nodeID = m.NodeID
		}
	}
	if builtin == "" {
		return 0, nil
	}
	instance := "cluster-init-" + component
	tasks, err := s.store.ListTasks(ctx, "", "")
	if err != nil {
		return 0, err
	}
	for _, task := range tasks {
		if task.Instance == instance && strings.Contains(string(task.Spec), builtin) {
			return 0, nil
		}
	}
	if _, err := s.dispatchClusterTask(ctx, nodeID, instance, builtin, "{}", false); err != nil {
		return 0, err
	}
	return 1, nil
}

func (s *Service) markMemberReady(ctx context.Context, depID string) error {
	_, err := s.store.DB().ExecContext(ctx,
		`UPDATE cluster_members SET ready = 1 WHERE deployment_id = ?`, depID)
	return err
}

func (s *Service) storeClusterHost(ctx context.Context, pkg *pkgformat.Package, members []Member, depID string) error {
	if pkg == nil || depID == "" || pkg.Outputs["host"] == "" {
		return nil
	}
	host, err := render.Render(pkg.Outputs["host"], s.memberTemplate(ctx, members))
	if err != nil {
		return fmt.Errorf("product: render cluster host: %w", err)
	}
	_, err = s.store.DB().ExecContext(ctx,
		`INSERT INTO cluster_rendered (deployment_id, host, body) VALUES (?, ?, '')
		 ON CONFLICT(deployment_id) DO UPDATE SET host = excluded.host`,
		depID, host)
	if err != nil {
		return fmt.Errorf("product: store cluster host: %w", err)
	}
	return nil
}

type templateMember struct {
	Node  map[string]string
	Role  string
	Index int
}

func (s *Service) memberTemplate(ctx context.Context, members []Member) map[string]any {
	grouped := map[string][]templateMember{}
	for _, m := range members {
		ip, hostname := s.memberNode(ctx, m.NodeID)
		grouped[m.Role] = append(grouped[m.Role], templateMember{
			Node:  map[string]string{"ip": ip, "hostname": hostname},
			Role:  m.Role,
			Index: m.Index,
		})
	}
	return map[string]any{"Members": grouped}
}

func (s *Service) memberNode(ctx context.Context, nodeID string) (ip, hostname string) {
	ip = "127.0.0.1"
	hostname = nodeID
	if n, err := s.store.GetNode(ctx, nodeID); err == nil && n.Hostname != "" {
		hostname = n.Hostname
	}
	blob, err := s.store.GetFacts(ctx, nodeID)
	if err != nil {
		return ip, hostname
	}
	var facts agentv1.Facts
	if proto.Unmarshal(blob, &facts) != nil {
		return ip, hostname
	}
	if facts.GetHostname() != "" {
		hostname = facts.GetHostname()
	}
	if picked := firstIPv4(&facts); picked != "" {
		ip = picked
	}
	return ip, hostname
}

func firstIPv4(facts *agentv1.Facts) string {
	for _, nic := range facts.GetNics() {
		for _, addr := range nic.GetAddrs() {
			host := addr
			if i := strings.Index(host, "/"); i >= 0 {
				host = host[:i]
			}
			parsed := net.ParseIP(host)
			if parsed == nil || parsed.IsLoopback() || parsed.To4() == nil {
				continue
			}
			return parsed.String()
		}
	}
	return ""
}
