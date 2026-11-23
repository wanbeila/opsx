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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestPlaceRedisSentinel(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	id := putStubPackage(t, st, arts, "redis", "7.2.0", stubOpts{})
	appendPackageYAML(t, st, id, `
outputs:
  host: "{{ (index .Members.master 0).Node.ip }}"
cluster:
  engine: redis
  roles:
    master: { count: 1 }
    replica: { count: 2 }
    sentinel: { count: 3 }
  init:
    after: all_started
    run: { builtin: redis.sentinel_init }
`)
	putBundle(t, st, "agora", "2.3.0", redisSentinelBundle)
	ips := map[string]string{"A": "10.0.0.11", "B": "10.0.0.12", "C": "10.0.0.13"}
	sessions := fakeSessions{}
	for _, id := range []string{"A", "B", "C"} {
		createNode(t, st, id)
		saveFactsIP(t, st, id, ips[id])
		sessions[id] = &fakeAgent{}
	}
	svc := newTestService(t, st, sessions)

	prod, err := svc.Install(context.Background(), "agora", "2.3.0", InstallOptions{Topology: "medium"})
	require.NoError(t, err)
	require.NotContains(t, prod.Error, "集群拓扑留 P6")

	members := listClusterMembers(t, st, "agora", "redis")
	byRole := map[string]map[string]int{}
	var masterDep, masterNode string
	for _, m := range members {
		if byRole[m.role] == nil {
			byRole[m.role] = map[string]int{}
		}
		byRole[m.role][m.nodeID]++
		if m.role == "master" {
			masterDep = m.deploymentID
			masterNode = m.nodeID
		}
	}
	require.Len(t, members, 6)
	require.Len(t, byRole["master"], min(1, 3))
	require.Len(t, byRole["replica"], min(2, 3))
	require.Len(t, byRole["sentinel"], min(3, 3))
	for node := range byRole["master"] {
		require.NotContains(t, byRole["replica"], node)
	}

	var host string
	require.NoError(t, st.DB().QueryRow(
		`SELECT host FROM cluster_rendered WHERE deployment_id = ?`, masterDep,
	).Scan(&host))
	require.Equal(t, ips[masterNode], host)
}

func TestPrimaryAndReplicaStayApart(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	putStubPackage(t, st, arts, "postgres", "17.5.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", primaryReplicaBundle)
	sessions := fakeSessions{}
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		saveFacts(t, st, id)
		sessions[id] = &fakeAgent{}
	}
	svc := newTestService(t, st, sessions)

	_, err := svc.Install(context.Background(), "agora", "2.3.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)

	var masterNode, replicaNode string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		switch m.role {
		case "master":
			masterNode = m.nodeID
		case "replica":
			replicaNode = m.nodeID
		}
	}
	require.NotEmpty(t, masterNode)
	require.NotEmpty(t, replicaNode)
	require.NotEqual(t, masterNode, replicaNode)
}

func TestRejectUnsupportedCluster(t *testing.T) {
	t.Run("redis cluster", func(t *testing.T) {
		err := installUnsupported(t, "redis", "7.2.0", `
cluster:
  mode: redis-cluster
  roles:
    master: { count: 3 }
`, redisShardBundle)
		require.Error(t, err)
		require.Contains(t, err.Error(), "不支持 Redis Cluster 分片")
	})
	t.Run("postgres automatic", func(t *testing.T) {
		err := installUnsupported(t, "postgres", "17.5.0", `
cluster:
  engine: postgres
  failover: automatic
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`, postgresAutoBundle)
		require.Error(t, err)
		require.Contains(t, err.Error(), "不支持 PostgreSQL 自动故障切换")
	})
}

func installUnsupported(t *testing.T, pkg, version, extra, bundle string) error {
	t.Helper()
	st := openStore(t)
	arts := newArts(t, st)
	id := putStubPackage(t, st, arts, pkg, version, stubOpts{})
	appendPackageYAML(t, st, id, extra)
	putBundle(t, st, "agora", "2.3.0", bundle)
	sessions := fakeSessions{}
	for _, node := range []string{"A", "B", "C"} {
		createNode(t, st, node)
		saveFacts(t, st, node)
		sessions[node] = &fakeAgent{}
	}
	svc := newTestService(t, st, sessions)
	_, err := svc.Install(context.Background(), "agora", "2.3.0", InstallOptions{Topology: "medium"})
	list, listErr := st.ListDeployments(context.Background())
	require.NoError(t, listErr)
	require.Empty(t, list)
	return err
}

const redisSentinelBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  redis: { package: redis, version: 7.2.0 }
stages:
  - name: middleware
    components: [redis]
topologies:
  medium:
    nodes: 3
    place:
      redis: { cluster: { master: 1, replica: 2, sentinel: 3 }, spread: true }
`

const primaryReplicaBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres: { package: postgres, version: 17.5.0 }
stages:
  - name: middleware
    components: [postgres]
topologies:
  pair:
    nodes: 2
    place:
      postgres: { cluster: { master: 1, replica: 1 }, spread: true }
`

const redisShardBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  redis: { package: redis, version: 7.2.0 }
stages:
  - name: middleware
    components: [redis]
topologies:
  medium:
    nodes: 3
    place:
      redis: { cluster: { master: 3 }, spread: true }
`

const postgresAutoBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres: { package: postgres, version: 17.5.0 }
stages:
  - name: middleware
    components: [postgres]
topologies:
  medium:
    nodes: 3
    place:
      postgres: { cluster: { master: 1, replica: 1 }, spread: true }
`

type clusterMemberRow struct {
	deploymentID string
	role         string
	nodeID       string
	index        int
}

func listClusterMembers(t *testing.T, st *store.Store, product, component string) []clusterMemberRow {
	t.Helper()
	rows, err := st.DB().Query(
		`SELECT deployment_id, role, node_id, member_index FROM cluster_members
		 WHERE product_name = ? AND component = ? ORDER BY role, member_index`,
		product, component)
	require.NoError(t, err)
	defer rows.Close()
	var out []clusterMemberRow
	for rows.Next() {
		var m clusterMemberRow
		require.NoError(t, rows.Scan(&m.deploymentID, &m.role, &m.nodeID, &m.index))
		out = append(out, m)
	}
	require.NoError(t, rows.Err())
	return out
}

func appendPackageYAML(t *testing.T, st *store.Store, id, extra string) {
	t.Helper()
	rec, err := st.GetPackage(context.Background(), id)
	require.NoError(t, err)
	rec.Manifest = append(rec.Manifest, []byte("\n"+extra)...)
	require.NoError(t, st.PutPackage(context.Background(), rec))
}

func TestUpgradeFollowsThenMaster(t *testing.T) {
	members := []Member{
		{Role: "master", NodeID: "A", Index: 0},
		{Role: "replica", NodeID: "B", Index: 0},
		{Role: "sentinel", NodeID: "C", Index: 0},
	}
	var roles []string
	for _, m := range upgradeOrder(members) {
		roles = append(roles, m.Role)
	}
	require.Equal(t, []string{"replica", "sentinel", "master"}, roles)

	st := openStore(t)
	arts := newArts(t, st)
	for _, version := range []string{"7.2.0", "7.2.1"} {
		id := putStubPackage(t, st, arts, "redis", version, stubOpts{})
		appendPackageYAML(t, st, id, `
cluster:
  engine: redis
  roles:
    master: { count: 1 }
    replica: { count: 1 }
    sentinel: { count: 1 }
`)
	}
	putBundle(t, st, "agora", "2.3.0", redisRoleBundle("2.3.0", "7.2.0"))
	putBundle(t, st, "agora", "2.4.0", redisRoleBundle("2.4.0", "7.2.1"))
	gate := &upgradeGate{fakeAgent: &fakeAgent{}, st: st}
	sessions := fakeSessions{"A": gate, "B": gate, "C": gate}
	for _, id := range []string{"A", "B", "C"} {
		createNode(t, st, id)
		saveFacts(t, st, id)
	}
	svc := newTestService(t, st, sessions)
	ctx := context.Background()
	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "medium"})
	require.NoError(t, err)
	require.NoError(t, svc.Upgrade(ctx, "agora", "2.4.0"))
	gate.mu.Lock()
	defer gate.mu.Unlock()
	require.Empty(t, gate.violations)
	require.Equal(t, []string{"replica", "sentinel", "master"}, gate.upgradeRoles)
}

func TestFailedMasterUpgradeRollsBackReplica(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	for _, version := range []string{"7.2.0", "7.2.1"} {
		id := putStubPackage(t, st, arts, "redis", version, stubOpts{})
		appendPackageYAML(t, st, id, `
cluster:
  engine: redis
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`)
	}
	putBundle(t, st, "agora", "2.3.0", redisPairBundle("2.3.0", "7.2.0"))
	putBundle(t, st, "agora", "2.4.0", redisPairBundle("2.4.0", "7.2.1"))
	agent := &fakeAgent{failIf: func(spec *agentv1.TaskSpec) bool {
		if spec.GetInstance() != "agora-redis" {
			return false
		}
		for _, step := range spec.GetSteps() {
			if strings.Contains(string(step.GetArgs()), "7.2.1") {
				return true
			}
		}
		return false
	}}
	sessions := fakeSessions{"A": agent, "B": agent}
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		saveFacts(t, st, id)
	}
	svc := newTestService(t, st, sessions)
	ctx := context.Background()
	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	err = svc.Upgrade(ctx, "agora", "2.4.0")
	require.Error(t, err)
	var replicaID string
	for _, m := range listClusterMembers(t, st, "agora", "redis") {
		if m.role == "replica" {
			replicaID = m.deploymentID
		}
	}
	require.NotEmpty(t, replicaID)
	nodes, err := st.ListDeploymentNodes(ctx, replicaID)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, store.DeploymentNodeStatusRolledBack, nodes[0].Status)
	require.Equal(t, "7.2.0", nodes[0].CurrentVersion)
}

func TestFailedRedisUpgradeRollsBackPostgresReplica(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	for _, version := range []string{"17.5.0", "17.5.1"} {
		id := putStubPackage(t, st, arts, "postgres", version, stubOpts{})
		appendPackageYAML(t, st, id, `
cluster:
  engine: postgres
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`)
	}
	for _, version := range []string{"7.2.0", "7.2.1"} {
		id := putStubPackage(t, st, arts, "redis", version, stubOpts{})
		appendPackageYAML(t, st, id, `
cluster:
  engine: redis
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`)
	}
	putBundle(t, st, "agora", "2.3.0", postgresThenRedisBundle("2.3.0", "17.5.0", "7.2.0"))
	putBundle(t, st, "agora", "2.4.0", postgresThenRedisBundle("2.4.0", "17.5.1", "7.2.1"))
	agent := &fakeAgent{failIf: func(spec *agentv1.TaskSpec) bool {
		if spec.GetInstance() != "agora-redis" {
			return false
		}
		for _, step := range spec.GetSteps() {
			if strings.Contains(string(step.GetArgs()), "7.2.1") {
				return true
			}
		}
		return false
	}}
	sessions := fakeSessions{"A": agent, "B": agent}
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		saveFacts(t, st, id)
	}
	svc := newTestService(t, st, sessions)
	ctx := context.Background()
	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	err = svc.Upgrade(ctx, "agora", "2.4.0")
	require.Error(t, err)
	var primaryID, replicaID string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		switch m.role {
		case "master":
			primaryID = m.deploymentID
		case "replica":
			replicaID = m.deploymentID
		}
	}
	require.NotEmpty(t, primaryID)
	require.NotEmpty(t, replicaID)
	primary, err := st.ListDeploymentNodes(ctx, primaryID)
	require.NoError(t, err)
	require.Len(t, primary, 1)
	require.Equal(t, store.DeploymentNodeStatusRolledBack, primary[0].Status)
	require.Equal(t, "17.5.0", primary[0].CurrentVersion)
	replica, err := st.ListDeploymentNodes(ctx, replicaID)
	require.NoError(t, err)
	require.Len(t, replica, 1)
	require.Equal(t, store.DeploymentNodeStatusRolledBack, replica[0].Status)
	require.Equal(t, "17.5.0", replica[0].CurrentVersion)
}

func TestClusterUpgradeReportsReplicaRollbackAndRollsBackEarlier(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	for _, version := range []string{"1.0.0", "1.1.0"} {
		putStubPackage(t, st, arts, "web", version, stubOpts{})
	}
	for _, version := range []string{"7.2.0", "7.2.1"} {
		id := putStubPackage(t, st, arts, "redis", version, stubOpts{})
		appendPackageYAML(t, st, id, `
cluster:
  engine: redis
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`)
	}
	putBundle(t, st, "agora", "2.3.0", webThenRedisBundle("2.3.0", "1.0.0", "7.2.0"))
	putBundle(t, st, "agora", "2.4.0", webThenRedisBundle("2.4.0", "1.1.0", "7.2.1"))
	agent := &fakeAgent{failIf: func(spec *agentv1.TaskSpec) bool {
		hasNew, hasSwitch, hasWrite := false, false, false
		for _, step := range spec.GetSteps() {
			if strings.Contains(string(step.GetArgs()), "7.2.1") {
				hasNew = true
			}
			switch step.GetModule() {
			case "release.switch":
				hasSwitch = true
			case "file.write":
				hasWrite = true
			}
		}
		switch spec.GetInstance() {
		case "agora-redis":
			return hasNew
		case "agora-redis-replica-0":
			return hasSwitch && !hasWrite
		default:
			return false
		}
	}}
	sessions := fakeSessions{"A": agent, "B": agent}
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		saveFacts(t, st, id)
	}
	svc := newTestService(t, st, sessions)
	ctx := context.Background()
	_, err := svc.Install(ctx, "agora", "2.3.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	err = svc.Upgrade(ctx, "agora", "2.4.0")
	require.Error(t, err)
	require.Contains(t, err.Error(), "agora-redis-replica-0")
	web := deploymentByName(t, st, "agora-web")
	nodes, err := st.ListDeploymentNodes(ctx, web.ID)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Equal(t, store.DeploymentNodeStatusRolledBack, nodes[0].Status)
	require.Equal(t, "1.0.0", nodes[0].CurrentVersion)
}

func TestInitWaitsForReady(t *testing.T) {
	st := openStore(t)
	svc := newTestService(t, st, fakeSessions{})
	ctx := context.Background()
	for i, role := range []string{"master", "replica", "sentinel"} {
		ready := 1
		if i == 2 {
			ready = 0
		}
		_, err := st.DB().Exec(
			`INSERT INTO cluster_members
			 (deployment_id, product_name, component, role, node_id, member_index, init_builtin, ready)
			 VALUES (?, 'agora', 'redis', ?, ?, ?, 'redis.sentinel_init', ?)`,
			"dep-"+role, role, "N"+role, i, ready)
		require.NoError(t, err)
	}
	n, err := svc.dispatchClusterInit(ctx, "agora", "redis")
	require.NoError(t, err)
	require.Equal(t, 0, n)
	require.Equal(t, 0, countBuiltin(t, st, "redis.sentinel_init"))

	_, err = st.DB().Exec(`UPDATE cluster_members SET ready = 1 WHERE product_name = 'agora'`)
	require.NoError(t, err)
	n, err = svc.dispatchClusterInit(ctx, "agora", "redis")
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, 1, countBuiltin(t, st, "redis.sentinel_init"))
	n, err = svc.dispatchClusterInit(ctx, "agora", "redis")
	require.NoError(t, err)
	require.Equal(t, 0, n)
	require.Equal(t, 1, countBuiltin(t, st, "redis.sentinel_init"))
}

func postgresThenRedisBundle(bundleVersion, pgVersion, redisVersion string) string {
	return `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: ` + bundleVersion + `
components:
  postgres: { package: postgres, version: ` + pgVersion + ` }
  redis: { package: redis, version: ` + redisVersion + ` }
stages:
  - name: middleware
    components: [postgres]
  - name: data
    components: [redis]
upgrade:
  from: [">=2.1.0"]
topologies:
  pair:
    nodes: 2
    place:
      postgres: { cluster: { master: 1, replica: 1 }, spread: true }
      redis: { cluster: { master: 1, replica: 1 }, spread: true }
`
}

func webThenRedisBundle(bundleVersion, webVersion, redisVersion string) string {
	return `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: ` + bundleVersion + `
components:
  web: { package: web, version: ` + webVersion + ` }
  redis: { package: redis, version: ` + redisVersion + ` }
stages:
  - name: app
    components: [web]
  - name: data
    components: [redis]
upgrade:
  from: [">=2.1.0"]
topologies:
  pair:
    nodes: 2
    place:
      web: { count: 1 }
      redis: { cluster: { master: 1, replica: 1 }, spread: true }
`
}

func redisPairBundle(bundleVersion, pkgVersion string) string {
	return `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: ` + bundleVersion + `
components:
  redis: { package: redis, version: ` + pkgVersion + ` }
stages:
  - name: middleware
    components: [redis]
upgrade:
  from: [">=2.1.0"]
topologies:
  pair:
    nodes: 2
    place:
      redis: { cluster: { master: 1, replica: 1 }, spread: true }
`
}

func redisRoleBundle(bundleVersion, pkgVersion string) string {
	return `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: ` + bundleVersion + `
components:
  redis: { package: redis, version: ` + pkgVersion + ` }
stages:
  - name: middleware
    components: [redis]
upgrade:
  from: [">=2.1.0"]
topologies:
  medium:
    nodes: 3
    place:
      redis: { cluster: { master: 1, replica: 1, sentinel: 1 }, spread: true }
`
}

type upgradeGate struct {
	*fakeAgent
	st           *store.Store
	mu           sync.Mutex
	upgradeRoles []string
	violations   []string
}

func (g *upgradeGate) RunTask(ctx context.Context, in *agentv1.TaskSpec, opts ...grpc.CallOption) (grpc.ServerStreamingClient[agentv1.TaskEvent], error) {
	if p, err := g.st.GetInstalledProduct(ctx, "agora"); err == nil && p.Status == store.ProductStatusUpgrading {
		role := roleOfInstance(in.GetInstance())
		tasks, err := g.st.ListTasks(ctx, "", "")
		if err != nil {
			g.mu.Lock()
			g.violations = append(g.violations, err.Error())
			g.mu.Unlock()
		}
		for _, task := range tasks {
			if task.ID == in.GetTaskId() {
				continue
			}
			other := roleOfInstance(task.Instance)
			if roleRank(other) <= roleRank(role) {
				continue
			}
			if task.Status == store.TaskStatusPending || task.Status == store.TaskStatusRunning {
				g.mu.Lock()
				g.violations = append(g.violations, other+" executable before "+role)
				g.mu.Unlock()
			}
		}
		g.mu.Lock()
		g.upgradeRoles = append(g.upgradeRoles, role)
		g.mu.Unlock()
	}
	return g.fakeAgent.RunTask(ctx, in, opts...)
}

func roleOfInstance(instance string) string {
	switch {
	case strings.Contains(instance, "-replica-"):
		return "replica"
	case strings.Contains(instance, "-sentinel-"):
		return "sentinel"
	default:
		return "master"
	}
}

func countBuiltin(t *testing.T, st *store.Store, builtin string) int {
	t.Helper()
	tasks, err := st.ListTasks(context.Background(), "", "")
	require.NoError(t, err)
	n := 0
	for _, task := range tasks {
		if strings.Contains(string(task.Spec), builtin) {
			n++
		}
	}
	return n
}

func saveFactsIP(t *testing.T, st *store.Store, nodeID, ip string) {
	t.Helper()
	blob, err := proto.Marshal(&agentv1.Facts{
		Os: "linux", Arch: "amd64", Hostname: nodeID,
		Nics: []*agentv1.Nic{{Name: "eth0", Addrs: []string{ip + "/24"}}},
	})
	require.NoError(t, err)
	_, err = st.SaveFacts(context.Background(), nodeID, blob, time.Now())
	require.NoError(t, err)
}
