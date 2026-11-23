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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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
