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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestPromoteStopsWhenReplicaLags(t *testing.T) {
	svc, st, replicaID := setupPromote(t)
	before := dependentBody(t, st)
	require.Contains(t, before, "10.1.0.1")
	err := svc.PromotePostgres(context.Background(), replicaID, 17<<20)
	require.Error(t, err)
	require.Contains(t, err.Error(), "从库延迟超过 16MiB")
	require.Equal(t, before, dependentBody(t, st))
	require.Equal(t, "replica", memberRole(t, st, replicaID))
	require.Equal(t, 0, countBuiltin(t, st, "systemd.restart"))
}

func TestPromoteLeavesMasterWhenTaskFails(t *testing.T) {
	svc, st, replicaID := setupPromote(t)
	var masterID string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		if m.role == "master" {
			masterID = m.deploymentID
		}
	}
	require.NotEmpty(t, masterID)
	body := dependentBody(t, st)
	svc.SetTaskCreator(&scriptedTasks{st: st, status: store.TaskStatusFailed})
	err := svc.PromotePostgres(context.Background(), replicaID, 1<<20)
	require.Error(t, err)
	require.Equal(t, "master", memberRole(t, st, masterID), "a promote that has not succeeded must leave the old master")
	require.Equal(t, "replica", memberRole(t, st, replicaID))
	require.Equal(t, body, dependentBody(t, st))
	tasks, err := st.ListTasks(context.Background(), "", "")
	require.NoError(t, err)
	var promote int
	for _, task := range tasks {
		if strings.Contains(string(task.Spec), "postgres.promote") && task.Status == store.TaskStatusFailed {
			promote++
		}
	}
	require.Equal(t, 1, promote)
}

func TestDependentHostChangesOnlyAfterPromote(t *testing.T) {
	svc, st, replicaID, appID := setupDependentHost(t)
	before := appConfHash(t, st, appID)
	require.Equal(t, []string{"host=10.1.0.1\n"}, appConfWrites(t, st, "agora-app"))

	var masterID string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		if m.role == "master" {
			masterID = m.deploymentID
		}
	}
	require.NotEmpty(t, masterID)
	svc.SetTaskCreator(&scriptedTasks{st: st, status: store.TaskStatusFailed})
	err := svc.PromotePostgres(context.Background(), replicaID, 1<<20)
	require.Error(t, err)
	require.Equal(t, "master", memberRole(t, st, masterID))
	require.Equal(t, before, appConfHash(t, st, appID))
	require.Equal(t, []string{"host=10.1.0.1\n"}, appConfWrites(t, st, ""))

	svc.SetTaskCreator(&scriptedTasks{st: st, status: store.TaskStatusSucceeded})
	require.NoError(t, svc.PromotePostgres(context.Background(), replicaID, 1<<20))
	require.Equal(t, "master", memberRole(t, st, replicaID))
	writes := appConfWrites(t, st, "")
	require.GreaterOrEqual(t, len(writes), 2)
	require.Equal(t, "host=10.1.0.2\n", writes[0])
	require.Contains(t, writes, "host=10.1.0.1\n")
	sum := sha256.Sum256([]byte("host=10.1.0.2\n"))
	require.Equal(t, hex.EncodeToString(sum[:]), appConfHash(t, st, appID))
	restart := restartUnit(t, st)
	require.Contains(t, restart, "opsx-app.service")
	require.NotContains(t, restart, "host=")
}

func TestDependentUsesOwnProductMaster(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	pg := putStubPackage(t, st, arts, "postgres", "17.5.0", stubOpts{})
	appendPackageYAML(t, st, pg, `
outputs:
  host: "{{ (index .Members.master 0).Node.ip }}"
cluster:
  engine: postgres
  failover: manual
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`)
	app := putStubPackage(t, st, arts, "app", "1.0.0", stubOpts{})
	appendPackageYAML(t, st, app, `
requires:
  db:
    provides: postgres
    version: ">=15"
`)
	setPackageTemplate(t, st, app, "templates/app.conf.tmpl", "host={{ .Deps.db.host }}\n")
	putBundle(t, st, "beta", "1.0.0", productPostgresBundle("beta", "1.0.0", false))
	putBundle(t, st, "alpha", "1.0.0", productPostgresBundle("alpha", "1.0.0", true))
	sessions := fakeSessions{}
	for _, id := range []string{"C", "D"} {
		createNode(t, st, id)
		sessions[id] = &fakeAgent{}
	}
	saveFactsIP(t, st, "C", "10.9.0.1")
	saveFactsIP(t, st, "D", "10.9.0.2")
	svc := newTestService(t, st, sessions)
	_, err := svc.Install(context.Background(), "beta", "1.0.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		sessions[id] = &fakeAgent{}
	}
	saveFactsIP(t, st, "A", "10.1.0.1")
	saveFactsIP(t, st, "B", "10.1.0.2")
	_, err = svc.Install(context.Background(), "alpha", "1.0.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	require.Equal(t, []string{"host=10.1.0.1\n"}, appConfWrites(t, st, "alpha-app"))
}

func TestReplicaBindsOwnProductMaster(t *testing.T) {
	st := openStore(t)
	arts := newArts(t, st)
	pg := putStubPackage(t, st, arts, "postgres", "17.5.0", stubOpts{})
	appendPackageYAML(t, st, pg, `
outputs:
  host: "{{ (index .Members.master 0).Node.ip }}"
cluster:
  engine: postgres
  failover: manual
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`)
	redis := putStubPackage(t, st, arts, "redis", "7.2.0", stubOpts{})
	appendPackageYAML(t, st, redis, `
requires:
  db:
    provides: postgres
    version: ">=15"
cluster:
  engine: redis
  roles:
    master: { count: 1 }
    replica: { count: 1 }
`)
	setPackageTemplate(t, st, redis, "templates/app.conf.tmpl", "host={{ .Deps.db.host }}\n")
	putBundle(t, st, "beta", "1.0.0", productPostgresBundle("beta", "1.0.0", false))
	putBundle(t, st, "alpha", "1.0.0", redisBindsPostgresBundle("alpha", "1.0.0"))
	sessions := fakeSessions{}
	for _, id := range []string{"C", "D"} {
		createNode(t, st, id)
		sessions[id] = &fakeAgent{}
	}
	saveFactsIP(t, st, "C", "10.9.0.1")
	saveFactsIP(t, st, "D", "10.9.0.2")
	svc := newTestService(t, st, sessions)
	_, err := svc.Install(context.Background(), "beta", "1.0.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		sessions[id] = &fakeAgent{}
	}
	saveFactsIP(t, st, "A", "10.1.0.1")
	saveFactsIP(t, st, "B", "10.1.0.2")
	_, err = svc.Install(context.Background(), "alpha", "1.0.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	require.Equal(t, []string{"host=10.1.0.1\n"}, appConfWrites(t, st, "alpha-redis-replica-0"))
}

func TestPromoteRewritesDependents(t *testing.T) {
	svc, st, replicaID := setupPromote(t)
	err := svc.PromotePostgres(context.Background(), replicaID, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "master", memberRole(t, st, replicaID))
	var oldMaster string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		if m.deploymentID != replicaID && m.role == "replica" {
			oldMaster = m.deploymentID
		}
	}
	require.NotEmpty(t, oldMaster)
	body := dependentBody(t, st)
	require.Contains(t, body, "10.1.0.2")
	require.NotContains(t, body, "10.1.0.1")
	require.Equal(t, 1, countBuiltin(t, st, "systemd.restart"))
	require.Equal(t, 1, countBuiltin(t, st, "postgres.promote"))
	tasks, err := st.ListTasks(context.Background(), "", "")
	require.NoError(t, err)
	var args string
	for _, task := range tasks {
		if !strings.Contains(string(task.Spec), "systemd.restart") {
			continue
		}
		var steps []struct {
			Module string `json:"module"`
			Args   []byte `json:"args"`
		}
		require.NoError(t, json.Unmarshal(task.Spec, &steps))
		for _, step := range steps {
			if step.Module == "systemd.restart" {
				args = string(step.Args)
			}
		}
	}
	require.Contains(t, args, "opsx-app.service")
	require.NotContains(t, args, "host=")
}

func setupPromote(t *testing.T) (*Service, *store.Store, string) {
	t.Helper()
	st := openStore(t)
	arts := newArts(t, st)
	pg := putStubPackage(t, st, arts, "postgres", "17.5.0", stubOpts{})
	appendPackageYAML(t, st, pg, `
outputs:
  host: "{{ (index .Members.master 0).Node.ip }}"
cluster:
  engine: postgres
  failover: manual
  roles:
    master: { count: 1 }
    replica: { count: 1 }
hooks:
  promote: { builtin: postgres.promote }
`)
	putStubPackage(t, st, arts, "app", "1.0.0", stubOpts{})
	putBundle(t, st, "agora", "2.3.0", promoteBundle)
	sessions := fakeSessions{}
	ips := map[string]string{"A": "10.1.0.1", "B": "10.1.0.2"}
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		saveFactsIP(t, st, id, ips[id])
		sessions[id] = &fakeAgent{}
	}
	svc := newTestService(t, st, sessions)
	_, err := svc.Install(context.Background(), "agora", "2.3.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	var replicaID string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		if m.role == "replica" {
			replicaID = m.deploymentID
		}
	}
	require.NotEmpty(t, replicaID)
	return svc, st, replicaID
}

func setupDependentHost(t *testing.T) (*Service, *store.Store, string, string) {
	t.Helper()
	st := openStore(t)
	arts := newArts(t, st)
	pg := putStubPackage(t, st, arts, "postgres", "17.5.0", stubOpts{})
	appendPackageYAML(t, st, pg, `
outputs:
  host: "{{ (index .Members.master 0).Node.ip }}"
cluster:
  engine: postgres
  failover: manual
  roles:
    master: { count: 1 }
    replica: { count: 1 }
hooks:
  promote: { builtin: postgres.promote }
`)
	app := putStubPackage(t, st, arts, "app", "1.0.0", stubOpts{})
	appendPackageYAML(t, st, app, `
requires:
  db:
    provides: postgres
    version: ">=15"
`)
	setPackageTemplate(t, st, app, "templates/app.conf.tmpl", "host={{ .Deps.db.host }}\n")
	putBundle(t, st, "agora", "2.3.0", promoteBundle)
	sessions := fakeSessions{}
	ips := map[string]string{"A": "10.1.0.1", "B": "10.1.0.2"}
	for _, id := range []string{"A", "B"} {
		createNode(t, st, id)
		saveFactsIP(t, st, id, ips[id])
		sessions[id] = &fakeAgent{}
	}
	svc := newTestService(t, st, sessions)
	_, err := svc.Install(context.Background(), "agora", "2.3.0", InstallOptions{Topology: "pair"})
	require.NoError(t, err)
	var replicaID string
	for _, m := range listClusterMembers(t, st, "agora", "postgres") {
		if m.role == "replica" {
			replicaID = m.deploymentID
		}
	}
	require.NotEmpty(t, replicaID)
	return svc, st, replicaID, deploymentByName(t, st, "agora-app").ID
}

func setPackageTemplate(t *testing.T, st *store.Store, id, key, content string) {
	t.Helper()
	rec, err := st.GetPackage(context.Background(), id)
	require.NoError(t, err)
	var templates map[string]string
	require.NoError(t, json.Unmarshal(rec.Templates, &templates))
	templates[key] = content
	raw, err := json.Marshal(templates)
	require.NoError(t, err)
	rec.Templates = raw
	require.NoError(t, st.PutPackage(context.Background(), rec))
}

func appConfWrites(t *testing.T, st *store.Store, instance string) []string {
	t.Helper()
	tasks, err := st.ListTasks(context.Background(), "", "")
	require.NoError(t, err)
	var out []string
	for _, task := range tasks {
		if instance != "" && task.Instance != instance {
			continue
		}
		var steps []struct {
			Module string `json:"module"`
			Args   []byte `json:"args"`
		}
		require.NoError(t, json.Unmarshal(task.Spec, &steps))
		for _, step := range steps {
			if step.Module != "file.write" {
				continue
			}
			var args struct {
				Path    string `json:"path"`
				Content string `json:"content"`
			}
			require.NoError(t, json.Unmarshal(step.Args, &args))
			if strings.HasSuffix(args.Path, "app.conf") && strings.HasPrefix(args.Content, "host=") {
				out = append(out, args.Content)
			}
		}
	}
	return out
}

func appConfHash(t *testing.T, st *store.Store, depID string) string {
	t.Helper()
	files, err := st.ListExpectedFiles(context.Background(), depID, "")
	require.NoError(t, err)
	for _, f := range files {
		if strings.HasSuffix(f.Path, "app.conf") {
			return f.SHA256
		}
	}
	t.Fatalf("deployment %s has no expected app.conf", depID)
	return ""
}

func restartUnit(t *testing.T, st *store.Store) string {
	t.Helper()
	tasks, err := st.ListTasks(context.Background(), "", "")
	require.NoError(t, err)
	for _, task := range tasks {
		if !strings.Contains(string(task.Spec), "systemd.restart") {
			continue
		}
		var steps []struct {
			Module string `json:"module"`
			Args   []byte `json:"args"`
		}
		require.NoError(t, json.Unmarshal(task.Spec, &steps))
		for _, step := range steps {
			if step.Module == "systemd.restart" {
				return string(step.Args)
			}
		}
	}
	return ""
}

func dependentBody(t *testing.T, st *store.Store) string {
	t.Helper()
	dep := deploymentByName(t, st, "agora-app")
	var body string
	require.NoError(t, st.DB().QueryRow(
		`SELECT body FROM cluster_rendered WHERE deployment_id = ?`, dep.ID,
	).Scan(&body))
	return body
}

// scriptedTasks records a task at a terminal status and does not talk to an agent.
type scriptedTasks struct {
	st     *store.Store
	status string
}

func (s *scriptedTasks) Create(ctx context.Context, nodeID, instance string, steps []*agentv1.Step) (store.Task, error) {
	spec, err := json.Marshal(steps)
	if err != nil {
		return store.Task{}, err
	}
	u, err := uuid.NewV7()
	if err != nil {
		return store.Task{}, err
	}
	now := time.Now()
	task := store.Task{
		ID: u.String(), NodeID: nodeID, Instance: instance,
		Status: s.status, Spec: spec, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.st.CreateTask(ctx, task); err != nil {
		return store.Task{}, err
	}
	return task, nil
}

func memberRole(t *testing.T, st *store.Store, depID string) string {
	t.Helper()
	var role string
	require.NoError(t, st.DB().QueryRow(
		`SELECT role FROM cluster_members WHERE deployment_id = ?`, depID,
	).Scan(&role))
	return role
}

func productPostgresBundle(name, version string, withApp bool) string {
	components := "  postgres: { package: postgres, version: 17.5.0 }\n"
	stages := "  - name: middleware\n    components: [postgres]\n"
	place := "      postgres: { cluster: { master: 1, replica: 1 }, spread: true }\n"
	bindings := ""
	if withApp {
		components += "  app: { package: app, version: 1.0.0 }\n"
		stages += "  - name: app\n    components: [app]\n"
		place += "      app: { count: 1 }\n"
		bindings = "bindings:\n  app:\n    db: postgres\n"
	}
	return `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: ` + name + `
  version: ` + version + `
components:
` + components + bindings + `stages:
` + stages + `topologies:
  pair:
    nodes: 2
    place:
` + place
}

func redisBindsPostgresBundle(name, version string) string {
	return `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: ` + name + `
  version: ` + version + `
components:
  postgres: { package: postgres, version: 17.5.0 }
  redis: { package: redis, version: 7.2.0 }
bindings:
  redis:
    db: postgres
stages:
  - name: middleware
    components: [postgres]
  - name: data
    components: [redis]
topologies:
  pair:
    nodes: 2
    place:
      postgres: { cluster: { master: 1, replica: 1 }, spread: true }
      redis: { cluster: { master: 1, replica: 1 }, spread: true }
`
}

const promoteBundle = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Bundle
metadata:
  name: agora
  version: 2.3.0
components:
  postgres: { package: postgres, version: 17.5.0 }
  app: { package: app, version: 1.0.0 }
bindings:
  app:
    db: postgres
stages:
  - name: middleware
    components: [postgres]
  - name: app
    components: [app]
topologies:
  pair:
    nodes: 2
    place:
      postgres: { cluster: { master: 1, replica: 1 }, spread: true }
      app: { count: 1 }
`
