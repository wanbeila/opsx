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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/instancebackup"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

func TestTasksBaselineAlertsAndStoreRBACScopeEnforcement(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	taskSvc := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: taskSvc})

	// Seed nodes in two groups.
	createTestNode(t, st, testAPINode("node-prod", store.StatusOnline, "prod"))
	createTestNode(t, st, testAPINode("node-stage", store.StatusOnline, "staging"))

	// Seed tasks on both nodes.
	step := []*agentv1.Step{{Id: "s1", IdempotencyKey: "k1", Module: "health.wait", Args: []byte(`{}`)}}
	tProd, err := taskSvc.Create(ctx, "node-prod", "inst-prod", step)
	require.NoError(t, err)
	tStage, err := taskSvc.Create(ctx, "node-stage", "inst-stage", step)
	require.NoError(t, err)

	// Create a staging-scoped ops user and an auditor user.
	hash, err := auth.HashPassword("StrongPass!2026")
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(ctx, store.User{
		Username: "stage-ops", PasswordHash: hash, Role: "ops",
		Scope: authz.Scope{Groups: []string{"staging"}}, CreatedAt: time.Now(),
	}))
	require.NoError(t, st.CreateUser(ctx, store.User{
		Username: "auditor-1", PasswordHash: hash, Role: "auditor", CreatedAt: time.Now(),
	}))

	stageSess, err := auth.CreateSession(ctx, st, "stage-ops")
	require.NoError(t, err)
	auditorSess, err := auth.CreateSession(ctx, st, "auditor-1")
	require.NoError(t, err)

	// 1. Scoped ops user sees only staging tasks in GET /tasks.
	w := doAuthedJSON(t, h, stageSess, http.MethodGet, "/api/v1/tasks", nil)
	require.Equal(t, http.StatusOK, w.Code)
	var listResp struct {
		Tasks []taskView `json:"tasks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &listResp))
	require.Len(t, listResp.Tasks, 1)
	require.Equal(t, tStage.ID, listResp.Tasks[0].ID)

	// 2. Scoped ops user gets 404 on out-of-scope GET /tasks/{prodID} and POST /tasks/{prodID}/cancel.
	w = doAuthedJSON(t, h, stageSess, http.MethodGet, "/api/v1/tasks/"+tProd.ID, nil)
	require.Equal(t, http.StatusNotFound, w.Code)
	w = doAuthedJSON(t, h, stageSess, http.MethodPost, "/api/v1/tasks/"+tProd.ID+"/cancel", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// 3. Auditor gets 403 on alert-channels, alert-silences, and baseline/params.
	for _, p := range []string{"/api/v1/alert-channels", "/api/v1/alert-silences", "/api/v1/baseline/params?node_id=node-prod"} {
		w = doAuthedJSON(t, h, auditorSess, http.MethodGet, p, nil)
		require.Equal(t, http.StatusForbidden, w.Code, "path %s", p)
	}

	// 4. Scoped ops user gets 404 on out-of-scope baseline/params.
	w = doAuthedJSON(t, h, stageSess, http.MethodGet, "/api/v1/baseline/params?node_id=node-prod", nil)
	require.Equal(t, http.StatusNotFound, w.Code)

	// 5. Enrollment-only session is rejected on /api/v1/store/spec.
	enrollSess, err := auth.CreateEnrollSession(ctx, st, "stage-ops")
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/store/spec", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: enrollSess.ID})
	wRec := httptest.NewRecorder()
	h.ServeHTTP(wRec, req)
	require.Equal(t, http.StatusForbidden, wRec.Code)
}

func TestBackupScope(t *testing.T) {
	st := openTestStore(t)
	ctx := t.Context()
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "restricted"}))
	for _, id := range []string{"prod", "stage", "other", "unsupported", "outside-env"} {
		env := "default"
		if id == "outside-env" {
			env = "restricted"
		}
		group := "stage"
		if id == "prod" {
			group = "prod"
		}
		createTestNode(t, st, testAPINode(id, store.StatusOnline, group))
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: id, Name: "pg-" + id, Environment: env}))
		require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: id, NodeID: id}))
		_, err := st.DB().Exec(`INSERT INTO backup_schedules(id,deployment,every_ms,keep,dest_kind,dest_path,deployment_id,node_id,package_id,database_name) VALUES(?,?,60000,1,'local','unused',?,?,'pkg','app')`, id, id, id, id)
		require.NoError(t, err)
	}
	// Archived source differs from the current schedule. Legacy rows have no source.
	_, err := st.DB().Exec(`INSERT INTO instance_backups(id,schedule_id,path,sha256,created_at,kind,deployment_id,node_id,package_id,database_name)
        VALUES ('private','stage','unused','abc',1,'postgres_custom','prod','prod','pkg','app'),
               ('legacy','stage','unused','abc',1,'metadata','','','','')`)
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(ctx, store.User{Username: "release-stage", Role: "release", PasswordHash: []byte("test"), CreatedAt: time.Now(),
		Scope: authz.Scope{Groups: []string{"stage"}, Deployments: []string{"stage", "prod", "unsupported", "outside-env"}, Envs: []string{"default"}}}))
	sess, err := auth.CreateSession(ctx, st, "release-stage")
	require.NoError(t, err)
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0700))
	svc := instancebackup.New(st, instancebackup.Options{ArchiveRoot: root, Resolve: func(ctx context.Context, id string) (instancebackup.Source, error) {
		if id != "stage" && id != "unsupported" {
			t.Fatalf("resolved out-of-scope source %q", id)
		}
		if id == "unsupported" {
			return instancebackup.Source{}, errors.New("sensitive configuration error")
		}
		return instancebackup.Source{DeploymentID: id, NodeID: id, PackageID: "pkg", Database: "app", Identity: "identity-" + id, ReleaseDir: "/srv/apps/" + id}, nil
	}})
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, InstanceBackups: svc})
	const base = "/api/v1/instance-backups"
	w := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/nodes", nil)
	require.Equal(t, http.StatusForbidden, w.Code)
	w = doAuthedJSON(t, h, sess, http.MethodGet, base+"/sources", nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.JSONEq(t, `{"sources":[{"deployment_id":"stage","name":"pg-stage","node_id":"stage","database":"app","package_id":"pkg"}]}`, w.Body.String())
	w = doAuthedJSON(t, h, sess, http.MethodGet, base+"/schedules", nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var list struct{ Schedules []instanceBackupScheduleView }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
	require.Len(t, list.Schedules, 2)
	require.Equal(t, "stage", list.Schedules[0].ID)
	require.Equal(t, "unsupported", list.Schedules[1].ID)
	w = doAuthedJSON(t, h, sess, http.MethodGet, base+"?schedule_id=stage", nil)
	require.Equal(t, http.StatusOK, w.Code)
	require.JSONEq(t, `{"backups":[]}`, w.Body.String())
	// An earlier archive stays accessible after its schedule is repointed.
	const id = "00000000-0000-7000-8000-000000000001"
	file := filepath.Join(root, id+".dump")
	body := []byte("PGDMP\x01\x0f\x00\x04\x08\x01payload")
	require.NoError(t, os.WriteFile(file, body, 0600))
	_, err = st.DB().Exec(`INSERT INTO instance_backups(id,schedule_id,path,sha256,created_at,kind,deployment_id,node_id,package_id,database_name,dest_kind,size_bytes)
        VALUES (?,'prod',?,?,2,'postgres_custom','stage','stage','pkg','app','local',?)`, id, file, fmt.Sprintf("%x", sha256.Sum256(body)), len(body))
	require.NoError(t, err)
	w = doAuthedJSON(t, h, sess, http.MethodPost, base+"/"+id+"/verify", nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	for _, suffix := range []string{"/schedules/prod/run", "/private/verify", "/private/restore", "/legacy/restore"} {
		w = doAuthedJSON(t, h, sess, http.MethodPost, base+suffix, nil)
		require.Equal(t, http.StatusForbidden, w.Code, suffix)
	}
	for _, pair := range [][2]string{{"prod", "stage"}, {"stage", "prod"}, {"stage", "other"}, {"stage", "stage"}} {
		w = doAuthedJSON(t, h, sess, http.MethodPost, base+"/schedules", map[string]any{"id": pair[0], "deployment": pair[1], "keep": 1, "every_seconds": 60, "dest_path": t.TempDir()})
		if pair[0] == "stage" && pair[1] == "stage" {
			require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
			continue
		}
		require.Equal(t, http.StatusForbidden, w.Code, pair)
	}
	w = doAuthedJSON(t, h, sess, http.MethodPost, base+"/schedules", map[string]any{"id": "unsafe", "deployment": "stage", "keep": 1, "every_seconds": 60, "dest_path": t.TempDir(), "command": "arbitrary"})
	require.Equal(t, http.StatusBadRequest, w.Code)
	w = doAuthedJSON(t, h, sess, http.MethodDelete, base+"/schedules/prod", nil)
	require.Equal(t, http.StatusForbidden, w.Code)
	sch, err := svc.GetSchedule(ctx, "prod")
	require.NoError(t, err)
	require.Equal(t, "prod", sch.Deployment)
	approvals, err := st.ListApprovals(ctx)
	require.NoError(t, err)
	require.Empty(t, approvals)
}

func TestBackupTaskDeploymentScope(t *testing.T) {
	st := openTestStore(t)
	ctx := t.Context()
	createTestNode(t, st, testAPINode("n", store.StatusOnline, "shared"))
	for _, id := range []string{"allowed", "other"} {
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: id, Name: "pg-" + id}))
	}
	tasks := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: tasks})
	session := func(name string, scope authz.Scope) *auth.Session {
		require.NoError(t, st.CreateUser(ctx, store.User{Username: name, Role: "ops", PasswordHash: []byte("test"), CreatedAt: time.Now(), Scope: scope}))
		sess, err := auth.CreateSession(ctx, st, name)
		require.NoError(t, err)
		return sess
	}
	shared := []string{"shared"}
	allowed := session("owner", authz.Scope{Groups: shared, Deployments: []string{"allowed"}})
	denied := []*auth.Session{
		session("same-group", authz.Scope{Groups: shared, Deployments: []string{"other"}}),
		session("deployment-only", authz.Scope{Deployments: []string{"other"}}),
		session("wrong-group", authz.Scope{Groups: []string{"outside"}, Deployments: []string{"allowed"}}),
	}
	const base = "/api/v1/tasks"
	svc := instancebackup.New(st, instancebackup.Options{
		MasterKey:      &seal.Key{1},
		RegisterCancel: tasks.RegisterLocalCancel,
		ArchiveRoot:    filepath.Join(t.TempDir(), instancebackup.PostgresDestination),
		Resolve: func(context.Context, string) (instancebackup.Source, error) {
			return instancebackup.Source{DeploymentID: "allowed", NodeID: "n", PackageID: "pkg", Database: "app", Identity: "identity", ReleaseDir: "/apps/pg-allowed"}, nil
		},
		CheckDump: func(context.Context, instancebackup.Source, io.Reader) error { return nil },
		Dump: func(work context.Context, _ instancebackup.Source, _ io.Writer) error {
			rows, err := st.ActiveTasksByNode(ctx, "n")
			require.NoError(t, err)
			require.Len(t, rows, 1)
			path := base + "/" + rows[0].ID
			for _, sess := range denied {
				w := doAuthedJSON(t, h, sess, http.MethodGet, base, nil)
				require.Equal(t, http.StatusOK, w.Code)
				require.JSONEq(t, `{"tasks":[]}`, w.Body.String())
				require.Equal(t, http.StatusNotFound, doAuthedJSON(t, h, sess, http.MethodGet, path, nil).Code)
				require.Equal(t, http.StatusNotFound, doAuthedJSON(t, h, sess, http.MethodPost, path+"/cancel", nil).Code)
				require.NoError(t, work.Err())
			}
			require.Contains(t, doAuthedJSON(t, h, allowed, http.MethodGet, base+"?node_id=n", nil).Body.String(), rows[0].ID)
			require.Equal(t, http.StatusOK, doAuthedJSON(t, h, allowed, http.MethodGet, path, nil).Code)
			require.Equal(t, http.StatusNoContent, doAuthedJSON(t, h, allowed, http.MethodPost, path+"/cancel", nil).Code)
			return work.Err()
		},
	})
	sch := instancebackup.Schedule{ID: "daily", Deployment: "allowed", Every: time.Minute, Keep: 1, Dest: instancebackup.Dest{Kind: "local", Path: instancebackup.PostgresDestination}}
	require.NoError(t, svc.SaveSchedule(ctx, sch, true))
	_, err := svc.Run(ctx, sch.ID, time.Now())
	require.ErrorIs(t, err, context.Canceled)
}

func TestTaskCancelBeforePublication(t *testing.T) {
	st := openTestStore(t)
	ctx := t.Context()
	tasks := task.NewService(st, offlineSessions{}, nil)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, Tasks: tasks})
	require.NoError(t, st.CreateUser(ctx, store.User{Username: "tester", Role: "ops", PasswordHash: []byte("test"), CreatedAt: time.Now()}))
	sess, err := auth.CreateSession(ctx, st, "tester")
	require.NoError(t, err)
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	defer tasks.RegisterLocalCancel("unpublished", cancel)()
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/tasks/unpublished/cancel", nil)
	require.Equal(t, http.StatusNotFound, w.Code)
	require.NoError(t, work.Err())
}

func TestMySQLBackupScope(t *testing.T) {
	ctx, st := t.Context(), openTestStore(t)
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "restricted"}))
	for _, env := range []string{"default", "restricted"} {
		createTestNode(t, st, testAPINode(env, store.StatusOnline, "stage"))
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: env, Name: "mysql-" + env, Environment: env, PackageID: builtin.MySQLPackageID, Runtime: "compose"}))
		require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: env, NodeID: env, Status: store.DeploymentNodeStatusRunning}))
	}
	require.NoError(t, st.CreateUser(ctx, store.User{Username: "release-stage", Role: "release", PasswordHash: []byte("test"), CreatedAt: time.Now(), Scope: authz.Scope{Envs: []string{"default"}}}))
	sess, err := auth.CreateSession(ctx, st, "release-stage")
	require.NoError(t, err)
	svc := instancebackup.New(st, instancebackup.Options{
		Resolve: func(ctx context.Context, id string) (instancebackup.Source, error) {
			require.Equal(t, "default", id, "must check scope before opening managed credentials")
			return instancebackup.Source{DeploymentID: id, NodeID: id, PackageID: builtin.MySQLPackageID, Database: "sales_1", Identity: "private", DataDir: "/srv/data", ReleaseDir: "/apps/mysql"}, nil
		},
		ArchiveKind: func(id string) (string, error) {
			require.Equal(t, builtin.MySQLPackageID, id)
			return instancebackup.KindMySQLSQL, nil
		},
	})
	h := NewRouter(st, RouterOptions{CSRFEnabled: true, InstanceBackups: svc})
	const base = "/api/v1/instance-backups"
	w := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/nodes", nil)
	require.Equal(t, http.StatusForbidden, w.Code)
	w = doAuthedJSON(t, h, sess, http.MethodGet, base+"/sources", nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.JSONEq(t, `{"sources":[{"deployment_id":"default","node_id":"default","name":"mysql-default","database":"sales_1","package_id":"mysql-8.0.40-1"}]}`, w.Body.String())
	w = doAuthedJSON(t, h, sess, http.MethodPost, base+"/schedules", map[string]any{"id": "daily", "deployment": "restricted", "keep": 1, "every_seconds": 60, "dest_path": instancebackup.PostgresDestination})
	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
}

func TestMySQLBackupPackageScriptApproval(t *testing.T) {
	ctx, st := t.Context(), openTestStore(t)
	require.NoError(t, builtin.Register(ctx, st))
	h, _, _ := newDeploymentTestRouter(t, st, offlineSessions{})
	sess := newSession(t, st)
	for _, runtime := range []string{"compose", "systemd"} {
		require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: runtime, Name: "mysql-" + runtime, PackageID: builtin.MySQLPackageID, Runtime: runtime, Targets: `{"nodes":["n1"]}`}))
		w := postTask(t, h, sess, "/api/v1/deployments/"+runtime+"/deploy", nil)
		require.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
		require.Contains(t, w.Body.String(), `"approval_required":true`)
	}
	approvals, err := st.ListApprovals(ctx)
	require.NoError(t, err)
	require.Len(t, approvals, 2)
	for _, rec := range approvals {
		require.Equal(t, "package.script", rec.Operation)
		require.Equal(t, "pending", rec.Status)
	}
}

func TestRedisRestoreScope(t *testing.T) {
	testIsolatedRestoreScope(t, builtin.RedisPackageID, "redis_rdb", "all", "target_instance")
}

func TestAppRestoreScope(t *testing.T) {
	testIsolatedRestoreScope(t, builtin.NginxPackageID, "app_tar", "nginx_bind", "target_copy")
}

func testIsolatedRestoreScope(t *testing.T, pkg, kind, scope, field string) {
	t.Helper()
	ctx, st := t.Context(), openTestStore(t)
	createTestNode(t, st, testAPINode("n", store.StatusOnline, "blue"))
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "d", Name: "cache", PackageID: pkg}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "d", NodeID: "n"}))
	_, err := st.DB().Exec(`INSERT INTO instance_backups(id, schedule_id, path, sha256, created_at, kind, deployment_id, node_id, package_id, database_name, source_identity, dest_kind)
		VALUES ('copy', 'deleted', 'private', 'abc', 123, ?, 'd', 'n', ?, ?, 'identity', 'local')`, kind, pkg, scope)
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(ctx, store.User{Username: "other", Role: "ops", PasswordHash: []byte("test"), Scope: authz.Scope{Groups: []string{"red"}}}))
	sess, err := auth.CreateSession(ctx, st, "other")
	require.NoError(t, err)
	h := NewRouter(st, RouterOptions{InstanceBackups: instancebackup.New(st, instancebackup.Options{})})
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/instance-backups/copy/restore", map[string]string{field: "drill-01"})
	require.Equal(t, http.StatusForbidden, w.Code)
	require.NotContains(t, w.Body.String(), "private")
	rows, err := st.ListApprovals(ctx)
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestLifecycleDeploymentViewScope(t *testing.T) {
	ctx, st := t.Context(), openTestStore(t)
	h, _, _ := newDeploymentTestRouter(t, st, offlineSessions{})
	admin := newSession(t, st)
	reader := sessionFor(t, st, "reader", "ops", authz.Scope{Groups: []string{"blue"}, Deployments: []string{"d"}})
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "d", Name: "app", Runtime: "compose"}))
	for _, group := range []string{"blue", "red"} {
		createTestNode(t, st, testAPINode(group, store.StatusOffline, group))
		require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "d", NodeID: group, ReleaseDir: "/opt/app", Status: "running"}))
	}
	const base = "/api/v1/deployments"
	w := postTask(t, h, admin, base+"/d/actions", map[string]any{"action": "stop"})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var result struct{ Results []deploymentActionNodeResult }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Len(t, result.Results, 2)
	for _, res := range result.Results {
		require.NotEmpty(t, res.TaskID)
	}
	for _, path := range []string{base, base + "/d"} {
		t.Run(path, func(t *testing.T) {
			w := getTask(t, h, reader, path)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			type view struct{ Nodes []map[string]any }
			var dep view
			if path == base {
				var list struct{ Deployments []view }
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &list))
				require.Len(t, list.Deployments, 1)
				dep = list.Deployments[0]
			} else {
				require.NoError(t, json.Unmarshal(w.Body.Bytes(), &dep))
			}
			require.Len(t, dep.Nodes, 2)
			blue, red := dep.Nodes[0], dep.Nodes[1]
			require.Equal(t, "blue", blue["node_id"])
			require.Equal(t, result.Results[0].TaskID, blue["lifecycle_task_id"])
			require.Equal(t, "stop", blue["lifecycle_action"])
			require.Equal(t, "pending", blue["lifecycle_status"])
			require.Equal(t, "red", red["node_id"])
			require.Equal(t, "running", red["status"])
			for _, key := range []string{"lifecycle_task_id", "lifecycle_action", "lifecycle_status"} {
				require.NotContains(t, red, key)
			}
		})
	}
}

func TestLifecycleApprovalScope(t *testing.T) {
	st := openTestStore(t)
	ctx := t.Context()
	h := NewRouter(st, RouterOptions{Tasks: task.NewService(st, offlineSessions{}, nil)})
	createTestNode(t, st, testAPINode("a", store.StatusOffline, "blue"))
	require.NoError(t, st.CreateEnvironment(ctx, store.Environment{Name: "prod"}))
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{ID: "one", Name: "one", Runtime: "compose", Environment: "prod"}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{DeploymentID: "one", NodeID: "a", Status: "running", ReleaseDir: "/opt/app"}))
	scope := authz.Scope{Groups: []string{"blue"}, Envs: []string{"prod"}, Deployments: []string{"one"}}
	owner := sessionFor(t, st, "owner", "release", scope)
	reviewer := sessionFor(t, st, "reviewer", "release", scope)
	ops := sessionFor(t, st, "ops", "ops", scope)
	const uninstall = `{"action":"uninstall"}`
	for _, policy := range []string{"", "deployment.delete"} {
		require.NoError(t, st.PutSetting(ctx, store.ApprovalOperationsSetting, policy))
		w := postLifecycleApproval(t, h, ops, "one", uninstall, "")
		require.Equal(t, 403, w.Code, w.Body.String())
	}
	require.Empty(t, listApprovals(t, h, ops))
	w := postLifecycleApproval(t, h, owner, "one", uninstall, "")
	require.Equal(t, 202, w.Code, w.Body.String())
	id := decodeApproval(t, w).ID
	request, err := st.GetApproval(ctx, id)
	require.NoError(t, err)
	approve := func(sess *auth.Session) int {
		return postWithApproval(t, h, sess, "/api/v1/approvals/"+id+"/approve", "").Code
	}
	for i, outside := range []authz.Scope{
		{Groups: []string{"green"}}, {Envs: []string{"test"}}, {Deployments: []string{"two"}},
	} {
		other := sessionFor(t, st, fmt.Sprintf("outside%d", i), "release", outside)
		require.Equal(t, 403, postApproval(t, h, other, "deployment.delete", request.Payload).Code)
		require.Empty(t, listApprovals(t, h, other))
		require.Equal(t, 403, approve(other))
		require.Equal(t, 404, postLifecycleApproval(t, h, other, "one", uninstall, "").Code)
	}
	wrong := authz.Scope{Groups: []string{"green"}}
	require.NoError(t, st.UpdateUserRole(ctx, owner.Username, "release", wrong))
	require.Equal(t, 403, approve(reviewer))
	require.NoError(t, st.UpdateUserRole(ctx, owner.Username, "release", scope))
	require.Len(t, listApprovals(t, h, reviewer), 1)
	require.Equal(t, 200, approve(reviewer))
	_, err = st.DB().Exec("UPDATE users SET expires_at=1 WHERE username=?", reviewer.Username)
	require.NoError(t, err)
	require.Equal(t, 403, postLifecycleApproval(t, h, owner, "one", uninstall, id).Code)
	_, err = st.DB().Exec("UPDATE users SET expires_at=NULL WHERE username=?", reviewer.Username)
	require.NoError(t, err)
	require.NoError(t, st.UpdateUserRole(ctx, reviewer.Username, "release", wrong))
	require.Equal(t, 403, postLifecycleApproval(t, h, owner, "one", uninstall, id).Code)
	rec, err := st.GetApproval(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "approved", rec.Status)
	w = postLifecycleApproval(t, h, ops, "one", `{"action":"stop"}`, "")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "task_id")
}
