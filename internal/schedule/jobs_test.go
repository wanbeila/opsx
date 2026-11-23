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

package schedule

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestUnknownBuiltinDoesNotRun(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	var ran bool
	runner := New(st, Options{
		Modules: []string{"backup.run"},
		NodeID:  "n1",
		Exec: func(context.Context, pkgformat.Job) error {
			ran = true
			return nil
		},
	})
	planned := time.Unix(1_700_000_000, 0).UTC()
	require.NoError(t, runner.Save(ctx, []pkgformat.Job{{
		Name:    "cleanup",
		Every:   24 * time.Hour,
		Builtin: "file.prune",
	}}, planned))

	jobs, err := runner.Due(ctx, planned)
	require.EqualError(t, err, "未知模块")
	require.Empty(t, jobs)
	require.False(t, ran)
	require.Equal(t, 0, taskCount(t, st))
}

func TestFailureKeepsInterval(t *testing.T) {
	ctx := context.Background()
	planned := time.Unix(1_700_000_000, 0).UTC()
	now := planned.Add(3 * time.Minute)
	every := time.Hour
	st := openStore(t)
	runner := New(st, Options{
		Modules: []string{"file.prune"},
		NodeID:  "n1",
		Exec: func(context.Context, pkgformat.Job) error {
			return errors.New("run failed")
		},
	})
	require.NoError(t, runner.Save(ctx, []pkgformat.Job{{
		Name:    "cleanup",
		Every:   every,
		Builtin: "file.prune",
	}}, planned))

	_, err := runner.Due(ctx, now)
	require.Error(t, err)

	var nextMS, everyMS int64
	require.NoError(t, st.DB().QueryRowContext(ctx,
		`SELECT next_run, every_ms FROM package_jobs WHERE name = ?`, "cleanup").Scan(&nextMS, &everyMS))
	require.Equal(t, planned.Add(every).UnixMilli(), nextMS)
	require.NotEqual(t, now.UnixMilli(), nextMS)
	require.Equal(t, every.Milliseconds(), everyMS)
	require.Equal(t, 1, taskCount(t, st))
}

func TestApplyRejectsCrontab(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	runner := New(st, Options{Modules: []string{"file.prune"}, NodeID: "n1"})
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte("- name: cleanup\n  every: 24h\n  builtin: file.prune\n  cron: \"0 * * * *\"\n"), &node))
	err := runner.Apply(ctx, node, time.Unix(1_700_000_000, 0).UTC())
	require.EqualError(t, err, "不提供任意 crontab")
	require.Equal(t, 0, jobCount(t, st))
	require.Equal(t, 0, taskCount(t, st))
}

func TestShownListsNameAndNext(t *testing.T) {
	ctx := context.Background()
	planned := time.Unix(1_700_000_000, 0).UTC()
	st := openStore(t)
	runner := New(st, Options{Modules: []string{"file.prune"}, NodeID: "n1"})
	require.NoError(t, runner.Save(ctx, []pkgformat.Job{{
		Name:    "cleanup",
		Every:   time.Hour,
		Builtin: "file.prune",
	}}, planned))
	shown, err := runner.Shown(ctx)
	require.NoError(t, err)
	require.Equal(t, []Shown{{Name: "cleanup", NextRun: planned}}, shown)
}

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "opsx.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func taskCount(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM tasks`).Scan(&n))
	return n
}

func jobCount(t *testing.T, st *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, st.DB().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM package_jobs`).Scan(&n))
	return n
}
