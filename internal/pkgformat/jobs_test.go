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

package pkgformat

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseJobs(t *testing.T) {
	pkg := mustPackage(t, `
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: app, version: 1.0.0, revision: 1 }
jobs:
  - name: cleanup
    every: 24h
    builtin: file.prune
`)
	jobs, err := ParseJobs(pkg.Jobs)
	require.NoError(t, err)
	require.Equal(t, []Job{{
		Name:    "cleanup",
		Every:   24 * time.Hour,
		Builtin: "file.prune",
	}}, jobs)
}

func TestParseJobsRejectsShortInterval(t *testing.T) {
	pkg := mustPackage(t, `
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: app, version: 1.0.0, revision: 1 }
jobs:
  - name: cleanup
    every: 30s
    builtin: file.prune
`)
	jobs, err := ParseJobs(pkg.Jobs)
	require.EqualError(t, err, "定时任务间隔不能小于 1 分钟")
	require.Nil(t, jobs)
}

func TestRejectsCrontab(t *testing.T) {
	cases := []string{
		`
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: app, version: 1.0.0, revision: 1 }
jobs:
  - name: cleanup
    every: 24h
    builtin: file.prune
    cron: "0 * * * *"
`,
		`
apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: app, version: 1.0.0, revision: 1 }
jobs:
  cron: "0 * * * *"
`,
	}
	for _, raw := range cases {
		pkg := mustPackage(t, raw)
		jobs, err := ParseJobs(pkg.Jobs)
		require.EqualError(t, err, "不提供任意 crontab")
		require.Nil(t, jobs)
	}
}

func mustPackage(t *testing.T, raw string) *Package {
	t.Helper()
	pkg, err := ParsePackage([]byte(raw))
	require.NoError(t, err)
	return pkg
}
