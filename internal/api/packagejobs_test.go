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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/schedule"
)

func TestListPackageJobsShowsNameAndNext(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	planned := time.Unix(1_700_000_000, 0).UTC()
	runner := schedule.New(st, schedule.Options{Modules: []string{"file.prune"}, NodeID: "n1"})
	require.NoError(t, runner.Save(context.Background(), []pkgformat.Job{{
		Name: "cleanup", Every: time.Hour, Builtin: "file.prune",
	}}, planned))

	req := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/package-jobs", nil), sess)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	var body struct {
		Jobs []struct {
			Name    string `json:"name"`
			NextRun string `json:"next_run"`
		} `json:"jobs"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, []struct {
		Name    string `json:"name"`
		NextRun string `json:"next_run"`
	}{{Name: "cleanup", NextRun: planned.Format(time.RFC3339)}}, body.Jobs)
	require.NotContains(t, w.Body.String(), "cron")
}

func TestPackageJobsRejectCron(t *testing.T) {
	st := openTestStore(t)
	h := NewRouter(st, RouterOptions{CSRFEnabled: true})
	sess := newSession(t, st)
	body := `{"name":"cleanup","every":"24h","builtin":"file.prune","cron":"0 * * * *"}`
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/package-jobs", strings.NewReader(body)), sess)
	req.Header.Set("Content-Type", "application/json")
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "不提供任意 crontab")

	var n int
	require.NoError(t, st.DB().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM package_jobs`).Scan(&n))
	require.Equal(t, 0, n)
}
