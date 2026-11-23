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
	"encoding/json"
	"net/http"
	"time"

	"github.com/suaniao-tech/opsx/internal/schedule"
	"github.com/suaniao-tech/opsx/internal/store"
)

func listPackageJobsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		shown, err := schedule.New(st, schedule.Options{}).Shown(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "list package jobs")
			return
		}
		jobs := make([]map[string]string, 0, len(shown))
		for _, row := range shown {
			jobs = append(jobs, map[string]string{
				"name":     row.Name,
				"next_run": row.NextRun.UTC().Format(time.RFC3339),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
	}
}

// rejectPackageJobCron refuses a request that carries a cron field and
// never writes a schedule row. Package jobs are declared in the package,
// not created from the UI.
func rejectPackageJobCron(w http.ResponseWriter, r *http.Request) {
	var body any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "无法读取请求")
		return
	}
	if containsCronField(body) {
		writeError(w, http.StatusBadRequest, "不提供任意 crontab")
		return
	}
	writeError(w, http.StatusBadRequest, "不能新增包里没有的任务")
}

func containsCronField(v any) bool {
	switch val := v.(type) {
	case map[string]any:
		for key, child := range val {
			if key == "cron" || containsCronField(child) {
				return true
			}
		}
	case []any:
		for _, child := range val {
			if containsCronField(child) {
				return true
			}
		}
	}
	return false
}
