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
	"log/slog"
	"net/http"
	"time"

	"github.com/suaniao-tech/opsx/internal/license"
	"github.com/suaniao-tech/opsx/internal/store"
)

// getLicenseHandler serves GET /api/v1/license. It evaluates expiry
// reminders and returns the current license plus those reminders.
// There is no control here that locks the site.
func getLicenseHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current, reminders, err := license.Snapshot(r.Context(), &license.ControlPlane{Store: st}, time.Now())
		if err != nil {
			slog.Error("api: license", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"current":   current,
			"reminders": reminders,
		})
	}
}
