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
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/store"
)

// settingDefaults are the configurable control-plane settings and their
// default values. They are persisted in the settings table; server-level
// options (TSDB, heartbeat, certificate) take effect on the next restart,
// which the UI notes alongside the form.
var settingDefaults = map[string]string{
	"tsdb_retention":          "15d",
	"ooo_window":              "24h",
	"series_limit_per_target": "10000",
	"series_limit_per_node":   "50000",
	"heartbeat_interval":      "15s",
	"heartbeat_misses":        "3",
	"cert_ttl":                "30d",
	"audit_retention":         "180d",
	"audit_anchor_file":       "",
	"audit_syslog":            "",
	"session_idle_timeout":    "30m",
	"change_window":           `{"enabled":false,"days":[0,1,2,3,4,5,6],"start":"22:00","end":"06:00"}`,
	"change_freeze":           `{"frozen":false,"reason":""}`,
	"drift_interval":          "300",
}

// getSettingsHandler serves GET /api/v1/settings: the current effective
// value of each configurable setting (stored value or default).
func getSettingsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current := make(map[string]string, len(settingDefaults))
		for key, def := range settingDefaults {
			val, err := st.GetSetting(r.Context(), key)
			if err != nil || val == "" {
				val = def
			}
			current[key] = val
		}
		writeJSON(w, http.StatusOK, map[string]any{"settings": current, "defaults": settingDefaults})
	}
}

// putSettingsHandler serves PUT /api/v1/settings: it validates and stores
// the provided settings. Only known keys are accepted; values must be
// non-empty. Unknown keys yield 400.
func putSettingsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Settings map[string]string `json:"settings"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		for key, val := range body.Settings {
			if _, ok := settingDefaults[key]; !ok {
				writeError(w, http.StatusBadRequest, "unknown setting: "+key)
				return
			}
			if strings.TrimSpace(val) == "" && !allowsEmptySetting(key) {
				writeError(w, http.StatusBadRequest, "setting value must not be empty: "+key)
				return
			}
			if err := validateSetting(key, strings.TrimSpace(val)); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		for key, val := range body.Settings {
			if err := st.PutSetting(r.Context(), key, strings.TrimSpace(val)); err != nil {
				slog.Error("api: put setting", "key", key, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		current := make(map[string]string, len(settingDefaults))
		for key, def := range settingDefaults {
			val, err := st.GetSetting(r.Context(), key)
			if err != nil || val == "" {
				val = def
			}
			current[key] = val
		}
		writeJSON(w, http.StatusOK, map[string]any{"settings": current, "defaults": settingDefaults})
	}
}

// validateSetting checks the values of the change-management keys.
// Other known keys keep the historical non-empty rule only.
func validateSetting(key, val string) error {
	switch key {
	case "audit_retention":
		if _, err := audit.ParseRetention(val); err != nil {
			return err
		}
	case "audit_syslog":
		if err := audit.ParseSyslogAddr(val); err != nil {
			return err
		}
	case "drift_interval":
		n, err := strconv.Atoi(val)
		if err != nil || n < 30 {
			return fmt.Errorf("drift_interval must be an integer number of seconds >= 30")
		}
	case "change_window", "change_freeze":
		if err := change.ValidateStored(key, val); err != nil {
			return err
		}
	}
	return nil
}

func allowsEmptySetting(key string) bool {
	return key == "audit_anchor_file" || key == "audit_syslog"
}
