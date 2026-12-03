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
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
)

// SettingAllowUnsignedPackages permits importing packages that have no
// signature file. The only accepted values are "true" and "false".
// Unsigned packages that contain scripts/ are rejected either way.
const (
	SettingAllowUnsignedPackages = "allow_unsigned_packages"
	SettingDefaultDeliveryMode   = "default_delivery_mode"
	SettingAllowedDeliveryModes  = "allowed_delivery_modes"
	SettingAllowedAccessModes    = "allowed_access_modes"
	SettingUIMode                = "ui_mode"
)

var validDeliveryModes = map[string]bool{
	"direct":        true,
	"push_bundle":   true,
	"export_bundle": true,
}

var validAccessModes = map[string]bool{
	store.AccessModeSSH:   true,
	store.AccessModeAgent: true,
}

// settingDefaults are the configurable control-plane settings and their
// default values. They are persisted in the settings table; server-level
// options (TSDB, heartbeat, certificate) take effect on the next restart,
// which the UI notes alongside the form.
var settingDefaults = map[string]string{
	"tsdb_retention":             "15d",
	"ooo_window":                 "24h",
	"series_limit_per_target":    "10000",
	"series_limit_per_node":      "50000",
	"heartbeat_interval":         "15s",
	"heartbeat_misses":           "3",
	"cert_ttl":                   "30d",
	"audit_retention":            "180d",
	"audit_anchor_file":          "",
	"audit_syslog":               "",
	"session_idle_timeout":       "30m",
	"change_window":              `{"enabled":false,"days":[0,1,2,3,4,5,6],"start":"22:00","end":"06:00"}`,
	"change_freeze":              `{"frozen":false,"reason":""}`,
	"drift_interval":             "300",
	auth.SettingOIDCIssuer:       "",
	auth.SettingOIDCClientID:     "",
	auth.SettingOIDCClientSecret: "",
	auth.SettingOIDCRedirectURL:  "",
	auth.SettingLDAPURL:          "",
	auth.SettingLDAPBindDN:       "",
	settingPasswordPolicy:        defaultPasswordPolicyJSON,
	SettingAllowUnsignedPackages: "false",
	SettingDefaultDeliveryMode:   "direct",
	SettingAllowedDeliveryModes:  "direct,push_bundle,export_bundle",
	SettingAllowedAccessModes:    "ssh,agent",
	SettingUIMode:                "standard",
}

// getSettingsHandler serves GET /api/v1/settings: the current effective
// value of each configurable setting (stored value or default).
func getSettingsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		current := make(map[string]string, len(settingDefaults)+1)
		fillSettings(r.Context(), st, current)
		writeJSON(w, http.StatusOK, map[string]any{"settings": current, "defaults": settingDefaults})
	}
}

// putSettingsHandler serves PUT /api/v1/settings: it validates and stores
// the provided settings. Only known keys are accepted; values must be
// non-empty. Unknown keys yield 400.
func putSettingsHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Settings map[string]string `json:"settings"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		normalized := make(map[string]string, len(body.Settings))
		for key, val := range body.Settings {
			if _, ok := settingDefaults[key]; !ok {
				writeError(w, http.StatusBadRequest, "unknown setting: "+key)
				return
			}
			trimmed := strings.TrimSpace(val)
			if trimmed == "" && !allowsEmptySetting(key) {
				writeError(w, http.StatusBadRequest, "setting value must not be empty: "+key)
				return
			}
			if err := validateSetting(key, trimmed); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			switch key {
			case SettingAllowedDeliveryModes:
				modes, _ := parseModeList(trimmed, validDeliveryModes)
				trimmed = strings.Join(modes, ",")
			case SettingAllowedAccessModes:
				modes, _ := parseModeList(trimmed, validAccessModes)
				trimmed = strings.Join(modes, ",")
			}
			normalized[key] = trimmed
		}
		// Compute effective allowed_delivery_modes and default_delivery_mode
		// from payload + existing DB before persisting so map iteration order
		// cannot reject a valid combined update or accept an inconsistent state.
		_, hasAllowedDelivery := normalized[SettingAllowedDeliveryModes]
		_, hasDefaultDelivery := normalized[SettingDefaultDeliveryMode]
		if hasAllowedDelivery || hasDefaultDelivery {
			effectiveAllowed := normalized[SettingAllowedDeliveryModes]
			if !hasAllowedDelivery {
				effectiveAllowed = effectiveSetting(r.Context(), st, SettingAllowedDeliveryModes)
			}
			effectiveDefault := normalized[SettingDefaultDeliveryMode]
			if !hasDefaultDelivery {
				effectiveDefault = effectiveSetting(r.Context(), st, SettingDefaultDeliveryMode)
			}
			if !modeInList(effectiveAllowed, effectiveDefault) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("%s %q is not included in %s (%s)", SettingDefaultDeliveryMode, effectiveDefault, SettingAllowedDeliveryModes, effectiveAllowed))
				return
			}
		}
		for key, val := range normalized {
			if key == auth.SettingOIDCClientSecret {
				if val == "" {
					continue
				}
				sealed, err := auth.SealOIDCClientSecret(master, val)
				if err != nil {
					writeError(w, http.StatusBadRequest, "master key unavailable")
					return
				}
				val = sealed
			}
			if err := st.PutSetting(r.Context(), key, val); err != nil {
				slog.Error("api: put setting", "key", key, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		current := make(map[string]string, len(settingDefaults)+1)
		fillSettings(r.Context(), st, current)
		writeJSON(w, http.StatusOK, map[string]any{"settings": current, "defaults": settingDefaults})
	}
}

// fillSettings copies effective settings into current. The OIDC client
// secret is never returned; oidc_client_secret_set reports whether one
// is stored.
func fillSettings(ctx context.Context, st *store.Store, current map[string]string) {
	secretSet := false
	for key, def := range settingDefaults {
		val, err := st.GetSetting(ctx, key)
		if errors.Is(err, store.ErrNotFound) || val == "" {
			val = def
		}
		if key == auth.SettingOIDCClientSecret {
			secretSet = val != ""
			current[key] = ""
			continue
		}
		current[key] = val
	}
	if secretSet {
		current["oidc_client_secret_set"] = "true"
	} else {
		current["oidc_client_secret_set"] = "false"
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
	case settingPasswordPolicy:
		if _, err := parsePasswordPolicy(val); err != nil {
			return err
		}
	case auth.SettingOIDCIssuer, auth.SettingOIDCRedirectURL:
		if val == "" {
			return nil
		}
		return validateHTTPURL(val)
	case auth.SettingLDAPURL:
		if val == "" {
			return nil
		}
		return validateLDAPURL(val)
	case auth.SettingOIDCClientID, auth.SettingOIDCClientSecret, auth.SettingLDAPBindDN:
		return nil
	case SettingAllowUnsignedPackages:
		if val != "true" && val != "false" {
			return fmt.Errorf("%s must be \"true\" or \"false\"", SettingAllowUnsignedPackages)
		}
	case SettingDefaultDeliveryMode:
		if !validDeliveryModes[val] {
			return fmt.Errorf("%s must be one of direct, push_bundle, export_bundle", SettingDefaultDeliveryMode)
		}
	case SettingAllowedDeliveryModes:
		if _, err := parseModeList(val, validDeliveryModes); err != nil {
			return fmt.Errorf("%s: %w", SettingAllowedDeliveryModes, err)
		}
	case SettingAllowedAccessModes:
		if _, err := parseModeList(val, validAccessModes); err != nil {
			return fmt.Errorf("%s: %w", SettingAllowedAccessModes, err)
		}
	case SettingUIMode:
		if val != "standard" && val != "full" {
			return fmt.Errorf("%s must be \"standard\" or \"full\"", SettingUIMode)
		}
	}
	return nil
}

func parseModeList(val string, valid map[string]bool) ([]string, error) {
	parts := strings.Split(val, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		m := strings.TrimSpace(p)
		if m == "" {
			return nil, fmt.Errorf("empty mode entry is not allowed")
		}
		if !valid[m] {
			return nil, fmt.Errorf("unsupported mode %q", m)
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one mode must be specified")
	}
	return out, nil
}

func modeInList(csv, mode string) bool {
	for _, p := range strings.Split(csv, ",") {
		if strings.TrimSpace(p) == mode {
			return true
		}
	}
	return false
}

func effectiveSetting(ctx context.Context, st *store.Store, key string) string {
	if st != nil {
		if val, err := st.GetSetting(ctx, key); err == nil && strings.TrimSpace(val) != "" {
			return strings.TrimSpace(val)
		}
	}
	return settingDefaults[key]
}

// isDeliveryModeAllowed reports whether mode ("direct", "push_bundle",
// "export_bundle") is permitted by the stored allowed_delivery_modes setting.
func isDeliveryModeAllowed(ctx context.Context, st *store.Store, mode string) bool {
	mode = strings.TrimSpace(mode)
	if !validDeliveryModes[mode] {
		return false
	}
	return modeInList(effectiveSetting(ctx, st, SettingAllowedDeliveryModes), mode)
}

// isAccessModeAllowed reports whether mode ("ssh", "agent") is permitted by
// the stored allowed_access_modes setting.
func isAccessModeAllowed(ctx context.Context, st *store.Store, mode string) bool {
	mode = strings.TrimSpace(mode)
	if !validAccessModes[mode] {
		return false
	}
	return modeInList(effectiveSetting(ctx, st, SettingAllowedAccessModes), mode)
}

func validateHTTPURL(val string) error {
	u, err := url.Parse(val)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return fmt.Errorf("must be an http(s) URL")
	}
	return nil
}

func validateLDAPURL(val string) error {
	u, err := url.Parse(val)
	if err != nil || u.Host == "" || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.User != nil {
		return fmt.Errorf("must be an ldap:// or ldaps:// URL")
	}
	return nil
}

func allowsEmptySetting(key string) bool {
	switch key {
	case "audit_anchor_file", "audit_syslog",
		auth.SettingOIDCIssuer, auth.SettingOIDCClientID, auth.SettingOIDCClientSecret,
		auth.SettingOIDCRedirectURL, auth.SettingLDAPURL, auth.SettingLDAPBindDN:
		return true
	default:
		return false
	}
}
