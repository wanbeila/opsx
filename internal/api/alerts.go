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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/store"
)

type channelRequest struct {
	Kind        string            `json:"kind"`
	Name        string            `json:"name"`
	Config      map[string]any    `json:"config"`
	MatchLabels map[string]string `json:"match_labels"`
}

func createAlertChannelHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ok := decodeChannel(w, r)
		if !ok {
			return
		}
		id, err := newResourceID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "generate id")
			return
		}
		ch, err := channelFromRequest(id, req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := st.CreateAlertChannel(r.Context(), ch); err != nil {
			writeError(w, http.StatusInternalServerError, "store channel")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"id": id, "kind": ch.Kind, "name": ch.Name})
	}
}

func listAlertChannelsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListAlertChannels(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "list channels")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, ch := range rows {
			out = append(out, channelView(ch))
		}
		writeJSON(w, http.StatusOK, map[string]any{"channels": out})
	}
}

func updateAlertChannelHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, ok := decodeChannel(w, r)
		if !ok {
			return
		}
		id := chi.URLParam(r, "id")
		prev, err := st.GetAlertChannel(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "channel not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "load channel")
			return
		}
		keepChannelPassword(prev.Config, req.Config)
		keepMaskedURL(prev.Config, req.Config)
		ch, err := channelFromRequest(id, req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.MatchLabels == nil && prev.MatchLabels != "" {
			ch.MatchLabels = prev.MatchLabels
		}
		if err := st.UpdateAlertChannel(r.Context(), ch); err != nil {
			writeError(w, http.StatusInternalServerError, "store channel")
			return
		}
		writeJSON(w, http.StatusOK, channelView(ch))
	}
}

func deleteAlertChannelHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := st.DeleteAlertChannel(r.Context(), chi.URLParam(r, "id"))
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "channel not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "delete channel")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func decodeChannel(w http.ResponseWriter, r *http.Request) (channelRequest, bool) {
	var req channelRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return channelRequest{}, false
	}
	return req, true
}

func channelFromRequest(id string, req channelRequest) (store.AlertChannel, error) {
	switch req.Kind {
	case "webhook", "email", "dingtalk", "wecom", "feishu":
	default:
		return store.AlertChannel{}, errors.New("kind must be webhook, email, dingtalk, wecom, or feishu")
	}
	if req.Name == "" {
		return store.AlertChannel{}, errors.New("name is required")
	}
	if req.Config == nil {
		req.Config = map[string]any{}
	}
	raw, err := json.Marshal(req.Config)
	if err != nil {
		return store.AlertChannel{}, errors.New("invalid config")
	}
	match := "{}"
	if req.MatchLabels != nil {
		b, err := json.Marshal(req.MatchLabels)
		if err != nil {
			return store.AlertChannel{}, errors.New("invalid match_labels")
		}
		match = string(b)
	}
	return store.AlertChannel{ID: id, Kind: req.Kind, Name: req.Name, Config: string(raw), MatchLabels: match}, nil
}

func keepChannelPassword(oldRaw string, cfg map[string]any) {
	if cfg == nil {
		return
	}
	pw, _ := cfg["password"].(string)
	if pw != "" {
		return
	}
	var old map[string]any
	if json.Unmarshal([]byte(oldRaw), &old) != nil {
		return
	}
	if oldPw, ok := old["password"].(string); ok && oldPw != "" {
		cfg["password"] = oldPw
	}
}

// keepMaskedURL leaves the stored URL in place when the form sends back the
// masked query or an empty URL.
func keepMaskedURL(oldRaw string, cfg map[string]any) {
	if cfg == nil {
		return
	}
	rawURL, _ := cfg["url"].(string)
	if rawURL != "" && !strings.Contains(rawURL, "******") {
		return
	}
	var old map[string]any
	if json.Unmarshal([]byte(oldRaw), &old) != nil {
		return
	}
	if oldURL, ok := old["url"].(string); ok && oldURL != "" {
		cfg["url"] = oldURL
	}
}

func channelView(ch store.AlertChannel) map[string]any {
	var match map[string]string
	_ = json.Unmarshal([]byte(ch.MatchLabels), &match)
	if match == nil {
		match = map[string]string{}
	}
	return map[string]any{
		"id": ch.ID, "kind": ch.Kind, "name": ch.Name,
		"config": maskChannelConfig(ch.Config), "match_labels": match,
	}
}

func maskChannelConfig(raw string) map[string]any {
	var cfg map[string]any
	if json.Unmarshal([]byte(raw), &cfg) != nil || cfg == nil {
		return map[string]any{}
	}
	for k, v := range cfg {
		s, ok := v.(string)
		if !ok || s == "" {
			continue
		}
		if k == "url" {
			cfg[k] = maskURLSecrets(s)
			continue
		}
		if isSecretKey(k) {
			cfg[k] = "******"
		}
	}
	return cfg
}

// maskURLSecrets hides userinfo passwords, query strings, and long final
// path segments that carry a bot token.
func maskURLSecrets(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw
	}
	if parsed.User != nil {
		name := parsed.User.Username()
		if _, has := parsed.User.Password(); has {
			parsed.User = url.UserPassword(name, "******")
		}
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery = "******"
	}
	if i := strings.LastIndex(parsed.Path, "/"); i >= 0 && len(parsed.Path[i+1:]) >= 16 {
		parsed.Path = parsed.Path[:i+1] + "******"
	}
	return parsed.String()
}

type silenceRequest struct {
	Matchers map[string]string `json:"matchers"`
	Comment  string            `json:"comment"`
	EndsAt   string            `json:"ends_at"`
}

func createSilenceHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req silenceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		ends, err := time.Parse(time.RFC3339, req.EndsAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "ends_at must be a future RFC3339 time")
			return
		}
		match := "{}"
		if req.Matchers != nil {
			b, err := json.Marshal(req.Matchers)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid matchers")
				return
			}
			match = string(b)
		}
		id, err := newResourceID()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "generate id")
			return
		}
		now := time.Now()
		actor := "anonymous"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		if err := st.UpsertSilence(r.Context(), store.Silence{
			ID: id, Matchers: match, Comment: req.Comment, CreatedBy: actor, EndsAt: ends,
		}, now); err != nil {
			if errors.Is(err, store.ErrSilenceExpiry) {
				writeError(w, http.StatusBadRequest, "ends_at must be a future RFC3339 time")
				return
			}
			writeError(w, http.StatusInternalServerError, "store silence")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"id": id})
	}
}

func listSilencesHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListSilences(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "list silences")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, sil := range rows {
			var match map[string]string
			_ = json.Unmarshal([]byte(sil.Matchers), &match)
			out = append(out, map[string]any{
				"id": sil.ID, "matchers": match, "comment": sil.Comment, "created_by": sil.CreatedBy,
				"starts_at": sil.StartsAt.Format(time.RFC3339), "ends_at": sil.EndsAt.Format(time.RFC3339),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"silences": out})
	}
}

func deleteSilenceHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := st.DeleteSilence(r.Context(), chi.URLParam(r, "id"))
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "silence not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "delete silence")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func listMaintenanceHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListActiveMaintenance(r.Context(), time.Now())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "list maintenance")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, m := range rows {
			out = append(out, map[string]any{
				"target_type": m.TargetType,
				"target_id":   m.TargetID,
				"until":       m.Until.Format(time.RFC3339),
				"reason":      m.Reason,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"maintenance": out})
	}
}

func listAlertsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListAlerts(r.Context(), store.AlertFiring, store.AlertSuppressed)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "list alerts")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, alert := range rows {
			var labels, ann map[string]string
			_ = json.Unmarshal([]byte(alert.Labels), &labels)
			_ = json.Unmarshal([]byte(alert.Annotations), &ann)
			out = append(out, map[string]any{
				"id": alert.ID, "rule_id": alert.RuleID, "state": alert.State,
				"labels": labels, "annotations": ann,
				"starts_at": alert.StartsAt.Format(time.RFC3339),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"alerts": out})
	}
}

type maintenanceRequest struct {
	Until  string `json:"until"`
	Reason string `json:"reason"`
}

func setMaintenanceHandler(st *store.Store, targetType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req maintenanceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json")
			return
		}
		until, err := time.Parse(time.RFC3339, req.Until)
		if err != nil || !until.After(time.Now()) {
			writeError(w, http.StatusBadRequest, "until must be a future RFC3339 time")
			return
		}
		if err := st.UpsertMaintenance(r.Context(), store.Maintenance{
			TargetType: targetType, TargetID: chi.URLParam(r, "id"), Until: until, Reason: req.Reason,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "store maintenance")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func clearMaintenanceHandler(st *store.Store, targetType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := st.ClearMaintenance(r.Context(), targetType, chi.URLParam(r, "id")); err != nil {
			writeError(w, http.StatusInternalServerError, "clear maintenance")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func newResourceID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
