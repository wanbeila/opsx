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
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/store"
)

type containerRegistryView struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Server      string    `json:"server"`
	Prefix      string    `json:"prefix"`
	Username    string    `json:"username"`
	HasSecret   bool      `json:"has_secret"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func toRegistryView(r store.ContainerRegistry) containerRegistryView {
	return containerRegistryView{
		ID:          r.ID,
		Name:        r.Name,
		Server:      r.Server,
		Prefix:      r.Prefix,
		Username:    r.Username,
		HasSecret:   len(r.SecretSealed) > 0,
		Description: r.Description,
		CreatedAt:   r.CreatedAt,
		UpdatedAt:   r.UpdatedAt,
	}
}

func registryAAD(id string) []byte {
	return []byte("container-registry:" + id)
}

func normalizeRegistryServer(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	return strings.TrimRight(s, "/")
}

func listRegistriesHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListContainerRegistries(r.Context())
		if err != nil {
			slog.Error("api: list container registries", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]containerRegistryView, 0, len(rows))
		for _, row := range rows {
			views = append(views, toRegistryView(row))
		}
		writeJSON(w, http.StatusOK, map[string]any{"registries": views})
	}
}

func createRegistryHandler(st *store.Store, key seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name        string `json:"name"`
			Server      string `json:"server"`
			Prefix      string `json:"prefix"`
			Username    string `json:"username"`
			Password    string `json:"password"`
			Description string `json:"description"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		req.Server = normalizeRegistryServer(req.Server)
		req.Prefix = normalizeRegistryServer(req.Prefix)
		req.Username = strings.TrimSpace(req.Username)
		req.Description = strings.TrimSpace(req.Description)
		if req.Name == "" || req.Server == "" {
			writeError(w, http.StatusBadRequest, "name and server are required")
			return
		}
		if strings.ContainsAny(req.Server, " \t\r\n/") {
			writeError(w, http.StatusBadRequest, "server must be a registry host[:port], e.g. swr.cn-north-4.myhuaweicloud.com")
			return
		}
		if req.Prefix == "" {
			req.Prefix = req.Server
		}
		if strings.ContainsAny(req.Prefix, " \t\r\n") {
			writeError(w, http.StatusBadRequest, "invalid prefix")
			return
		}

		id := uuid.NewString()
		var sealed []byte
		if req.Password != "" {
			if key == (seal.Key{}) {
				writeError(w, http.StatusNotImplemented, "master key not configured; cannot store registry password")
				return
			}
			var err error
			sealed, err = seal.Seal(key, []byte(req.Password), registryAAD(id))
			if err != nil {
				slog.Error("api: seal registry password", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}

		now := time.Now()
		rec := store.ContainerRegistry{
			ID:           id,
			Name:         req.Name,
			Server:       req.Server,
			Prefix:       req.Prefix,
			Username:     req.Username,
			SecretSealed: sealed,
			Description:  req.Description,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := st.PutContainerRegistry(r.Context(), rec); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				writeError(w, http.StatusConflict, "registry name already exists")
				return
			}
			slog.Error("api: create container registry", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeRegistryAudit(r, st, "registry.create", rec, "success")
		writeJSON(w, http.StatusCreated, map[string]any{"registry": toRegistryView(rec)})
	}
}

func updateRegistryHandler(st *store.Store, key seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		existing, err := st.GetContainerRegistry(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "registry not found")
			return
		}
		if err != nil {
			slog.Error("api: get container registry", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		var req struct {
			Name          string `json:"name"`
			Server        string `json:"server"`
			Prefix        string `json:"prefix"`
			Username      string `json:"username"`
			Password      string `json:"password"`
			ClearPassword bool   `json:"clear_password"`
			Description   string `json:"description"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		if name := strings.TrimSpace(req.Name); name != "" {
			existing.Name = name
		}
		if srv := normalizeRegistryServer(req.Server); srv != "" {
			if strings.ContainsAny(srv, " \t\r\n/") {
				writeError(w, http.StatusBadRequest, "server must be a registry host[:port]")
				return
			}
			existing.Server = srv
		}
		if pfx := normalizeRegistryServer(req.Prefix); pfx != "" {
			if strings.ContainsAny(pfx, " \t\r\n") {
				writeError(w, http.StatusBadRequest, "invalid prefix")
				return
			}
			existing.Prefix = pfx
		} else if existing.Prefix == "" {
			existing.Prefix = existing.Server
		}
		existing.Username = strings.TrimSpace(req.Username)
		existing.Description = strings.TrimSpace(req.Description)

		if req.ClearPassword {
			existing.SecretSealed = nil
		} else if req.Password != "" {
			if key == (seal.Key{}) {
				writeError(w, http.StatusNotImplemented, "master key not configured; cannot store registry password")
				return
			}
			sealed, err := seal.Seal(key, []byte(req.Password), registryAAD(existing.ID))
			if err != nil {
				slog.Error("api: seal updated registry password", "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			existing.SecretSealed = sealed
		}
		existing.UpdatedAt = time.Now()
		if err := st.UpdateContainerRegistry(r.Context(), existing); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				writeError(w, http.StatusConflict, "registry name already exists")
				return
			}
			slog.Error("api: update container registry", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeRegistryAudit(r, st, "registry.update", existing, "success")
		writeJSON(w, http.StatusOK, map[string]any{"registry": toRegistryView(existing)})
	}
}

func deleteRegistryHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		existing, err := st.GetContainerRegistry(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "registry not found")
			return
		}
		if err != nil {
			slog.Error("api: get container registry for delete", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := st.DeleteContainerRegistry(r.Context(), id); err != nil {
			slog.Error("api: delete container registry", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeRegistryAudit(r, st, "registry.delete", existing, "success")
		w.WriteHeader(http.StatusNoContent)
	}
}

// registryTestHTTPClient is used by testRegistryHandler and overridden in tests.
var registryTestHTTPClient = &http.Client{Timeout: 10 * time.Second}

// registrySchemeForTest defaults to "https" and may be overridden in unit tests.
var registrySchemeForTest = "https"

// testRegistryHandler serves POST /api/v1/registries/{id}/test: it probes
// <scheme>://<server>/v2/ and handles both Basic and Bearer (OCI token) auth
// challenges used by Huawei Cloud SWR, Harbor, and Docker Hub.
func testRegistryHandler(st *store.Store, key seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		rec, err := st.GetContainerRegistry(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "registry not found")
			return
		}
		if err != nil {
			slog.Error("api: get registry for test", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		password := ""
		if len(rec.SecretSealed) > 0 {
			if key == (seal.Key{}) {
				writeError(w, http.StatusNotImplemented, "master key not configured")
				return
			}
			plain, err := seal.Open(key, rec.SecretSealed, registryAAD(rec.ID))
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":      false,
					"message": "无法解密仓库密钥（请检查主密钥是否匹配）",
				})
				return
			}
			password = string(plain)
		}

		ok, statusCode, msg := probeOCIRegistry(r.Context(), rec.Server, rec.Username, password)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          ok,
			"status_code": statusCode,
			"message":     msg,
		})
	}
}

func probeOCIRegistry(ctx context.Context, server, username, password string) (bool, int, string) {
	v2URL := fmt.Sprintf("%s://%s/v2/", registrySchemeForTest, server)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v2URL, nil)
	if err != nil {
		return false, 0, fmt.Sprintf("构造请求失败: %v", err)
	}
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	resp, err := registryTestHTTPClient.Do(req)
	if err != nil {
		return false, 0, fmt.Sprintf("连接仓库 %s 失败: %v", server, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		return true, resp.StatusCode, fmt.Sprintf("仓库 %s 连通且认证通过", server)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		if strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
			allowHTTP := strings.HasPrefix(strings.ToLower(v2URL), "http://")
			token, status, err := fetchBearerToken(ctx, challenge, username, password, allowHTTP)
			if err != nil {
				return false, status, fmt.Sprintf("认证失败: %v", err)
			}
			req2, err := http.NewRequestWithContext(ctx, http.MethodGet, v2URL, nil)
			if err != nil {
				return false, 0, fmt.Sprintf("构造验证请求失败: %v", err)
			}
			req2.Header.Set("Authorization", "Bearer "+token)
			resp2, err := registryTestHTTPClient.Do(req2)
			if err != nil {
				return false, 0, fmt.Sprintf("验证令牌失败: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp2.Body)
			resp2.Body.Close()
			if resp2.StatusCode == http.StatusOK {
				return true, resp2.StatusCode, fmt.Sprintf("仓库 %s 连通且 Bearer 认证通过", server)
			}
			return false, resp2.StatusCode, fmt.Sprintf("仓库 %s 返回状态码 %d", server, resp2.StatusCode)
		}
		return false, resp.StatusCode, "认证失败（401 Unauthorized），请检查用户名与访问密钥"
	}
	return false, resp.StatusCode, fmt.Sprintf("仓库 %s 返回状态码 %d", server, resp.StatusCode)
}

func fetchBearerToken(ctx context.Context, challenge, username, password string, allowHTTP bool) (string, int, error) {
	params := parseAuthChallengeParams(challenge)
	realm := params["realm"]
	if realm == "" {
		return "", 401, errors.New("未返回 realm 认证地址")
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", 0, err
	}
	q := u.Query()
	if svc := params["service"]; svc != "" {
		q.Set("service", svc)
	}
	if scope := params["scope"]; scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", 0, err
	}
	if !allowHTTP && (username != "" || password != "") && !strings.EqualFold(u.Scheme, "https") {
		return "", 0, fmt.Errorf("令牌服务地址 %q 必须使用 https 才可发送认证凭据", realm)
	}
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	resp, err := registryTestHTTPClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, fmt.Errorf("令牌服务返回 %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", resp.StatusCode, fmt.Errorf("解析令牌响应失败: %w", err)
	}
	if tok.Token != "" {
		return tok.Token, resp.StatusCode, nil
	}
	if tok.AccessToken != "" {
		return tok.AccessToken, resp.StatusCode, nil
	}
	return "", resp.StatusCode, errors.New("认证服务未返回有效令牌")
}

func parseAuthChallengeParams(header string) map[string]string {
	out := map[string]string{}
	rest := strings.TrimSpace(header)
	if idx := strings.IndexByte(rest, ' '); idx > 0 {
		rest = strings.TrimSpace(rest[idx+1:])
	}
	for i := 0; i < len(rest); {
		for i < len(rest) && (rest[i] == ' ' || rest[i] == ',') {
			i++
		}
		start := i
		for i < len(rest) && rest[i] != '=' && rest[i] != ',' {
			i++
		}
		if i >= len(rest) || rest[i] != '=' {
			break
		}
		key := strings.ToLower(strings.TrimSpace(rest[start:i]))
		i++ // skip '='
		var val string
		if i < len(rest) && rest[i] == '"' {
			i++ // skip opening quote
			var sb strings.Builder
			for i < len(rest) && rest[i] != '"' {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				sb.WriteByte(rest[i])
				i++
			}
			if i < len(rest) && rest[i] == '"' {
				i++
			}
			val = sb.String()
		} else {
			vStart := i
			for i < len(rest) && rest[i] != ',' {
				i++
			}
			val = strings.TrimSpace(rest[vStart:i])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// loadDeployRegistries loads configured container registries for step building.
// When redactSecrets is true (used in preview responses), passwords are
// replaced with "***" so credentials are never returned to API callers.
func loadDeployRegistries(ctx context.Context, st *store.Store, key seal.Key, redactSecrets bool) ([]deploy.RegistryCredential, []string) {
	if st == nil {
		return nil, nil
	}
	rows, err := st.ListContainerRegistries(ctx)
	if err != nil || len(rows) == 0 {
		return nil, nil
	}
	creds := make([]deploy.RegistryCredential, 0, len(rows))
	secrets := make([]string, 0, len(rows))
	for _, r := range rows {
		c := deploy.RegistryCredential{
			Server:   r.Server,
			Prefix:   r.Prefix,
			Username: r.Username,
		}
		if len(r.SecretSealed) > 0 {
			if redactSecrets {
				c.Password = "***"
			} else if key != (seal.Key{}) {
				if plain, err := seal.Open(key, r.SecretSealed, registryAAD(r.ID)); err == nil && len(plain) > 0 {
					c.Password = string(plain)
					secrets = append(secrets, c.Password)
				}
			}
		}
		creds = append(creds, c)
	}
	return creds, secrets
}

func writeRegistryAudit(r *http.Request, st *store.Store, action string, rec store.ContainerRegistry, result string) {
	actor := "unknown"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	params, _ := json.Marshal(map[string]any{
		"name":     rec.Name,
		"server":   rec.Server,
		"prefix":   rec.Prefix,
		"username": rec.Username,
	})
	_ = audit.Log(r.Context(), st, audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     action,
		TargetType: "registry",
		TargetID:   rec.ID,
		Params:     string(params),
		Result:     result,
	})
}
