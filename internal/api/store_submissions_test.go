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
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/store"
)

func mintScopedAPIToken(t *testing.T, h http.Handler, sess *auth.Session, name, scope string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"name":       name,
		"scope":      scope,
		"expires_at": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
	})
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/api-tokens", bytes.NewReader(body)), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var res struct {
		Token string `json:"token"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
	require.NotEmpty(t, res.Token)
	return res.Token
}

func TestStoreMCPAndHumanReviewWorkflow(t *testing.T) {
	st := openTestStore(t)
	var mk seal.Key
	_, err := rand.Read(mk[:])
	require.NoError(t, err)

	h := NewRouter(st, RouterOptions{MasterKey: mk})
	adminSess := newSession(t, st)

	// Mint one store.submit token (for team MCP/CI) and one metrics.read token (must be rejected).
	submitTok := mintScopedAPIToken(t, h, adminSess, "team-order-mcp", store.APITokenScopeStoreSubmit)
	readTok := mintScopedAPIToken(t, h, adminSess, "prom-reader", store.APITokenScopeRead)

	callMCP := func(tok string, rpc map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(rpc)
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(b))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// Wrong scope or missing token is rejected.
	require.Equal(t, http.StatusUnauthorized, callMCP("", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}).Code)
	require.Equal(t, http.StatusForbidden, callMCP(readTok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}).Code)

	// 1. MCP initialize & tools/list.
	initW := callMCP(submitTok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	require.Equal(t, http.StatusOK, initW.Code, initW.Body.String())
	require.Contains(t, initW.Body.String(), `"opsx-store-mcp"`)

	listW := callMCP(submitTok, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	require.Equal(t, http.StatusOK, listW.Code)
	require.Contains(t, listW.Body.String(), `"opsx_store_submit_app"`)

	// 2. Validate via MCP with a privileged container: should pass syntax but flag security warn.
	valW := callMCP(submitTok, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name": "opsx_store_validate_submission",
			"arguments": map[string]any{
				"name":         "order-api",
				"version":      "1.0.0",
				"image":        "swr.cn-north-4.myhuaweicloud.com/team/order-api:1.0.0",
				"compose_yaml": "services:\n  order-api:\n    image: {{ .Params.image }}\n    privileged: true\n",
			},
		},
	})
	require.Equal(t, http.StatusOK, valW.Code)
	require.Contains(t, valW.Body.String(), "privileged_container")

	// 3. Submit a clean app version via MCP -> lands in pending_review (NOT yet in catalog).
	subW := callMCP(submitTok, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name": "opsx_store_submit_app",
			"arguments": map[string]any{
				"name":           "order-api",
				"version":        "1.0.0",
				"title":          "订单服务",
				"category":       "app",
				"description":    "核心订单后端",
				"readme":         "# 订单服务\n端口默认 18080",
				"release_notes":  "首次通过 MCP 提交",
				"image":          "swr.cn-north-4.myhuaweicloud.com/team/order-api:1.0.0",
				"host_port":      18080,
				"container_port": 8080,
			},
		},
	})
	require.Equal(t, http.StatusOK, subW.Code, subW.Body.String())

	var rpcResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(subW.Body.Bytes(), &rpcResp))
	require.False(t, rpcResp.Result.IsError, subW.Body.String())

	var toolPayload struct {
		Submission storeSubmissionView `json:"submission"`
	}
	require.NoError(t, json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &toolPayload))
	subID := toolPayload.Submission.ID
	require.NotEmpty(t, subID)
	require.Equal(t, store.SubmissionStatusPending, toolPayload.Submission.Status)
	require.Equal(t, "token:team-order-mcp", toolPayload.Submission.SubmittedBy)
	require.Equal(t, "mcp", toolPayload.Submission.Source)

	// 4. Submit token MUST NOT be able to self-approve.
	selfApprove := httptest.NewRequest(http.MethodPost, "/api/v1/store/submissions/"+subID+"/approve", bytes.NewReader([]byte(`{}`)))
	selfApprove.Header.Set("Authorization", "Bearer "+submitTok)
	saw := httptest.NewRecorder()
	h.ServeHTTP(saw, selfApprove)
	require.NotEqual(t, http.StatusOK, saw.Code, "store.submit token must never approve submissions")

	// 5. Admin approves the submission -> now published in GET /api/v1/catalog with title/description/readme.
	appReq := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/store/submissions/"+subID+"/approve", bytes.NewReader([]byte(`{"comment":"检查通过"}`))), adminSess)
	withCSRF(appReq, newCSRFToken(t))
	aw := httptest.NewRecorder()
	h.ServeHTTP(aw, appReq)
	require.Equal(t, http.StatusOK, aw.Code, aw.Body.String())

	catReq := withSession(httptest.NewRequest(http.MethodGet, "/api/v1/catalog?arch=amd64", nil), adminSess)
	cw := httptest.NewRecorder()
	h.ServeHTTP(cw, catReq)
	require.Equal(t, http.StatusOK, cw.Code)
	require.Contains(t, cw.Body.String(), `"package_id":"order-api-1.0.0-1"`)
	require.Contains(t, cw.Body.String(), `"title":"订单服务"`)

	// 6. Submit v1.0.1 and reject it -> MCP caller can read the rejection comment.
	subW2 := callMCP(submitTok, map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{
			"name": "opsx_store_submit_app",
			"arguments": map[string]any{
				"name":    "order-api",
				"version": "1.0.1",
				"image":   "swr.cn-north-4.myhuaweicloud.com/team/order-api:1.0.1",
			},
		},
	})
	var rpcResp2 struct {
		Result struct {
			Content []struct{ Text string } `json:"content"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(subW2.Body.Bytes(), &rpcResp2))
	var tp2 struct {
		Submission storeSubmissionView `json:"submission"`
	}
	require.NoError(t, json.Unmarshal([]byte(rpcResp2.Result.Content[0].Text), &tp2))
	subID2 := tp2.Submission.ID

	rejReq := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/store/submissions/"+subID2+"/reject", bytes.NewReader([]byte(`{"comment":"请补充端口与健康检查"}`))), adminSess)
	withCSRF(rejReq, newCSRFToken(t))
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, rejReq)
	require.Equal(t, http.StatusOK, rw.Code, rw.Body.String())

	statusW := callMCP(submitTok, map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{
			"name":      "opsx_store_get_submission",
			"arguments": map[string]any{"submission_id": subID2},
		},
	})
	require.Equal(t, http.StatusOK, statusW.Code)
	require.Contains(t, statusW.Body.String(), "请补充端口与健康检查")
}
