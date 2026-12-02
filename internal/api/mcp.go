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
	"net/http"
	"strings"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/version"
)

const mcpProtocolVersion = "2025-03-26"

type mcpRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpRPCError    `json:"error,omitempty"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func mcpToolDefinitions() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "opsx_store_get_spec",
			Description: "获取 opsx 应用商店的提交规范、字段说明、安全规则与完整示例。首次接入或提交新应用前应先调用此工具。",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "opsx_store_list_apps",
			Description: "列出当前 opsx 应用商店中已上架的应用与版本，便于检查命名规范与避免重复版本号。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"arch":    map[string]any{"type": "string", "description": "可选架构过滤：amd64 | arm64 | loong64 | all"},
					"keyword": map[string]any{"type": "string", "description": "可选按应用名过滤"},
				},
			},
		},
		{
			Name:        "opsx_store_validate_submission",
			Description: "在提交审核前对应用清单、Compose 编排模板与安全规则执行服务端校验（不创建提交单）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":           map[string]any{"type": "string", "description": "应用标识（小写英文/数字/短横线）"},
					"version":        map[string]any{"type": "string", "description": "版本号，如 1.0.0"},
					"title":          map[string]any{"type": "string", "description": "展示名称"},
					"category":       map[string]any{"type": "string", "description": "app | web | database | cache | runtime"},
					"description":    map[string]any{"type": "string", "description": "一句话简介"},
					"image":          map[string]any{"type": "string", "description": "容器镜像地址（如华为云 SWR 地址）"},
					"platforms":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"host_port":      map[string]any{"type": "integer"},
					"container_port": map[string]any{"type": "integer"},
					"data_dir":       map[string]any{"type": "string"},
					"container_data": map[string]any{"type": "string"},
					"env":            map[string]any{"type": "object"},
					"compose_yaml":   map[string]any{"type": "string", "description": "可选自定义 docker-compose.yml Go 模板"},
					"manifest_yaml":  map[string]any{"type": "string", "description": "高级模式：完整 package.yaml"},
					"templates":      map[string]any{"type": "object", "description": "高级模式：模板路径到内容的映射"},
				},
			},
		},
		{
			Name:        "opsx_store_submit_app",
			Description: "提交应用新版本到 opsx 应用商店审核队列（状态为 pending_review），待管理员审核通过后正式上架。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name":           map[string]any{"type": "string", "description": "应用标识（小写英文/数字/短横线）"},
					"version":        map[string]any{"type": "string", "description": "版本号，如 1.0.0"},
					"title":          map[string]any{"type": "string", "description": "中文展示名"},
					"category":       map[string]any{"type": "string", "description": "app | web | database | cache | runtime"},
					"description":    map[string]any{"type": "string", "description": "一句话简介"},
					"readme":         map[string]any{"type": "string", "description": "Markdown 使用说明"},
					"release_notes":  map[string]any{"type": "string", "description": "本次版本更新说明"},
					"image":          map[string]any{"type": "string", "description": "容器镜像地址（如华为云 SWR 地址）"},
					"platforms":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"host_port":      map[string]any{"type": "integer"},
					"container_port": map[string]any{"type": "integer"},
					"data_dir":       map[string]any{"type": "string"},
					"container_data": map[string]any{"type": "string"},
					"env":            map[string]any{"type": "object"},
					"compose_yaml":   map[string]any{"type": "string", "description": "可选自定义 docker-compose.yml Go 模板"},
					"manifest_yaml":  map[string]any{"type": "string", "description": "高级模式：完整 package.yaml"},
					"templates":      map[string]any{"type": "object", "description": "高级模式：模板路径到内容的映射"},
				},
			},
		},
		{
			Name:        "opsx_store_get_submission",
			Description: "查询应用提交单的审核状态（pending_review / approved / rejected）与审核意见；不传 submission_id 时返回最近的提交列表。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"submission_id": map[string]any{"type": "string", "description": "可选，提交单 ID"},
					"status":        map[string]any{"type": "string", "description": "可选过滤状态：pending_review | approved | rejected"},
				},
			},
		},
	}
}

// storeMCPHandler serves POST /mcp using MCP Streamable HTTP JSON-RPC 2.0.
// Authentication requires a valid unexpired Bearer API token with scope
// store.submit (or an authenticated admin console session).
func storeMCPHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, _, status, msg := authenticateStoreSubmitter(r, st, "package.upload", false)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		var rpcReq mcpRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&rpcReq); err != nil {
			writeJSON(w, http.StatusBadRequest, mcpRPCResponse{
				JSONRPC: "2.0",
				Error:   &mcpRPCError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			return
		}
		if rpcReq.JSONRPC == "" {
			rpcReq.JSONRPC = "2.0"
		}

		// Notifications have no id and expect HTTP 202 with empty body.
		if strings.HasPrefix(rpcReq.Method, "notifications/") && len(rpcReq.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		var result any
		var rpcErr *mcpRPCError

		switch rpcReq.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": mcpProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "opsx-store-mcp",
					"version": version.Version,
				},
				"instructions": "使用 opsx_store_get_spec 获取规范，用 opsx_store_validate_submission 校验，再用 opsx_store_submit_app 提交应用版本进入人工审核队列。",
			}
		case "ping":
			result = map[string]any{}
		case "tools/list":
			result = map[string]any{"tools": mcpToolDefinitions()}
		case "tools/call":
			var call struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(rpcReq.Params, &call); err != nil {
				rpcErr = &mcpRPCError{Code: -32602, Message: "invalid tools/call params: " + err.Error()}
			} else {
				result = executeMCPTool(r.Context(), st, call.Name, call.Arguments, actor, sourceIP(r))
			}
		default:
			rpcErr = &mcpRPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", rpcReq.Method)}
		}

		resp := mcpRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcReq.ID,
			Result:  result,
			Error:   rpcErr,
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func mcpTextResult(data any, isError bool) map[string]any {
	blob, err := json.MarshalIndent(data, "", "  ")
	text := string(blob)
	if err != nil {
		text = fmt.Sprintf("%v", data)
	}
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"isError": isError,
	}
}

func executeMCPTool(ctx context.Context, st *store.Store, name string, rawArgs json.RawMessage, actor, srcIP string) map[string]any {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	switch name {
	case "opsx_store_get_spec":
		return mcpTextResult(storeSpecDoc(), false)

	case "opsx_store_list_apps":
		var args struct {
			Arch    string `json:"arch"`
			Keyword string `json:"keyword"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		pkgs, err := st.ListPackages(ctx)
		if err != nil {
			return mcpTextResult(map[string]any{"error": err.Error()}, true)
		}
		arch := strings.TrimSpace(args.Arch)
		kw := strings.ToLower(strings.TrimSpace(args.Keyword))
		apps := make([]map[string]any, 0, len(pkgs))
		for _, rec := range pkgs {
			pkg, err := pkgformat.ParsePackage(rec.Manifest)
			if err != nil {
				continue
			}
			_, hasCompose := pkg.Runtimes["compose"]
			_, hasSystemd := pkg.Runtimes["systemd"]
			if !hasCompose && !hasSystemd {
				continue
			}
			if arch != "" && arch != "all" && len(pkg.Platforms) > 0 && !platformSupportsArch(pkg.Platforms, arch) {
				continue
			}
			if kw != "" && !strings.Contains(strings.ToLower(rec.Name), kw) {
				continue
			}
			runtimes := []string{}
			if hasCompose {
				runtimes = append(runtimes, "compose")
			}
			if hasSystemd {
				runtimes = append(runtimes, "systemd")
			}
			apps = append(apps, map[string]any{
				"package_id": rec.ID,
				"name":       rec.Name,
				"version":    rec.Version,
				"platforms":  pkg.Platforms,
				"runtimes":   runtimes,
				"trust":      rec.Trust,
			})
		}
		return mcpTextResult(map[string]any{"apps": apps, "count": len(apps)}, false)

	case "opsx_store_validate_submission":
		var req storeSubmissionRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return mcpTextResult(map[string]any{"ok": false, "error": "参数 JSON 无效: " + err.Error()}, true)
		}
		prep, err := buildAndLintSubmission(ctx, st, req)
		if err != nil {
			return mcpTextResult(map[string]any{"ok": false, "error": err.Error()}, true)
		}
		return mcpTextResult(map[string]any{
			"ok":          !prep.hasErrors,
			"package_id":  prep.pkg.ID(),
			"runtime":     prep.runtime,
			"step_count":  prep.stepCount,
			"lint_report": prep.findings,
			"files":       prep.rendered,
		}, prep.hasErrors)

	case "opsx_store_submit_app":
		var req storeSubmissionRequest
		if err := json.Unmarshal(rawArgs, &req); err != nil {
			return mcpTextResult(map[string]any{"ok": false, "error": "参数 JSON 无效: " + err.Error()}, true)
		}
		sub, _, err := createStoreSubmissionRecord(ctx, st, req, actor, "mcp", srcIP)
		if err != nil {
			return mcpTextResult(map[string]any{"ok": false, "error": err.Error()}, true)
		}
		return mcpTextResult(map[string]any{
			"ok":         true,
			"message":    "已提交至 opsx 应用商店人工审核队列，等待管理员批准后上架。",
			"submission": toSubmissionView(sub, false),
		}, false)

	case "opsx_store_get_submission":
		var args struct {
			SubmissionID string `json:"submission_id"`
			Status       string `json:"status"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		if id := strings.TrimSpace(args.SubmissionID); id != "" {
			sub, err := st.GetStoreSubmission(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				return mcpTextResult(map[string]any{"error": "未找到提交单 " + id}, true)
			}
			if err != nil {
				return mcpTextResult(map[string]any{"error": err.Error()}, true)
			}
			return mcpTextResult(map[string]any{"submission": toSubmissionView(sub, true)}, false)
		}
		rows, err := st.ListStoreSubmissions(ctx, strings.TrimSpace(args.Status))
		if err != nil {
			return mcpTextResult(map[string]any{"error": err.Error()}, true)
		}
		if len(rows) > 20 {
			rows = rows[:20]
		}
		views := make([]storeSubmissionView, 0, len(rows))
		for _, r := range rows {
			views = append(views, toSubmissionView(r, false))
		}
		return mcpTextResult(map[string]any{"submissions": views, "count": len(views)}, false)

	default:
		return mcpTextResult(map[string]any{"error": "unknown tool: " + name}, true)
	}
}
