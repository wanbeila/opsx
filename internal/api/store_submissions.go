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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/store"
)

type lintFinding struct {
	Level   string `json:"level"` // "ok" | "warn" | "error"
	Code    string `json:"code"`
	Message string `json:"message"`
}

type storeSubmissionRequest struct {
	// Structured Docker Compose app fields (used when manifest_yaml is empty).
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	Title         string            `json:"title"`
	Category      string            `json:"category"`
	Description   string            `json:"description"`
	Readme        string            `json:"readme"`
	ReleaseNotes  string            `json:"release_notes"`
	Image         string            `json:"image"`
	Platforms     []string          `json:"platforms"`
	HostPort      int               `json:"host_port"`
	ContainerPort int               `json:"container_port"`
	DataDir       string            `json:"data_dir"`
	ContainerData string            `json:"container_data"`
	Env           map[string]string `json:"env"`
	ComposeYAML   string            `json:"compose_yaml"`

	// Full manifest mode (optional: overrides generated manifest & templates).
	ManifestYAML string            `json:"manifest_yaml"`
	LockYAML     string            `json:"lock_yaml"`
	Templates    map[string]string `json:"templates"`

	Source string `json:"source"`
}

type storeSubmissionView struct {
	ID            string            `json:"id"`
	PackageID     string            `json:"package_id"`
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	Title         string            `json:"title"`
	Category      string            `json:"category"`
	Description   string            `json:"description"`
	Readme        string            `json:"readme"`
	ReleaseNotes  string            `json:"release_notes"`
	ManifestYAML  string            `json:"manifest_yaml,omitempty"`
	Templates     map[string]string `json:"templates,omitempty"`
	Status        string            `json:"status"`
	LintReport    []lintFinding     `json:"lint_report"`
	SubmittedBy   string            `json:"submitted_by"`
	Source        string            `json:"source"`
	ReviewedBy    string            `json:"reviewed_by,omitempty"`
	ReviewComment string            `json:"review_comment,omitempty"`
	ReviewedAt    *time.Time        `json:"reviewed_at,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
}

type preparedSubmission struct {
	pkg        *pkgformat.Package
	manifest   []byte
	lock       []byte
	templates  map[string]string
	title      string
	category   string
	desc       string
	findings   []lintFinding
	hasErrors  bool
	rendered   []deploy.RenderedFile
	stepCount  int
	runtime    string
}

func toSubmissionView(sub store.StoreSubmission, includeBody bool) storeSubmissionView {
	var findings []lintFinding
	_ = json.Unmarshal([]byte(sub.LintReport), &findings)
	if findings == nil {
		findings = []lintFinding{}
	}
	v := storeSubmissionView{
		ID:            sub.ID,
		PackageID:     sub.PackageID,
		Name:          sub.Name,
		Version:       sub.Version,
		Title:         sub.Title,
		Category:      sub.Category,
		Description:   sub.Description,
		Readme:        sub.Readme,
		ReleaseNotes:  sub.ReleaseNotes,
		Status:        sub.Status,
		LintReport:    findings,
		SubmittedBy:   sub.SubmittedBy,
		Source:        sub.Source,
		ReviewedBy:    sub.ReviewedBy,
		ReviewComment: sub.ReviewComment,
		CreatedAt:     sub.CreatedAt,
	}
	if !sub.ReviewedAt.IsZero() {
		t := sub.ReviewedAt
		v.ReviewedAt = &t
	}
	if includeBody {
		v.ManifestYAML = string(sub.Manifest)
		var tmpls map[string]string
		_ = json.Unmarshal(sub.Templates, &tmpls)
		v.Templates = tmpls
	}
	return v
}

// storeSpecDoc returns the canonical specification & example used by AI Agents
// (via MCP), CI scripts, and developers submitting apps to the opsx App Store.
func storeSpecDoc() map[string]any {
	return map[string]any{
		"summary": "opsx 应用商店提交规范（Docker Compose 优先，镜像托管于华为云 SWR 或其它 OCI 仓库，opsx 不自建镜像库）",
		"workflow": []string{
			"1. 团队 CI 或 AI Agent 持 store.submit 作用域的 API Token 提交应用版本（支持快捷字段模式或完整 package.yaml + templates 模式）",
			"2. 服务端自动执行格式、模板渲染、Compose 编排与安全静态检查（lint）",
			"3. 通过校验的提交进入 pending_review（待审核）队列，不可绕过审核直接上架",
			"4. 平台管理员在 Web 控制台审核通过后正式上架到应用商店（可选自动签名）",
		},
		"quick_submit_fields": map[string]string{
			"name":           "必填，小写英文+数字+短横线，1-48 字符，如 order-api",
			"version":        "必填，语义化版本号，如 1.2.0",
			"title":          "可选，中文展示名，如 订单服务",
			"category":       "可选，app | web | database | cache | runtime，默认 app",
			"description":    "可选，一句话功能简介",
			"image":          "快捷模式必填，完整镜像地址，如 swr.cn-north-4.myhuaweicloud.com/org/order-api:1.2.0",
			"platforms":      "可选，默认 [linux/amd64, linux/arm64]",
			"host_port":      "可选，宿主机默认监听端口（与 container_port 成对提供时自动生成端口参数与健康检查）",
			"container_port": "可选，容器监听端口",
			"data_dir":       "可选，宿主机默认持久化目录（如 /data/order-api）",
			"container_data": "可选，容器内挂载路径（如 /app/data）",
			"env":            "可选，默认环境变量 map[string]string",
			"compose_yaml":   "可选，自定义 docker-compose.yml Go 模板（留空自动生成）",
			"readme":         "可选，Markdown 使用说明",
			"release_notes":  "可选，本次版本更新说明",
		},
		"full_manifest_fields": map[string]string{
			"manifest_yaml": "完整 opsx package.yaml 内容（支持 runtimes.compose 和/或 runtimes.systemd 及 params JSON Schema）",
			"templates":     "map[string]string，键为包内模板路径（如 templates/docker-compose.yml.tmpl），值为模板内容",
			"lock_yaml":     "可选，离线制品锁定清单（在线镜像部署留空即可）",
		},
		"security_rules": []string{
			"避免使用 privileged: true、network_mode: host 或挂载 /var/run/docker.sock；如确有需要会在审核报告中标黄提醒管理员人工确认",
			"镜像中敏感口令不要硬编码在模板中，应通过 params 字段由运维在部署时填写",
			"store.submit Token 仅允许查询商店与提交待审版本，无法自审上架或访问任何受管主机",
		},
		"example_quick_submit": map[string]any{
			"name":           "order-api",
			"version":        "1.0.0",
			"title":          "订单服务",
			"category":       "app",
			"description":    "核心订单处理后端 API",
			"image":          "swr.cn-north-4.myhuaweicloud.com/myorg/order-api:1.0.0",
			"platforms":      []string{"linux/amd64", "linux/arm64"},
			"host_port":      18080,
			"container_port": 8080,
			"data_dir":       "/data/order-api",
			"container_data": "/app/data",
			"env":            map[string]string{"APP_ENV": "prod", "TZ": "Asia/Shanghai"},
			"release_notes":  "首个稳定版本上架",
		},
	}
}

// buildAndLintSubmission validates a store submission request, produces the
// canonical manifest/lock/templates, runs dry-run rendering & step building,
// and performs security lint checks.
func buildAndLintSubmission(ctx context.Context, st *store.Store, req storeSubmissionRequest) (*preparedSubmission, error) {
	findings := make([]lintFinding, 0, 8)
	addFinding := func(level, code, msg string) {
		findings = append(findings, lintFinding{Level: level, Code: code, Message: msg})
	}

	var (
		manifestBytes []byte
		lockBytes     []byte
		tmpls         map[string]string
	)

	if strings.TrimSpace(req.ManifestYAML) != "" {
		manifestBytes = []byte(req.ManifestYAML)
		if strings.TrimSpace(req.LockYAML) != "" {
			lockBytes = []byte(req.LockYAML)
		} else {
			lockBytes = []byte("artifacts: {}\n")
		}
		tmpls = req.Templates
		if tmpls == nil {
			tmpls = map[string]string{}
		}
	} else {
		name := strings.ToLower(strings.TrimSpace(req.Name))
		ver := strings.TrimSpace(req.Version)
		img := strings.TrimSpace(req.Image)
		if !catalogAppNameRe.MatchString(name) {
			return nil, errors.New("应用标识仅支持小写字母、数字和短横线（1-48 字符）")
		}
		if !catalogAppVersionRe.MatchString(ver) {
			return nil, errors.New("版本号格式无效（例如 1.0.0）")
		}
		if img == "" {
			return nil, errors.New("请填写容器镜像地址（image）或提供完整的 manifest_yaml")
		}
		platforms := req.Platforms
		if len(platforms) == 0 {
			platforms = []string{"linux/amd64", "linux/arm64"}
		}
		provides := []string{name}
		if c := strings.TrimSpace(req.Category); c != "" && c != "app" {
			provides = append(provides, c)
		}
		paramsProps := map[string]any{
			"image": map[string]any{"type": "string", "default": img},
		}
		var preflight []map[string]any
		var health map[string]any
		if req.HostPort > 0 && req.ContainerPort > 0 {
			paramsProps["port"] = map[string]any{"type": "integer", "default": req.HostPort}
			preflight = append(preflight, map[string]any{"port_free": "{{ .Params.port }}"})
			health = map[string]any{
				"readiness": map[string]any{
					"tcp":      map[string]any{"addr": "127.0.0.1:{{ .Params.port }}"},
					"period":   "3s",
					"failures": 20,
				},
			}
		} else {
			health = map[string]any{
				"readiness": map[string]any{
					"exec":     map[string]any{"command": []string{"docker", "compose", "-p", "{{ .Instance.Name }}", "ps"}},
					"period":   "3s",
					"failures": 10,
				},
			}
		}
		if strings.TrimSpace(req.DataDir) != "" && strings.TrimSpace(req.ContainerData) != "" {
			paramsProps["data_dir"] = map[string]any{"type": "string", "default": strings.TrimSpace(req.DataDir)}
		}
		composeTmpl := strings.TrimSpace(req.ComposeYAML)
		if composeTmpl == "" {
			composeTmpl = buildDefaultComposeTemplate(name, req.HostPort, req.ContainerPort, req.DataDir, req.ContainerData, req.Env)
		}
		manifestObj := map[string]any{
			"apiVersion": "opsx.suaniao.tech/v1alpha1",
			"kind":       "Package",
			"metadata": map[string]any{
				"name":     name,
				"version":  ver,
				"revision": 1,
			},
			"platforms": platforms,
			"scope":     "instance",
			"provides":  provides,
			"params": map[string]any{
				"type":       "object",
				"properties": paramsProps,
			},
			"runtimes": map[string]any{
				"compose": map[string]any{
					"images": []map[string]any{
						{"ref": "{{ .Params.image }}"},
					},
					"files": []map[string]any{
						{"template": "templates/docker-compose.yml.tmpl", "dest": "docker-compose.yml"},
					},
				},
			},
			"upgrade": map[string]any{"rollback": "switch"},
		}
		if len(preflight) > 0 {
			manifestObj["preflight"] = preflight
		}
		if health != nil {
			manifestObj["health"] = health
		}
		var err error
		manifestBytes, err = yaml.Marshal(manifestObj)
		if err != nil {
			return nil, fmt.Errorf("编码 manifest 失败: %w", err)
		}
		lockBytes = []byte("artifacts: {}\n")
		tmpls = map[string]string{
			"templates/docker-compose.yml.tmpl": composeTmpl + "\n",
		}
	}

	parsedPkg, err := pkgformat.ParsePackage(manifestBytes)
	if err != nil {
		return nil, fmt.Errorf("manifest 解析失败: %w", err)
	}
	parsedLock, err := pkgformat.ParseLock(lockBytes)
	if err != nil {
		return nil, fmt.Errorf("lock 解析失败: %w", err)
	}
	if err := pkgformat.Validate(parsedPkg, parsedLock); err != nil {
		return nil, fmt.Errorf("manifest 校验失败: %w", err)
	}
	if _, err := pkgformat.ParsePreflight(parsedPkg.Preflight); err != nil {
		return nil, fmt.Errorf("preflight 校验失败: %w", err)
	}
	addFinding("ok", "manifest_valid", fmt.Sprintf("包清单 %s 语法与结构校验通过", parsedPkg.ID()))

	if err := render.ValidateTemplates(parsedPkg, tmpls); err != nil {
		return nil, fmt.Errorf("模板语法校验失败: %w", err)
	}
	addFinding("ok", "templates_valid", fmt.Sprintf("共 %d 个模板通过安全函数白名单与渲染校验", len(tmpls)))

	rt, err := resolveDeployRuntime(parsedPkg, "amd64", "")
	if err != nil {
		return nil, err
	}
	arch := "amd64"
	if len(parsedPkg.Platforms) > 0 {
		arch = platformArch(parsedPkg.Platforms[0])
	}
	steps, files, err := buildDeploySteps(parsedPkg, parsedLock, tmpls, rt, deploy.BuildOptions{
		Arch:            arch,
		Instance:        parsedPkg.Metadata.Name,
		AllowOnlinePull: true,
	})
	if err != nil {
		return nil, fmt.Errorf("编排试构建失败（%s）: %w", rt, err)
	}
	addFinding("ok", "deploy_dryrun", fmt.Sprintf("%s 运行时试构建通过（%d 个执行步骤）", rt, len(steps)))

	// Duplicate version check against already published catalog packages.
	hasErrors := false
	if _, err := st.GetPackage(ctx, parsedPkg.ID()); err == nil {
		hasErrors = true
		addFinding("error", "version_exists", fmt.Sprintf("商店已存在同版本包 %s，请升级版本号后重新提交", parsedPkg.ID()))
	}

	// Security review hints surfaced clearly to the human reviewer.
	if len(parsedPkg.Hooks) > 0 {
		addFinding("warn", "has_hooks", "该应用声明了生命周期钩子脚本（hooks），审核时请重点检查脚本安全性")
	}
	for _, f := range files {
		low := strings.ToLower(f.Content)
		if strings.Contains(low, "privileged: true") || strings.Contains(low, "privileged:true") {
			addFinding("warn", "privileged_container", fmt.Sprintf("%s 包含特权容器配置（privileged: true），请人工确认必要性", f.Path))
		}
		if strings.Contains(low, "network_mode: host") || strings.Contains(low, `network_mode: "host"`) {
			addFinding("warn", "host_network", fmt.Sprintf("%s 使用了宿主机网络模式（network_mode: host），请注意端口隔离", f.Path))
		}
		if strings.Contains(low, "/var/run/docker.sock") {
			addFinding("warn", "docker_sock_mount", fmt.Sprintf("%s 挂载了宿主机 /var/run/docker.sock（等同于 root 权限），请严格审核", f.Path))
		}
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = parsedPkg.Metadata.Name
	}
	category := strings.TrimSpace(req.Category)
	if category == "" {
		category = resolveCatalogMeta(parsedPkg).Category
	}
	desc := strings.TrimSpace(req.Description)
	if desc == "" {
		desc = fmt.Sprintf("应用 %s（版本 %s）", title, parsedPkg.Metadata.Version)
	}

	return &preparedSubmission{
		pkg:       parsedPkg,
		manifest:  manifestBytes,
		lock:      lockBytes,
		templates: tmpls,
		title:     title,
		category:  category,
		desc:      desc,
		findings:  findings,
		hasErrors: hasErrors,
		rendered:  files,
		stepCount: len(steps),
		runtime:   rt,
	}, nil
}

// createStoreSubmissionRecord validates and persists a submission in
// pending_review status and writes an audit record.
func createStoreSubmissionRecord(
	ctx context.Context,
	st *store.Store,
	req storeSubmissionRequest,
	actor, source, srcIP string,
) (store.StoreSubmission, *preparedSubmission, error) {
	prep, err := buildAndLintSubmission(ctx, st, req)
	if err != nil {
		return store.StoreSubmission{}, nil, err
	}
	if prep.hasErrors {
		for _, f := range prep.findings {
			if f.Level == "error" {
				return store.StoreSubmission{}, prep, errors.New(f.Message)
			}
		}
		return store.StoreSubmission{}, prep, errors.New("应用提交未通过自动校验")
	}
	tmplsJSON, err := json.Marshal(prep.templates)
	if err != nil {
		return store.StoreSubmission{}, nil, err
	}
	lintJSON, _ := json.Marshal(prep.findings)
	if source == "" {
		source = "web"
	}
	sub := store.StoreSubmission{
		ID:           uuid.NewString(),
		PackageID:    prep.pkg.ID(),
		Name:         prep.pkg.Metadata.Name,
		Version:      prep.pkg.Metadata.Version,
		Title:        prep.title,
		Category:     prep.category,
		Description:  prep.desc,
		Readme:       req.Readme,
		ReleaseNotes: req.ReleaseNotes,
		Manifest:     prep.manifest,
		Lock:         prep.lock,
		Templates:    tmplsJSON,
		Status:       store.SubmissionStatusPending,
		LintReport:   string(lintJSON),
		SubmittedBy:  actor,
		Source:       source,
		CreatedAt:    time.Now(),
	}
	if err := st.PutStoreSubmission(ctx, sub); err != nil {
		return store.StoreSubmission{}, nil, err
	}
	params, _ := json.Marshal(map[string]any{
		"package_id": sub.PackageID,
		"source":     sub.Source,
	})
	_ = audit.Log(ctx, st, audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   srcIP,
		Action:     "store.submit",
		TargetType: "store_submission",
		TargetID:   sub.ID,
		Params:     string(params),
		Result:     "success",
	})
	return sub, prep, nil
}

// authenticateStoreSubmitter accepts either:
//   - a valid unexpired Bearer API token with scope store.submit (used by MCP & CI), OR
//   - an authenticated console session cookie (with CSRF check on mutating requests)
//     holding the required RBAC action (package.read or package.upload).
func authenticateStoreSubmitter(r *http.Request, st *store.Store, sessionAction string, requireCSRF bool) (actor string, viaToken bool, status int, msg string) {
	const prefix = "Bearer "
	if h := r.Header.Get("Authorization"); len(h) > len(prefix) && h[:len(prefix)] == prefix {
		sum := sha256.Sum256([]byte(h[len(prefix):]))
		_, tokName, scope, exp, err := st.LookupAPITokenWithName(r.Context(), hex.EncodeToString(sum[:]))
		if err != nil || !exp.After(time.Now()) {
			return "", true, http.StatusUnauthorized, "invalid or expired bearer token"
		}
		if scope != store.APITokenScopeStoreSubmit {
			return "", true, http.StatusForbidden, "token scope must be store.submit"
		}
		if tokName == "" {
			tokName = "unnamed"
		}
		return "token:" + tokName, true, 0, ""
	}

	c, err := r.Cookie(auth.SessionCookieName)
	if err != nil || c.Value == "" {
		return "", false, http.StatusUnauthorized, "unauthorized"
	}
	sess, err := auth.GetSession(r.Context(), st, c.Value)
	if err != nil || sess == nil {
		return "", false, http.StatusUnauthorized, "unauthorized"
	}
	if auth.SessionIdleTimeout > 0 && time.Since(sess.LastActiveAt) > auth.SessionIdleTimeout {
		return "", false, http.StatusUnauthorized, "unauthorized"
	}
	if sess.Purpose == "enroll" {
		return "", false, http.StatusForbidden, "totp enrollment required"
	}
	_ = sess.Touch(r.Context(), st)
	if requireCSRF {
		var cookieValue string
		if csrfCookie, cerr := r.Cookie(auth.CSRFCookieName); cerr == nil {
			cookieValue = csrfCookie.Value
		}
		if !auth.ValidateCSRF(cookieValue, r.Header.Get(auth.CSRFHeaderName)) {
			return "", false, http.StatusForbidden, "csrf token missing or invalid"
		}
	}
	if sessionAction != "" {
		u, uerr := st.GetUser(r.Context(), sess.Username)
		if uerr != nil || !authz.Allows(u.Role, sessionAction) {
			return "", false, http.StatusForbidden, "forbidden"
		}
	}
	return sess.Username, false, 0, ""
}

func storeSpecHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, status, msg := authenticateStoreSubmitter(r, st, "package.read", false); status != 0 {
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, storeSpecDoc())
	}
}

func validateStoreSubmissionHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, status, msg := authenticateStoreSubmitter(r, st, "package.read", true); status != 0 {
			writeError(w, status, msg)
			return
		}
		var req storeSubmissionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		prep, err := buildAndLintSubmission(r.Context(), st, req)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":    false,
				"error": err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          !prep.hasErrors,
			"package_id":  prep.pkg.ID(),
			"runtime":     prep.runtime,
			"step_count":  prep.stepCount,
			"lint_report": prep.findings,
			"files":       prep.rendered,
		})
	}
}

func createStoreSubmissionHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, viaToken, status, msg := authenticateStoreSubmitter(r, st, "package.upload", true)
		if status != 0 {
			writeError(w, status, msg)
			return
		}
		var req storeSubmissionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		source := strings.TrimSpace(req.Source)
		if source == "" {
			if viaToken {
				source = "cli"
			} else {
				source = "web"
			}
		}
		sub, _, err := createStoreSubmissionRecord(r.Context(), st, req, actor, source, sourceIP(r))
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"submission": toSubmissionView(sub, true)})
	}
}

func listStoreSubmissionsHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, status, msg := authenticateStoreSubmitter(r, st, "package.read", false); status != 0 {
			writeError(w, status, msg)
			return
		}
		statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
		rows, err := st.ListStoreSubmissions(r.Context(), statusFilter)
		if err != nil {
			slog.Error("api: list store submissions", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		views := make([]storeSubmissionView, 0, len(rows))
		for _, row := range rows {
			views = append(views, toSubmissionView(row, false))
		}
		writeJSON(w, http.StatusOK, map[string]any{"submissions": views})
	}
}

func getStoreSubmissionHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, _, status, msg := authenticateStoreSubmitter(r, st, "package.read", false); status != 0 {
			writeError(w, status, msg)
			return
		}
		id := chi.URLParam(r, "id")
		sub, err := st.GetStoreSubmission(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "submission not found")
			return
		}
		if err != nil {
			slog.Error("api: get store submission", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"submission": toSubmissionView(sub, true)})
	}
}

func approveStoreSubmissionHandler(st *store.Store, key seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		sub, err := st.GetStoreSubmission(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "submission not found")
			return
		}
		if err != nil {
			slog.Error("api: get submission for approve", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if sub.Status != store.SubmissionStatusPending {
			writeError(w, http.StatusConflict, fmt.Sprintf("submission is already %s", sub.Status))
			return
		}
		var req struct {
			Comment      string `json:"comment"`
			SigningKeyID string `json:"signing_key_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		parsedPkg, err := pkgformat.ParsePackage(sub.Manifest)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("stored manifest invalid: %v", err))
			return
		}
		if _, err := st.GetPackage(r.Context(), parsedPkg.ID()); err == nil {
			writeError(w, http.StatusConflict, fmt.Sprintf("应用版本 %s 已在商店中存在", parsedPkg.ID()))
			return
		}

		trust := "unsigned"
		signerKeyID := ""
		if kid := strings.TrimSpace(req.SigningKeyID); kid != "" && key != (seal.Key{}) {
			sk, err := st.GetSigningKey(r.Context(), kid)
			if err != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("签名密钥 %q 不存在", kid))
				return
			}
			if _, err := pkgsign.OpenPrivateKey(key, sk.KeyID, sk.PrivKeySealed); err != nil {
				writeError(w, http.StatusInternalServerError, "无法解密签名私钥")
				return
			}
			trust = "signed"
			signerKeyID = sk.KeyID
		}

		now := time.Now()
		pkgRec := store.PackageRecord{
			ID:          parsedPkg.ID(),
			Name:        parsedPkg.Metadata.Name,
			Version:     parsedPkg.Metadata.Version,
			Revision:    parsedPkg.Metadata.Revision,
			Manifest:    sub.Manifest,
			Lock:        sub.Lock,
			Templates:   sub.Templates,
			Trust:       trust,
			SignerKeyID: signerKeyID,
			CreatedAt:   now,
		}
		if err := st.PutPackage(r.Context(), pkgRec); err != nil {
			slog.Error("api: publish approved submission", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "上架应用失败")
			return
		}

		reviewer := "admin"
		if sess := SessionFromContext(r.Context()); sess != nil {
			reviewer = sess.Username
		}
		if err := st.UpdateStoreSubmissionReview(r.Context(), id, store.SubmissionStatusApproved, reviewer, strings.TrimSpace(req.Comment), now); err != nil {
			slog.Error("api: update approved submission", "id", id, "error", err)
		}
		sub.Status = store.SubmissionStatusApproved
		sub.ReviewedBy = reviewer
		sub.ReviewComment = strings.TrimSpace(req.Comment)
		sub.ReviewedAt = now

		params, _ := json.Marshal(map[string]any{
			"package_id":     pkgRec.ID,
			"trust":          trust,
			"signer_key_id":  signerKeyID,
			"review_comment": sub.ReviewComment,
		})
		_ = audit.Log(r.Context(), st, audit.Entry{
			Timestamp:  now,
			Actor:      reviewer,
			SourceIP:   sourceIP(r),
			Action:     "store.approve",
			TargetType: "store_submission",
			TargetID:   sub.ID,
			Params:     string(params),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"submission": toSubmissionView(sub, true),
			"package_id": pkgRec.ID,
			"trust":      trust,
		})
	}
}

func rejectStoreSubmissionHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		sub, err := st.GetStoreSubmission(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "submission not found")
			return
		}
		if err != nil {
			slog.Error("api: get submission for reject", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if sub.Status != store.SubmissionStatusPending {
			writeError(w, http.StatusConflict, fmt.Sprintf("submission is already %s", sub.Status))
			return
		}
		var req struct {
			Comment string `json:"comment"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		comment := strings.TrimSpace(req.Comment)
		if comment == "" {
			writeError(w, http.StatusBadRequest, "请填写驳回原因")
			return
		}
		reviewer := "admin"
		if sess := SessionFromContext(r.Context()); sess != nil {
			reviewer = sess.Username
		}
		now := time.Now()
		if err := st.UpdateStoreSubmissionReview(r.Context(), id, store.SubmissionStatusRejected, reviewer, comment, now); err != nil {
			slog.Error("api: reject submission", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		sub.Status = store.SubmissionStatusRejected
		sub.ReviewedBy = reviewer
		sub.ReviewComment = comment
		sub.ReviewedAt = now

		params, _ := json.Marshal(map[string]any{
			"package_id":     sub.PackageID,
			"review_comment": comment,
		})
		_ = audit.Log(r.Context(), st, audit.Entry{
			Timestamp:  now,
			Actor:      reviewer,
			SourceIP:   sourceIP(r),
			Action:     "store.reject",
			TargetType: "store_submission",
			TargetID:   sub.ID,
			Params:     string(params),
			Result:     "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{"submission": toSubmissionView(sub, true)})
	}
}
