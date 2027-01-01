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
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/catalog"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
)

type runtimeReadiness struct {
	Ready            bool     `json:"ready"`
	Mode             string   `json:"mode"` // "online" | "offline" | "missing"
	MissingArtifacts []string `json:"missing_artifacts,omitempty"`
}

type catalogInstalledNodeView struct {
	NodeID          string         `json:"node_id"`
	Hostname        string         `json:"hostname"`
	Instance        string         `json:"instance"`
	PackageID       string         `json:"package_id"`
	Version         string         `json:"version"`
	PreviousVersion string         `json:"previous_version,omitempty"`
	PendingVersion  string         `json:"pending_version,omitempty"`
	Status          string         `json:"status"`
	Params          map[string]any `json:"params,omitempty"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type catalogItem struct {
	PackageID      string                      `json:"package_id"`
	Name           string                      `json:"name"`
	Version        string                      `json:"version"`
	Title          string                      `json:"title"`
	Category       string                      `json:"category"`
	Description    string                      `json:"description"`
	Readme         string                      `json:"readme,omitempty"`
	Platforms      []string                    `json:"platforms"`
	Provides       []string                    `json:"provides"`
	Scope          string                      `json:"scope"`
	Trust          string                      `json:"trust"`
	Runtimes       []string                    `json:"runtimes"`
	Recommended    string                      `json:"recommended"`
	Params         map[string]any              `json:"params,omitempty"`
	RuntimeStatus  map[string]runtimeReadiness `json:"runtime_status,omitempty"`
	InstalledNodes []catalogInstalledNodeView  `json:"installed_nodes,omitempty"`
}

type builtinAppMeta struct {
	Title       string
	Category    string
	Description string
}

var knownAppMeta = map[string]builtinAppMeta{
	"docker-engine": {
		Title:       "Docker 引擎",
		Category:    "runtime",
		Description: "容器运行时与 Docker Compose v2 插件，所有 Docker 应用的前置运行环境（支持国内镜像源一键安装与离线包安装）。",
	},
	"nginx": {
		Title:       "Nginx",
		Category:    "web",
		Description: "高性能 HTTP 与反向代理服务器，支持自定义站点配置、端口映射与健康检查。",
	},
	"postgres": {
		Title:       "PostgreSQL",
		Category:    "database",
		Description: "开源关系型数据库（PostgreSQL 16），支持自定义库名、账号密码与持久化数据目录。",
	},
	"redis": {
		Title:       "Redis",
		Category:    "cache",
		Description: "高性能内存键值缓存与消息存储，支持 AOF 持久化、访问密码与 Docker/原生双模式部署。",
	},
	"mysql": {
		Title:       "MySQL",
		Category:    "database",
		Description: "主流开源关系型数据库（MySQL 8.0），支持初始化数据库、root 密码与 Docker/原生双模式部署。",
	},
}

// catalogHandler serves GET /api/v1/catalog. arch filters by supported
// platforms (when non-empty and not "all") and selects the recommended
// runtime. Packages without a deployable runtime (compose/systemd) are skipped.
func catalogHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pkgs, err := st.ListPackages(r.Context())
		if err != nil {
			slog.Error("api: list catalog", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		arch := strings.TrimSpace(r.URL.Query().Get("arch"))
		approvedMeta := map[string]store.StoreSubmission{}
		if subs, serr := st.ListStoreSubmissions(r.Context(), store.SubmissionStatusApproved); serr == nil {
			for _, sub := range subs {
				if _, exists := approvedMeta[sub.PackageID]; !exists {
					approvedMeta[sub.PackageID] = sub
				}
			}
		}
		installedByApp := map[string][]catalogInstalledNodeView{}
		if allInst, ierr := st.ListAllInstalledApps(r.Context()); ierr == nil && len(allInst) > 0 {
			allowedNodes := map[string]bool{}
			filterByNode := false
			if user, ok := loadActionUser(w, r, st); !ok {
				return
			} else if nodes, nerr := st.ListNodes(r.Context()); nerr == nil {
				filterByNode = true
				for _, n := range nodes {
					if authz.ScopeAllows(user.Role, user.Scope, authz.Resource{Group: n.Group}) {
						allowedNodes[n.ID] = true
					}
				}
			}
			for _, row := range allInst {
				if filterByNode && !allowedNodes[row.NodeID] {
					continue
				}
				installedByApp[row.AppName] = append(installedByApp[row.AppName], catalogInstalledNodeView{
					NodeID:          row.NodeID,
					Hostname:        row.Hostname,
					Instance:        row.Instance,
					PackageID:       row.PackageID,
					Version:         row.CurrentVersion,
					PreviousVersion: row.PreviousVersion,
					PendingVersion:  row.PendingVersion,
					Status:          row.Status,
					Params:          parseSafeStoredParams(row.Values),
					UpdatedAt:       row.UpdatedAt,
				})
			}
		}
		items := make([]catalogItem, 0, len(pkgs))
		for _, rec := range pkgs {
			pkg, err := pkgformat.ParsePackage(rec.Manifest)
			if err != nil || len(pkg.Runtimes) == 0 {
				continue
			}
			if arch != "" && arch != "all" && len(pkg.Platforms) > 0 && !platformSupportsArch(pkg.Platforms, arch) {
				continue
			}
			runtimes := make([]string, 0, 2)
			if _, ok := pkg.Runtimes["compose"]; ok {
				runtimes = append(runtimes, "compose")
			}
			if _, ok := pkg.Runtimes["systemd"]; ok {
				runtimes = append(runtimes, "systemd")
			}
			if len(runtimes) == 0 {
				continue
			}
			sort.Strings(runtimes)
			recommended, ok := catalog.Recommend(pkg.Metadata.Name, arch, runtimes)
			if !ok {
				continue
			}
			lock, _ := pkgformat.ParseLock(rec.Lock)
			effectiveArch := arch
			if effectiveArch == "" || effectiveArch == "all" {
				effectiveArch = "amd64"
			}
			status := evaluateRuntimeReadiness(r.Context(), st, pkg, lock, runtimes, effectiveArch)
			meta := resolveCatalogMeta(pkg)
			readme := ""
			if sub, ok := approvedMeta[rec.ID]; ok {
				if sub.Title != "" {
					meta.Title = sub.Title
				}
				if sub.Category != "" {
					meta.Category = sub.Category
				}
				if sub.Description != "" {
					meta.Description = sub.Description
				}
				readme = sub.Readme
			}
			var paramsSchema map[string]any
			if pkg.Params.Kind != 0 {
				_ = pkg.Params.Decode(&paramsSchema)
			}
			platforms := pkg.Platforms
			if platforms == nil {
				platforms = []string{}
			}
			provides := pkg.Provides
			if provides == nil {
				provides = []string{}
			}
			items = append(items, catalogItem{
				PackageID:      rec.ID,
				Name:           rec.Name,
				Version:        rec.Version,
				Title:          meta.Title,
				Category:       meta.Category,
				Description:    meta.Description,
				Readme:         readme,
				Platforms:      platforms,
				Provides:       provides,
				Scope:          pkg.Scope,
				Trust:          rec.Trust,
				Runtimes:       runtimes,
				Recommended:    recommended,
				Params:         paramsSchema,
				RuntimeStatus:  status,
				InstalledNodes: installedByApp[rec.Name],
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"catalog": items})
	}
}

func platformSupportsArch(platforms []string, arch string) bool {
	want := "linux/" + arch
	for _, p := range platforms {
		if p == want || p == arch {
			return true
		}
	}
	return false
}

func resolveCatalogMeta(pkg *pkgformat.Package) builtinAppMeta {
	if m, ok := knownAppMeta[pkg.Metadata.Name]; ok {
		return m
	}
	cat := "app"
	for _, p := range pkg.Provides {
		switch strings.ToLower(p) {
		case "docker", "container-runtime", "runtime":
			cat = "runtime"
		case "postgres", "mysql", "mariadb", "mongodb", "database":
			cat = "database"
		case "redis", "memcached", "cache":
			cat = "cache"
		case "nginx", "web", "gateway", "proxy":
			cat = "web"
		}
	}
	return builtinAppMeta{
		Title:       pkg.Metadata.Name,
		Category:    cat,
		Description: fmt.Sprintf("应用包 %s（版本 %s）", pkg.Metadata.Name, pkg.Metadata.Version),
	}
}

func evaluateRuntimeReadiness(
	ctx context.Context,
	st *store.Store,
	pkg *pkgformat.Package,
	lock *pkgformat.Lock,
	runtimes []string,
	arch string,
) map[string]runtimeReadiness {
	out := make(map[string]runtimeReadiness, len(runtimes))
	entries := map[string]pkgformat.LockEntry{}
	if lock != nil && lock.Artifacts != nil {
		entries = lock.Artifacts
	}
	rctx := render.NewValidateContext(pkg, arch)

	for _, rt := range runtimes {
		switch rt {
		case "compose":
			crt, err := pkgformat.ParseCompose(pkg.Runtimes["compose"])
			if err != nil {
				out[rt] = runtimeReadiness{Ready: false, Mode: "missing"}
				continue
			}
			allOffline := len(crt.Images) > 0
			canOnline := true
			var missing []string
			for _, img := range crt.Images {
				ref, _ := render.Render(img.Ref, rctx)
				art := ""
				if strings.TrimSpace(img.Artifact) != "" {
					art, _ = render.Render(img.Artifact, rctx)
				}
				entry, locked := entries[art]
				if !locked && img.Artifact != "" {
					entry, locked = entries[img.Artifact]
				}
				hasOffline := false
				if locked && entry.SHA256 != "" {
					if ok, err := st.HasArtifact(ctx, entry.SHA256); err == nil && ok {
						hasOffline = true
					}
				}
				if !hasOffline {
					allOffline = false
					if strings.TrimSpace(ref) == "" {
						canOnline = false
						missing = append(missing, art)
					}
				}
			}
			if allOffline {
				out[rt] = runtimeReadiness{Ready: true, Mode: "offline"}
			} else if canOnline {
				out[rt] = runtimeReadiness{Ready: true, Mode: "online"}
			} else {
				out[rt] = runtimeReadiness{Ready: false, Mode: "missing", MissingArtifacts: missing}
			}
		case "systemd":
			// Built-in docker-engine supports online mirror installation when no
			// offline tarball is locked.
			if pkg.Metadata.Name == "docker-engine" && len(entries) == 0 {
				out[rt] = runtimeReadiness{Ready: true, Mode: "online"}
				continue
			}
			var srt struct {
				Artifacts []struct {
					Src string `yaml:"src"`
				} `yaml:"artifacts"`
			}
			systemdNode := pkg.Runtimes["systemd"]
			if err := systemdNode.Decode(&srt); err != nil {
				out[rt] = runtimeReadiness{Ready: false, Mode: "missing"}
				continue
			}
			var missing []string
			for _, a := range srt.Artifacts {
				src, _ := render.Render(a.Src, rctx)
				entry, locked := entries[src]
				if !locked {
					entry, locked = entries[a.Src]
				}
				if !locked || entry.SHA256 == "" {
					missing = append(missing, src)
					continue
				}
				if has, err := st.HasArtifact(ctx, entry.SHA256); err != nil || !has {
					missing = append(missing, src)
				}
			}
			if len(missing) == 0 {
				out[rt] = runtimeReadiness{Ready: true, Mode: "offline"}
			} else {
				out[rt] = runtimeReadiness{Ready: false, Mode: "missing", MissingArtifacts: missing}
			}
		}
	}
	return out
}

var catalogAppNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
var catalogAppVersionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$`)

// createCatalogAppHandler serves POST /api/v1/catalog/apps: creates a custom
// Docker Compose application package directly from structured inputs (e.g. a
// Huawei SWR image, port mappings, env vars, volumes, or custom compose YAML)
// and validates it end-to-end before saving to the package store.
func createCatalogAppHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name          string            `json:"name"`
			Version       string            `json:"version"`
			Image         string            `json:"image"`
			Category      string            `json:"category"`
			Platforms     []string          `json:"platforms"`
			HostPort      int               `json:"host_port"`
			ContainerPort int               `json:"container_port"`
			DataDir       string            `json:"data_dir"`
			ContainerData string            `json:"container_data"`
			Env           map[string]string `json:"env"`
			ComposeYAML   string            `json:"compose_yaml"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		req.Name = strings.ToLower(strings.TrimSpace(req.Name))
		req.Version = strings.TrimSpace(req.Version)
		req.Image = strings.TrimSpace(req.Image)
		if !catalogAppNameRe.MatchString(req.Name) {
			writeError(w, http.StatusBadRequest, "应用标识仅支持小写字母、数字和短横线（1-48 字符）")
			return
		}
		if !catalogAppVersionRe.MatchString(req.Version) {
			writeError(w, http.StatusBadRequest, "版本号格式无效（例如 1.0.0）")
			return
		}
		if req.Image == "" {
			writeError(w, http.StatusBadRequest, "请填写容器镜像地址（如 swr.cn-north-4.myhuaweicloud.com/org/app:1.0.0）")
			return
		}
		if len(req.Platforms) == 0 {
			req.Platforms = []string{"linux/amd64", "linux/arm64"}
		}
		provides := []string{req.Name}
		if c := strings.TrimSpace(req.Category); c != "" && c != "app" {
			provides = append(provides, c)
		}

		paramsProps := map[string]any{
			"image": map[string]any{"type": "string", "default": req.Image},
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
			composeTmpl = buildDefaultComposeTemplate(req.Name, req.HostPort, req.ContainerPort, req.DataDir, req.ContainerData, req.Env)
		}

		manifestObj := map[string]any{
			"apiVersion": "opsx.suaniao.tech/v1alpha1",
			"kind":       "Package",
			"metadata": map[string]any{
				"name":     req.Name,
				"version":  req.Version,
				"revision": 1,
			},
			"platforms": req.Platforms,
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

		manifestBytes, err := yaml.Marshal(manifestObj)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encode manifest failed")
			return
		}
		lockBytes := []byte("artifacts: {}\n")
		parsedPkg, err := pkgformat.ParsePackage(manifestBytes)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("无效的应用清单: %v", err))
			return
		}
		parsedLock, _ := pkgformat.ParseLock(lockBytes)
		if err := pkgformat.Validate(parsedPkg, parsedLock); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("校验应用清单失败: %v", err))
			return
		}
		tmpls := map[string]string{
			"templates/docker-compose.yml.tmpl": composeTmpl + "\n",
		}
		if err := render.ValidateTemplates(parsedPkg, tmpls); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Compose 模板校验失败: %v", err))
			return
		}
		// Dry-run step build to guarantee the compose YAML is valid.
		if _, _, err := deploy.BuildComposeSteps(parsedPkg, parsedLock, tmpls, deploy.BuildOptions{
			Arch:            "amd64",
			Instance:        req.Name,
			AllowOnlinePull: true,
		}); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("Compose 编排验证失败: %v", err))
			return
		}

		tmplsJSON, err := json.Marshal(tmpls)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encode templates failed")
			return
		}
		rec := store.PackageRecord{
			ID:        parsedPkg.ID(),
			Name:      parsedPkg.Metadata.Name,
			Version:   parsedPkg.Metadata.Version,
			Revision:  parsedPkg.Metadata.Revision,
			Manifest:  manifestBytes,
			Lock:      lockBytes,
			Templates: tmplsJSON,
			Trust:     "unsigned",
			CreatedAt: time.Now(),
		}
		if _, err := st.GetPackage(r.Context(), rec.ID); err == nil {
			writeError(w, http.StatusConflict, fmt.Sprintf("应用版本 %s 已存在，请更换版本号", rec.ID))
			return
		}
		if err := st.PutPackage(r.Context(), rec); err != nil {
			slog.Error("api: put custom catalog app", "id", rec.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "保存应用失败")
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"package_id": rec.ID,
			"name":       rec.Name,
			"version":    rec.Version,
		})
	}
}

func buildDefaultComposeTemplate(name string, hostPort, containerPort int, dataDir, containerData string, env map[string]string) string {
	var b strings.Builder
	b.WriteString("services:\n")
	b.WriteString("  " + name + ":\n")
	b.WriteString("    image: {{ .Params.image }}\n")
	b.WriteString("    restart: unless-stopped\n")
	if hostPort > 0 && containerPort > 0 {
		b.WriteString("    ports:\n")
		b.WriteString(fmt.Sprintf("      - \"{{ .Params.port }}:%d\"\n", containerPort))
	}
	if len(env) > 0 {
		keys := make([]string, 0, len(env))
		for k := range env {
			if strings.TrimSpace(k) != "" {
				keys = append(keys, strings.TrimSpace(k))
			}
		}
		sort.Strings(keys)
		if len(keys) > 0 {
			b.WriteString("    environment:\n")
			for _, k := range keys {
				v := strings.ReplaceAll(env[k], `"`, `\"`)
				b.WriteString(fmt.Sprintf("      %s: \"%s\"\n", k, v))
			}
		}
	}
	if strings.TrimSpace(dataDir) != "" && strings.TrimSpace(containerData) != "" {
		b.WriteString("    volumes:\n")
		b.WriteString(fmt.Sprintf("      - \"{{ .Params.data_dir }}:%s\"\n", strings.TrimSpace(containerData)))
	}
	return b.String()
}

// editablePreflightItem is the structured view of one package preflight check
// returned by GET /api/v1/catalog/apps/{id} and accepted by PUT /api/v1/catalog/apps/{id}.
type editablePreflightItem struct {
	Type       string   `json:"type"`
	Path       string   `json:"path,omitempty"`
	Min        string   `json:"min,omitempty"`
	Port       string   `json:"port,omitempty"`
	Constraint string   `json:"constraint,omitempty"`
	Mode       string   `json:"mode,omitempty"`
	Packages   []string `json:"packages,omitempty"`
	URL        string   `json:"url,omitempty"`
}

type catalogAppDetail struct {
	PackageID    string                  `json:"package_id"`
	Name         string                  `json:"name"`
	Version      string                  `json:"version"`
	Revision     int                     `json:"revision"`
	Trust        string                  `json:"trust"`
	SignerKeyID  string                  `json:"signer_key_id"`
	Title        string                  `json:"title"`
	Category     string                  `json:"category"`
	Description  string                  `json:"description"`
	Readme       string                  `json:"readme"`
	ManifestYAML string                  `json:"manifest_yaml"`
	Templates    map[string]string       `json:"templates"`
	Preflight    []editablePreflightItem `json:"preflight"`
}

type updateCatalogAppRequest struct {
	Title          *string                 `json:"title,omitempty"`
	Category       *string                 `json:"category,omitempty"`
	Description    *string                 `json:"description,omitempty"`
	Readme         *string                 `json:"readme,omitempty"`
	ManifestYAML   *string                 `json:"manifest_yaml,omitempty"`
	Templates      map[string]string       `json:"templates,omitempty"`
	Preflight      []editablePreflightItem `json:"preflight,omitempty"`
	ApplyPreflight bool                    `json:"apply_preflight,omitempty"`
}

func latestApprovedMetaForPackage(ctx context.Context, st *store.Store, pkg *pkgformat.Package, packageID string) (title, category, description, readme string) {
	meta := resolveCatalogMeta(pkg)
	title = meta.Title
	category = meta.Category
	description = meta.Description
	if subs, err := st.ListStoreSubmissions(ctx, store.SubmissionStatusApproved); err == nil {
		for _, sub := range subs {
			if sub.PackageID != packageID {
				continue
			}
			if sub.Title != "" {
				title = sub.Title
			}
			if sub.Category != "" {
				category = sub.Category
			}
			if sub.Description != "" {
				description = sub.Description
			}
			readme = sub.Readme
			break
		}
	}
	return title, category, description, readme
}

func toEditablePreflightItems(items []pkgformat.PreflightItem) []editablePreflightItem {
	out := make([]editablePreflightItem, 0, len(items))
	for _, it := range items {
		ed := editablePreflightItem{Type: it.Type}
		var m map[string]any
		if len(it.Args) > 0 {
			_ = json.Unmarshal(it.Args, &m)
		}
		switch it.Type {
		case "disk_free":
			if v, ok := m["path"]; ok && v != nil {
				ed.Path = fmt.Sprint(v)
			}
			if v, ok := m["min"]; ok && v != nil {
				ed.Min = fmt.Sprint(v)
			}
		case "port_free":
			if v, ok := m["port"]; ok && v != nil {
				switch n := v.(type) {
				case float64:
					ed.Port = strconv.Itoa(int(n))
				default:
					ed.Port = fmt.Sprint(v)
				}
			}
		case "kernel":
			if v, ok := m["constraint"]; ok && v != nil {
				ed.Constraint = fmt.Sprint(v)
			}
		case "cgroup":
			if v, ok := m["mode"]; ok && v != nil {
				ed.Mode = fmt.Sprint(v)
			}
		case "conflicts":
			if raw, ok := m["packages"].([]any); ok {
				pkgs := make([]string, 0, len(raw))
				for _, p := range raw {
					if s := strings.TrimSpace(fmt.Sprint(p)); s != "" {
						pkgs = append(pkgs, s)
					}
				}
				ed.Packages = pkgs
			}
		case "http":
			if v, ok := m["url"]; ok && v != nil {
				ed.URL = fmt.Sprint(v)
			}
		}
		out = append(out, ed)
	}
	return out
}

func editablePreflightToYAMLNode(items []editablePreflightItem) (*yaml.Node, error) {
	entries := make([]map[string]any, 0, len(items))
	for i, it := range items {
		typ := strings.TrimSpace(it.Type)
		switch typ {
		case "disk_free":
			path := strings.TrimSpace(it.Path)
			minVal := strings.TrimSpace(it.Min)
			if path == "" || minVal == "" {
				return nil, fmt.Errorf("第 %d 项 disk_free 必须填写路径和最小空间（如 /data/docker 与 5Gi）", i+1)
			}
			entries = append(entries, map[string]any{
				"disk_free": map[string]any{
					"path": path,
					"min":  minVal,
				},
			})
		case "port_free":
			p := strings.TrimSpace(it.Port)
			if p == "" {
				return nil, fmt.Errorf("第 %d 项 port_free 必须填写端口号或模板表达式", i+1)
			}
			if n, err := strconv.Atoi(p); err == nil {
				entries = append(entries, map[string]any{"port_free": n})
			} else {
				entries = append(entries, map[string]any{"port_free": p})
			}
		case "kernel":
			c := strings.TrimSpace(it.Constraint)
			if c == "" {
				return nil, fmt.Errorf("第 %d 项 kernel 必须填写版本约束（如 >=4.18）", i+1)
			}
			entries = append(entries, map[string]any{"kernel": c})
		case "cgroup":
			m := strings.TrimSpace(it.Mode)
			if m == "" {
				m = "v2_or_v1"
			}
			entries = append(entries, map[string]any{"cgroup": m})
		case "conflicts":
			pkgs := make([]string, 0, len(it.Packages))
			for _, p := range it.Packages {
				if s := strings.TrimSpace(p); s != "" {
					pkgs = append(pkgs, s)
				}
			}
			entries = append(entries, map[string]any{"conflicts": pkgs})
		case "http":
			u := strings.TrimSpace(it.URL)
			if u == "" {
				return nil, fmt.Errorf("第 %d 项 http 必须填写检查 URL", i+1)
			}
			entries = append(entries, map[string]any{"http": map[string]any{"url": u}})
		case "clock", "docker_ready", "policy_manage":
			entries = append(entries, map[string]any{typ: map[string]any{}})
		default:
			return nil, fmt.Errorf("第 %d 项包含不支持的预检类型 %q", i+1, typ)
		}
	}
	var node yaml.Node
	if err := node.Encode(entries); err != nil {
		return nil, err
	}
	return &node, nil
}

// patchManifestPreflight replaces or removes the top-level `preflight` field
// in a YAML manifest while preserving all other fields and comments.
func patchManifestPreflight(manifest []byte, items []editablePreflightItem) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(manifest, &doc); err != nil {
		return nil, fmt.Errorf("解析 package.yaml 失败: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("package.yaml 根节点必须是 YAML 映射对象")
	}
	root := doc.Content[0]
	foundIdx := -1
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "preflight" {
			foundIdx = i
			break
		}
	}
	if len(items) == 0 {
		if foundIdx >= 0 {
			root.Content = append(root.Content[:foundIdx], root.Content[foundIdx+2:]...)
		}
	} else {
		seqNode, err := editablePreflightToYAMLNode(items)
		if err != nil {
			return nil, err
		}
		if foundIdx >= 0 {
			root.Content[foundIdx+1] = seqNode
		} else {
			keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "preflight"}
			root.Content = append(root.Content, keyNode, seqNode)
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, fmt.Errorf("编码 package.yaml 失败: %w", err)
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}

func buildCatalogAppDetail(ctx context.Context, st *store.Store, rec store.PackageRecord) (catalogAppDetail, error) {
	pkg, err := pkgformat.ParsePackage(rec.Manifest)
	if err != nil {
		return catalogAppDetail{}, err
	}
	preflightItems, err := pkgformat.ParsePreflight(pkg.Preflight)
	if err != nil {
		preflightItems = nil
	}
	tmpls, err := packageTemplates(rec)
	if err != nil {
		return catalogAppDetail{}, err
	}
	title, category, description, readme := latestApprovedMetaForPackage(ctx, st, pkg, rec.ID)
	return catalogAppDetail{
		PackageID:    rec.ID,
		Name:         rec.Name,
		Version:      rec.Version,
		Revision:     rec.Revision,
		Trust:        rec.Trust,
		SignerKeyID:  rec.SignerKeyID,
		Title:        title,
		Category:     category,
		Description:  description,
		Readme:       readme,
		ManifestYAML: string(rec.Manifest),
		Templates:    tmpls,
		Preflight:    toEditablePreflightItems(preflightItems),
	}, nil
}

// getCatalogAppHandler serves GET /api/v1/catalog/apps/{id}.
func getCatalogAppHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		rec, err := st.GetPackage(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "package not found")
			return
		}
		if err != nil {
			slog.Error("api: get catalog app", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		detail, err := buildCatalogAppDetail(r.Context(), st, rec)
		if err != nil {
			slog.Error("api: build catalog app detail", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, detail)
	}
}

// updateCatalogAppHandler serves PUT /api/v1/catalog/apps/{id}.
// It validates package.yaml, preflight rules and templates end-to-end before
// persisting, marks built-in edits as local-edit so restarts preserve them,
// downgrades modified signed packages to unsigned (never keeping stale
// signature claims), and records a structured catalog.app_update audit log.
func updateCatalogAppHandler(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		rec, err := st.GetPackage(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "package not found")
			return
		}
		if err != nil {
			slog.Error("api: get catalog app for update", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		var req updateCatalogAppRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		manifestBytes := rec.Manifest
		if req.ManifestYAML != nil && strings.TrimSpace(*req.ManifestYAML) != "" {
			manifestBytes = []byte(*req.ManifestYAML)
		}
		if req.ApplyPreflight {
			patched, err := patchManifestPreflight(manifestBytes, req.Preflight)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			manifestBytes = patched
		}

		parsedPkg, err := pkgformat.ParsePackage(manifestBytes)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("package.yaml 解析失败: %v", err))
			return
		}
		if parsedPkg.ID() != rec.ID {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("不允许通过编辑修改应用标识/版本号（原 ID 为 %s，提交为 %s）", rec.ID, parsedPkg.ID()))
			return
		}
		parsedLock, err := pkgformat.ParseLock(rec.Lock)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := pkgformat.Validate(parsedPkg, parsedLock); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("应用清单校验失败: %v", err))
			return
		}
		if _, err := pkgformat.ParsePreflight(parsedPkg.Preflight); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("预检配置校验失败: %v", err))
			return
		}

		existingTmpls, err := packageTemplates(rec)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		nextTmpls := existingTmpls
		if req.Templates != nil {
			nextTmpls = req.Templates
		}
		if err := render.ValidateTemplates(parsedPkg, nextTmpls); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("模板校验失败: %v", err))
			return
		}

		manifestChanged := !bytes.Equal(manifestBytes, rec.Manifest)
		templatesChanged := !stringMapsEqual(nextTmpls, existingTmpls)

		trust := rec.Trust
		signerKeyID := rec.SignerKeyID
		if manifestChanged || templatesChanged {
			if rec.Trust == builtin.TrustBuiltin {
				// Keep TrustBuiltin provenance while moving SignerKeyID off
				// "builtin" so builtin.Register preserves local edits across restarts.
				trust = builtin.TrustBuiltin
				signerKeyID = "local-edit"
			} else if rec.Trust == "signed" {
				// Never keep stale Ed25519 signature trust after modifying bytes.
				trust = "unsigned"
				signerKeyID = "local-edit"
			} else if signerKeyID == "" {
				signerKeyID = "local-edit"
			}
		}

		tmplsJSON := rec.Templates
		if templatesChanged || (req.Templates != nil && len(nextTmpls) > 0) {
			encoded, err := json.Marshal(nextTmpls)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "encode templates failed")
				return
			}
			tmplsJSON = encoded
		}

		updatedRec := rec
		updatedRec.Manifest = manifestBytes
		updatedRec.Templates = tmplsJSON
		updatedRec.Trust = trust
		updatedRec.SignerKeyID = signerKeyID

		if manifestChanged || templatesChanged {
			if err := st.PutPackage(r.Context(), updatedRec); err != nil {
				slog.Error("api: update catalog app package", "id", id, "error", err)
				writeError(w, http.StatusInternalServerError, "保存应用修改失败")
				return
			}
		}

		actor := "admin"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		now := time.Now()

		// Update catalog display metadata (title/category/description/readme) if any field changed.
		curTitle, curCat, curDesc, curReadme := latestApprovedMetaForPackage(r.Context(), st, parsedPkg, rec.ID)
		newTitle, newCat, newDesc, newReadme := curTitle, curCat, curDesc, curReadme
		if req.Title != nil {
			if s := strings.TrimSpace(*req.Title); s != "" {
				newTitle = s
			}
		}
		if req.Category != nil {
			if s := strings.TrimSpace(*req.Category); s != "" {
				newCat = s
			}
		}
		if req.Description != nil {
			newDesc = strings.TrimSpace(*req.Description)
		}
		if req.Readme != nil {
			newReadme = *req.Readme
		}
		metaChanged := newTitle != curTitle || newCat != curCat || newDesc != curDesc || newReadme != curReadme
		if metaChanged {
			if err := st.PutStoreSubmission(r.Context(), store.StoreSubmission{
				ID:            newCatalogEditSubID(),
				PackageID:     updatedRec.ID,
				Name:          updatedRec.Name,
				Version:       updatedRec.Version,
				Title:         newTitle,
				Category:      newCat,
				Description:   newDesc,
				Readme:        newReadme,
				Manifest:      updatedRec.Manifest,
				Lock:          updatedRec.Lock,
				Templates:     updatedRec.Templates,
				Status:        store.SubmissionStatusApproved,
				SubmittedBy:   actor,
				Source:        "web_edit",
				ReviewedBy:    actor,
				ReviewComment: "控制台编辑更新",
				ReviewedAt:    now,
				CreatedAt:     now,
			}); err != nil {
				slog.Error("api: save catalog app metadata edit", "id", id, "error", err)
				writeError(w, http.StatusInternalServerError, "保存展示信息失败")
				return
			}
		}

		auditParams, _ := json.Marshal(map[string]any{
			"package_id":        updatedRec.ID,
			"manifest_changed":  manifestChanged,
			"templates_changed": templatesChanged,
			"meta_changed":      metaChanged,
			"apply_preflight":   req.ApplyPreflight,
			"trust_before":      rec.Trust,
			"trust_after":       updatedRec.Trust,
		})
		_ = audit.Log(r.Context(), st, audit.Entry{
			Timestamp:  now,
			Actor:      actor,
			SourceIP:   sourceIP(r),
			Action:     "catalog.app_update",
			TargetType: "package",
			TargetID:   updatedRec.ID,
			Params:     string(auditParams),
			Result:     "success",
		})

		detail, err := buildCatalogAppDetail(r.Context(), st, updatedRec)
		if err != nil {
			slog.Error("api: build updated catalog app detail", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, detail)
	}
}

func stringMapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func newCatalogEditSubID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "sub-edit-" + hex.EncodeToString(b[:])
}
