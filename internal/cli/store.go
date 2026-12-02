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

package cli

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// newStoreCommand builds "opsx store" for CI/CD pipelines and developers
// submitting application versions to the cloud opsx App Store review queue.
func newStoreCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "store",
		Short: "应用商店提交与审核状态查询（供 CI/CD 与研发团队使用）",
	}
	cmd.AddCommand(
		newStoreSubmitCommand(),
		newStoreStatusCommand(),
	)
	return cmd
}

func newStoreSubmitCommand() *cobra.Command {
	var (
		serverURL     string
		token         string
		insecure      bool
		dir           string
		name          string
		version       string
		title         string
		category      string
		description   string
		image         string
		hostPort      int
		containerPort int
		dataDir       string
		containerData string
		notes         string
		dryRun        bool
	)
	cmd := &cobra.Command{
		Use:   "submit",
		Short: "向云端 opsx 应用商店提交新版本（进入人工审核队列）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			srv := strings.TrimRight(strings.TrimSpace(firstNonEmpty(serverURL, os.Getenv("OPSX_SERVER"))), "/")
			tok := strings.TrimSpace(firstNonEmpty(token, os.Getenv("OPSX_STORE_TOKEN")))
			if srv == "" {
				return fmt.Errorf("请指定 --server 或设置环境变量 OPSX_SERVER")
			}
			if tok == "" {
				return fmt.Errorf("请指定 --token 或设置环境变量 OPSX_STORE_TOKEN（需 store.submit 作用域）")
			}

			payload := map[string]any{
				"source":        "cli",
				"title":         strings.TrimSpace(title),
				"category":      strings.TrimSpace(category),
				"description":   strings.TrimSpace(description),
				"release_notes": strings.TrimSpace(notes),
			}
			if strings.TrimSpace(dir) != "" {
				manifestBytes, err := os.ReadFile(filepath.Join(dir, "package.yaml"))
				if err != nil {
					return fmt.Errorf("读取 %s/package.yaml 失败: %w", dir, err)
				}
				payload["manifest_yaml"] = string(manifestBytes)
				if lockBytes, err := os.ReadFile(filepath.Join(dir, "artifacts.lock")); err == nil {
					payload["lock_yaml"] = string(lockBytes)
				}
				if readmeBytes, err := os.ReadFile(filepath.Join(dir, "README.md")); err == nil {
					payload["readme"] = string(readmeBytes)
				}
				tmpls := map[string]string{}
				tmplRoot := filepath.Join(dir, "templates")
				if _, err := os.Stat(tmplRoot); err == nil {
					err = filepath.WalkDir(tmplRoot, func(p string, d fs.DirEntry, werr error) error {
						if werr != nil || d.IsDir() {
							return werr
						}
						rel, err := filepath.Rel(dir, p)
						if err != nil {
							return err
						}
						data, err := os.ReadFile(p)
						if err != nil {
							return err
						}
						tmpls[filepath.ToSlash(rel)] = string(data)
						return nil
					})
					if err != nil {
						return fmt.Errorf("读取 templates 目录失败: %w", err)
					}
				}
				payload["templates"] = tmpls
			} else {
				payload["name"] = strings.TrimSpace(name)
				payload["version"] = strings.TrimSpace(version)
				payload["image"] = strings.TrimSpace(image)
				if hostPort > 0 {
					payload["host_port"] = hostPort
				}
				if containerPort > 0 {
					payload["container_port"] = containerPort
				}
				if strings.TrimSpace(dataDir) != "" {
					payload["data_dir"] = strings.TrimSpace(dataDir)
				}
				if strings.TrimSpace(containerData) != "" {
					payload["container_data"] = strings.TrimSpace(containerData)
				}
			}

			endpoint := srv + "/api/v1/store/submissions"
			if dryRun {
				endpoint = srv + "/api/v1/store/submissions/validate"
			}
			body, _ := json.Marshal(payload)
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, endpoint, bytes.NewReader(body))
			if err != nil {
				return err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+tok)

			client := storeHTTPClient(insecure)
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("请求 %s 失败: %w", endpoint, err)
			}
			defer resp.Body.Close()
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			if resp.StatusCode >= 400 {
				return fmt.Errorf("服务端返回 %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
			}
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, respBytes, "", "  "); err == nil {
				fmt.Fprintln(cmd.OutOrStdout(), pretty.String())
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), string(respBytes))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&serverURL, "server", "", "云端 opsx 控制面地址（或 OPSX_SERVER）")
	cmd.Flags().StringVar(&token, "token", "", "store.submit 作用域 API Token（或 OPSX_STORE_TOKEN）")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "跳过 TLS 证书校验（自签证书测试用）")
	cmd.Flags().StringVar(&dir, "dir", "", "包目录（含 package.yaml、templates/、可选 README.md）")
	cmd.Flags().StringVar(&name, "name", "", "快捷模式：应用标识（如 order-api）")
	cmd.Flags().StringVar(&version, "version", "", "快捷模式：版本号（如 1.0.0）")
	cmd.Flags().StringVar(&image, "image", "", "快捷模式：容器镜像地址（如华为云 SWR 地址）")
	cmd.Flags().StringVar(&title, "title", "", "中文展示名称")
	cmd.Flags().StringVar(&category, "category", "app", "分类：app | web | database | cache | runtime")
	cmd.Flags().StringVar(&description, "description", "", "应用简介")
	cmd.Flags().IntVar(&hostPort, "host-port", 0, "快捷模式：默认宿主机端口")
	cmd.Flags().IntVar(&containerPort, "container-port", 0, "快捷模式：容器内部端口")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "快捷模式：宿主机挂载目录")
	cmd.Flags().StringVar(&containerData, "container-data", "", "快捷模式：容器内挂载路径")
	cmd.Flags().StringVar(&notes, "notes", "", "本次版本发布说明")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "仅执行服务端校验与安全检查，不创建提交单")
	return cmd
}

func newStoreStatusCommand() *cobra.Command {
	var (
		serverURL string
		token     string
		insecure  bool
		id        string
		status    string
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "查询应用提交单的审核状态与反馈",
		RunE: func(cmd *cobra.Command, _ []string) error {
			srv := strings.TrimRight(strings.TrimSpace(firstNonEmpty(serverURL, os.Getenv("OPSX_SERVER"))), "/")
			tok := strings.TrimSpace(firstNonEmpty(token, os.Getenv("OPSX_STORE_TOKEN")))
			if srv == "" || tok == "" {
				return fmt.Errorf("请指定 --server 与 --token（或设置 OPSX_SERVER / OPSX_STORE_TOKEN）")
			}
			endpoint := srv + "/api/v1/store/submissions"
			if strings.TrimSpace(id) != "" {
				endpoint += "/" + strings.TrimSpace(id)
			} else if strings.TrimSpace(status) != "" {
				endpoint += "?status=" + strings.TrimSpace(status)
			}
			req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, endpoint, nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := storeHTTPClient(insecure).Do(req)
			if err != nil {
				return fmt.Errorf("请求 %s 失败: %w", endpoint, err)
			}
			defer resp.Body.Close()
			respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			if resp.StatusCode >= 400 {
				return fmt.Errorf("服务端返回 %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
			}
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, respBytes, "", "  "); err == nil {
				fmt.Fprintln(cmd.OutOrStdout(), pretty.String())
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), string(respBytes))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&serverURL, "server", "", "云端 opsx 控制面地址（或 OPSX_SERVER）")
	cmd.Flags().StringVar(&token, "token", "", "store.submit 作用域 API Token（或 OPSX_STORE_TOKEN）")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "跳过 TLS 证书校验（自签证书测试用）")
	cmd.Flags().StringVar(&id, "id", "", "指定提交单 ID（留空列出全部）")
	cmd.Flags().StringVar(&status, "status", "", "按状态过滤：pending_review | approved | rejected")
	return cmd
}

func storeHTTPClient(insecure bool) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}, //nolint:gosec // explicit user flag for self-signed dev servers
		},
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
