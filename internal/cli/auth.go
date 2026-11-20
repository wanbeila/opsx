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
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/fsutil"
)

// cliSession is the persisted management-API session written by
// "opsx login" and consumed by task run/cancel and pkg deploy.
type cliSession struct {
	Server        string `json:"server"`
	SessionCookie string `json:"session_cookie"`
	CSRFToken     string `json:"csrf_token"`
}

// errNoSession is returned when a command needs a management session
// but none has been saved (or the file is unreadable).
var errNoSession = errors.New("尚未登录，请先执行 opsx login")

// sessionFilePath returns the session file location. OPSX_SESSION_FILE
// overrides the default ~/.opsx/session.json (used by tests).
func sessionFilePath() (string, error) {
	if p := os.Getenv("OPSX_SESSION_FILE"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("无法确定用户主目录: %w", err)
	}
	return filepath.Join(home, ".opsx", "session.json"), nil
}

// loadCLISession reads the saved session. A missing file yields
// errNoSession so callers can print the login hint.
func loadCLISession() (*cliSession, error) {
	path, err := sessionFilePath()
	if err != nil {
		return nil, err
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errNoSession
		}
		return nil, fmt.Errorf("读取会话文件: %w", err)
	}
	var sess cliSession
	if err := json.Unmarshal(blob, &sess); err != nil {
		return nil, fmt.Errorf("会话文件损坏，请重新执行 opsx login: %w", err)
	}
	if sess.Server == "" || sess.SessionCookie == "" {
		return nil, errNoSession
	}
	return &sess, nil
}

// saveCLISession writes the session file with 0600 permissions.
func saveCLISession(sess *cliSession) error {
	path, err := sessionFilePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("创建会话目录: %w", err)
	}
	blob, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, append(blob, '\n'), 0o600)
}

// newAPIClient builds an HTTP client for the management API. caFile,
// when set, supplies the CA pool (self-signed site CA); otherwise the
// system trust store is used (publicly trusted certificates).
func newAPIClient(caFile string) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("读取 CA 文件: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA 文件不含有效证书: %s", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   60 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

// apiResponse carries the status and body of a management API call.
type apiResponse struct {
	Status int
	Body   []byte
}

// callAPI performs an authenticated management API request using the
// saved session. A 401 answers with the login hint (the session expired
// or was revoked). Mutating requests carry the CSRF header.
func callAPI(client *http.Client, sess *cliSession, method, path string, body any) (*apiResponse, error) {
	var reader io.Reader
	if body != nil {
		blob, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(blob)
	}
	url := strings.TrimRight(sess.Server, "/") + path
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: sess.SessionCookie})
	if method != http.MethodGet && sess.CSRFToken != "" {
		req.Header.Set(auth.CSRFHeaderName, sess.CSRFToken)
		// Double-submit cookie CSRF: the backend compares the header
		// against the _csrf cookie, so both must travel together.
		req.AddCookie(&http.Cookie{Name: auth.CSRFCookieName, Value: sess.CSRFToken})
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求控制面失败: %w", err)
	}
	defer resp.Body.Close()
	blob, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("会话已失效，请重新执行 opsx login")
	}
	return &apiResponse{Status: resp.StatusCode, Body: blob}, nil
}

// apiError extracts the {"error":...} message from an API error body.
func apiError(resp *apiResponse) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(resp.Body, &e) == nil && e.Error != "" {
		return e.Error
	}
	return strings.TrimSpace(string(resp.Body))
}

// readPassword reads a password interactively, or from OPSX_PASSWORD
// when stdin is not a terminal (scripts and tests).
func readPassword(prompt string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		if pw := os.Getenv("OPSX_PASSWORD"); pw != "" {
			return pw, nil
		}
		return "", fmt.Errorf("非交互终端请设置 OPSX_PASSWORD 环境变量")
	}
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("读取密码: %w", err)
	}
	return string(pw), nil
}

// readTotpCode reads the 6-digit code, or OPSX_TOTP_CODE when stdin is
// not a terminal.
func readTotpCode(prompt string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		if code := os.Getenv("OPSX_TOTP_CODE"); code != "" {
			return code, nil
		}
		return "", fmt.Errorf("非交互终端请设置 OPSX_TOTP_CODE 环境变量")
	}
	fmt.Fprint(os.Stderr, prompt)
	code, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("读取动态码: %w", err)
	}
	return string(code), nil
}

// newLoginCommand builds "opsx login", authenticating against the
// management API and persisting the session for later commands.
func newLoginCommand() *cobra.Command {
	var (
		server   string
		username string
		caFile   string
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: "登录控制面管理 API（保存会话供 task/pkg 命令使用）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if server == "" || username == "" {
				return fmt.Errorf("--server 和 --username 必填")
			}
			password, err := readPassword("密码: ")
			if err != nil {
				return err
			}
			client, err := newAPIClient(caFile)
			if err != nil {
				return err
			}
			blob, err := json.Marshal(map[string]string{"username": username, "password": password})
			if err != nil {
				return err
			}
			url := strings.TrimRight(server, "/") + "/api/v1/auth/login"
			resp, err := client.Post(url, "application/json", bytes.NewReader(blob))
			if err != nil {
				return fmt.Errorf("请求控制面失败: %w", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("登录失败: %s", apiError(&apiResponse{Status: resp.StatusCode, Body: body}))
			}
			var out struct {
				Username           string `json:"username"`
				CSRFToken          string `json:"csrf_token"`
				TotpRequired       bool   `json:"totp_required"`
				Challenge          string `json:"challenge"`
				EnrollmentRequired bool   `json:"enrollment_required"`
			}
			if err := json.Unmarshal(body, &out); err != nil {
				return fmt.Errorf("解析登录响应: %w", err)
			}
			if out.EnrollmentRequired {
				return fmt.Errorf("请先在网页「个人安全」绑定 TOTP")
			}
			if out.TotpRequired {
				code, err := readTotpCode("动态码: ")
				if err != nil {
					return err
				}
				step, err := json.Marshal(map[string]string{"challenge": out.Challenge, "code": code})
				if err != nil {
					return err
				}
				stepResp, err := client.Post(url+"/totp", "application/json", bytes.NewReader(step))
				if err != nil {
					return fmt.Errorf("请求控制面失败: %w", err)
				}
				defer stepResp.Body.Close()
				body, err = io.ReadAll(io.LimitReader(stepResp.Body, 1<<20))
				if err != nil {
					return err
				}
				if stepResp.StatusCode != http.StatusOK {
					return fmt.Errorf("登录失败: %s", apiError(&apiResponse{Status: stepResp.StatusCode, Body: body}))
				}
				if err := json.Unmarshal(body, &out); err != nil {
					return fmt.Errorf("解析登录响应: %w", err)
				}
				resp = stepResp
			}
			var sessionCookie string
			for _, c := range resp.Cookies() {
				if c.Name == auth.SessionCookieName {
					sessionCookie = c.Value
				}
			}
			if sessionCookie == "" {
				return fmt.Errorf("登录响应缺少会话 Cookie")
			}
			sess := &cliSession{Server: server, SessionCookie: sessionCookie, CSRFToken: out.CSRFToken}
			if err := saveCLISession(sess); err != nil {
				return err
			}
			path, _ := sessionFilePath()
			fmt.Fprintf(cmd.OutOrStdout(), "登录成功：%s（会话已保存到 %s）\n", out.Username, path)
			return nil
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "控制面地址（如 https://opsx.example.com）")
	cmd.Flags().StringVar(&username, "username", "admin", "管理员用户名")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "站点 CA PEM 文件（自签证书时必填）")
	return cmd
}
