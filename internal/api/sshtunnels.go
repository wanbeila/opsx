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
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/sshtunnel"
	"github.com/suaniao-tech/opsx/internal/store"
)

func listSSHTunnelsHandler(mgr *sshtunnel.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"tunnels": mgr.List(),
		})
	}
}

// createSSHTunnelHandler serves POST /api/v1/ssh-tunnels. It writes its
// own audit entry so SSH passwords, private keys, and passphrases never
// enter the audit log.
func createSSHTunnelHandler(st *store.Store, mgr *sshtunnel.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
			return
		}
		var req struct {
			Name               string `json:"name"`
			SSHHost            string `json:"ssh_host"`
			SSHPort            int    `json:"ssh_port"`
			SSHUser            string `json:"ssh_user"`
			AuthType           string `json:"auth_type"`
			Password           string `json:"password"`
			PrivateKeyPEM      string `json:"private_key_pem"`
			Passphrase         string `json:"passphrase"`
			HostKeyFingerprint string `json:"host_key_fingerprint"`
			RemoteBindPort     int    `json:"remote_bind_port"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		actor := "anonymous"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		view, err := mgr.Start(r.Context(), sshtunnel.StartOptions{
			Name:               req.Name,
			SSHHost:            req.SSHHost,
			SSHPort:            req.SSHPort,
			SSHUser:            req.SSHUser,
			AuthType:           req.AuthType,
			Password:           req.Password,
			PrivateKeyPEM:      req.PrivateKeyPEM,
			Passphrase:         req.Passphrase,
			HostKeyFingerprint: req.HostKeyFingerprint,
			RemoteBindPort:     req.RemoteBindPort,
			CreatedBy:          actor,
		})
		if err != nil {
			writeSSHTunnelAudit(r, st, actor, "", req.SSHHost, req.SSHPort, req.SSHUser, req.AuthType, req.RemoteBindPort, "failure")
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeSSHTunnelAudit(r, st, actor, view.ID, view.SSHHost, view.SSHPort, view.SSHUser, view.AuthType, req.RemoteBindPort, "success")
		writeJSON(w, http.StatusCreated, map[string]any{"tunnel": view})
	}
}

func deleteSSHTunnelHandler(mgr *sshtunnel.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
			return
		}
		id := chi.URLParam(r, "id")
		if err := mgr.Stop(id); err != nil {
			if errors.Is(err, sshtunnel.ErrNotFound) {
				writeError(w, http.StatusNotFound, "ssh tunnel not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func writeSSHTunnelAudit(r *http.Request, st *store.Store, actor, tunnelID, host string, port int, user, authType string, remotePort int, result string) {
	params, err := json.Marshal(map[string]any{
		"ssh_host":         host,
		"ssh_port":         port,
		"ssh_user":         user,
		"auth_type":        authType,
		"remote_bind_port": remotePort,
	})
	if err != nil {
		params = []byte("{}")
	}
	target := tunnelID
	if target == "" {
		target = host
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "sshtunnel.create",
		TargetType: "sshtunnel",
		TargetID:   target,
		Params:     string(params),
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write sshtunnel audit", "error", err)
	}
}

// bootstrapSSHTunnelHandler serves POST /api/v1/ssh-tunnels/bootstrap.
// It optionally opens an SSH reverse tunnel first, mints a one-time join
// token, uploads the matching opsx-agent Linux binary over SSH, runs
// install + join, and starts the systemd service. Credentials and the
// join token never enter the audit log.
func bootstrapSSHTunnelHandler(
	st *store.Store,
	mgr *sshtunnel.Manager,
	enrollSvc *enroll.Service,
	artifacts *artifact.Service,
	dataDir string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if enrollSvc == nil || enrollSvc.CA == nil {
			writeError(w, http.StatusNotImplemented, "enrollment service not configured")
			return
		}
		var req struct {
			Name               string `json:"name"`
			SSHHost            string `json:"ssh_host"`
			SSHPort            int    `json:"ssh_port"`
			SSHUser            string `json:"ssh_user"`
			AuthType           string `json:"auth_type"`
			Password           string `json:"password"`
			PrivateKeyPEM      string `json:"private_key_pem"`
			Passphrase         string `json:"passphrase"`
			HostKeyFingerprint string `json:"host_key_fingerprint"`
			Group              string `json:"group"`
			UseReverseTunnel   bool   `json:"use_reverse_tunnel"`
			RemoteBindPort     int    `json:"remote_bind_port"`
			ServerURL          string `json:"server_url"`
			EnablePortForward  bool   `json:"enable_port_forward"`
			EnableTerminal     bool   `json:"enable_terminal"`
			EnableManage       bool   `json:"enable_manage"`
			ArtifactSHA256     string `json:"artifact_sha256"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		actor := "anonymous"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}
		group := strings.TrimSpace(req.Group)
		if group == "" {
			group = "cloud"
		}
		serverURL := strings.TrimSpace(req.ServerURL)
		hostKeyFP := strings.TrimSpace(req.HostKeyFingerprint)

		var createdTunnel *sshtunnel.TunnelView
		if req.UseReverseTunnel {
			if mgr == nil {
				writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
				return
			}
			tView, err := mgr.Start(r.Context(), sshtunnel.StartOptions{
				Name:               req.Name,
				SSHHost:            req.SSHHost,
				SSHPort:            req.SSHPort,
				SSHUser:            req.SSHUser,
				AuthType:           req.AuthType,
				Password:           req.Password,
				PrivateKeyPEM:      req.PrivateKeyPEM,
				Passphrase:         req.Passphrase,
				HostKeyFingerprint: hostKeyFP,
				RemoteBindPort:     req.RemoteBindPort,
				CreatedBy:          actor,
			})
			if err != nil {
				writeSSHBootstrapAudit(r, st, actor, req.SSHHost, req.SSHPort, req.SSHUser, group, req.UseReverseTunnel, "", "", "failure")
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			createdTunnel = &tView
			serverURL = tView.RemoteServerURL
			if hostKeyFP == "" {
				hostKeyFP = tView.HostKeyFingerprint
			}
		}
		if serverURL == "" {
			writeError(w, http.StatusBadRequest, "未开启 SSH 反向隧道时必须填写控制面接入地址（server_url）")
			return
		}

		token, err := enrollSvc.CreateToken(r.Context(), group, 15*time.Minute)
		if err != nil {
			slog.Error("api: create token for ssh bootstrap", "error", err)
			writeError(w, http.StatusInternalServerError, "创建加入令牌失败")
			return
		}
		caPin := pki.Fingerprint(enrollSvc.CA.Cert)

		artSHA := strings.TrimSpace(req.ArtifactSHA256)
		provider := func(arch string) (io.ReadCloser, string, error) {
			if artSHA != "" {
				if artifacts == nil {
					return nil, "", errors.New("未配置制品库服务")
				}
				f, meta, err := artifacts.Open(artSHA)
				if err != nil {
					return nil, "", err
				}
				label := meta.Name
				if label == "" {
					label = artSHA[:min(12, len(artSHA))]
				}
				return f, "制品库:" + label, nil
			}
			binPath, err := sshtunnel.ResolveAgentBinary(dataDir, arch)
			if err != nil {
				return nil, "", err
			}
			f, err := os.Open(binPath)
			if err != nil {
				return nil, "", err
			}
			return f, binPath, nil
		}

		res, err := sshtunnel.BootstrapAgent(r.Context(), sshtunnel.BootstrapOptions{
			SSHHost:            req.SSHHost,
			SSHPort:            req.SSHPort,
			SSHUser:            req.SSHUser,
			AuthType:           req.AuthType,
			Password:           req.Password,
			PrivateKeyPEM:      req.PrivateKeyPEM,
			Passphrase:         req.Passphrase,
			HostKeyFingerprint: hostKeyFP,
			ServerURL:          serverURL,
			Token:              token,
			CAPin:              caPin,
			EnablePortForward:  req.EnablePortForward,
			EnableTerminal:     req.EnableTerminal,
			EnableManage:       req.EnableManage,
			BinaryProvider:     provider,
		})
		if err != nil {
			writeSSHBootstrapAudit(r, st, actor, req.SSHHost, req.SSHPort, req.SSHUser, group, req.UseReverseTunnel, serverURL, res.NodeID, "failure")
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":  err.Error(),
				"result": res,
				"tunnel": createdTunnel,
			})
			return
		}
		writeSSHBootstrapAudit(r, st, actor, req.SSHHost, req.SSHPort, req.SSHUser, group, req.UseReverseTunnel, serverURL, res.NodeID, "success")
		writeJSON(w, http.StatusOK, map[string]any{
			"result": res,
			"tunnel": createdTunnel,
		})
	}
}

func writeSSHBootstrapAudit(
	r *http.Request,
	st *store.Store,
	actor, host string,
	port int,
	user, group string,
	useTunnel bool,
	serverURL, nodeID, result string,
) {
	params, err := json.Marshal(map[string]any{
		"ssh_host":           host,
		"ssh_port":           port,
		"ssh_user":           user,
		"group":              group,
		"use_reverse_tunnel": useTunnel,
		"server_url":         serverURL,
		"node_id":            nodeID,
	})
	if err != nil {
		params = []byte("{}")
	}
	target := nodeID
	if target == "" {
		target = host
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "sshtunnel.bootstrap",
		TargetType: "node",
		TargetID:   target,
		Params:     string(params),
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write ssh bootstrap audit", "error", err)
	}
}
