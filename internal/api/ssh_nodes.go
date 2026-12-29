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
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/enroll"
	"github.com/suaniao-tech/opsx/internal/identity"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/sshtunnel"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
)

// sshSecretPayload holds encrypted-at-rest SSH credential material for a node.
// It is never serialized into API responses or audit records.
type sshSecretPayload struct {
	Password          string `json:"password,omitempty"`
	PrivateKeyPEM     string `json:"private_key_pem,omitempty"`
	Passphrase        string `json:"passphrase,omitempty"`
	JumpPassword      string `json:"jump_password,omitempty"`
	JumpPrivateKeyPEM string `json:"jump_private_key_pem,omitempty"`
	JumpPassphrase    string `json:"jump_passphrase,omitempty"`
}

var errMasterKeyUnavailable = errors.New("master key not configured")

func nodeSSHAAD(nodeID string) []byte {
	return []byte("node-ssh:" + nodeID)
}

// sealNodeSSHSecret encrypts SSH credential material bound to nodeID via AEAD.
func sealNodeSSHSecret(master seal.Key, nodeID string, s sshSecretPayload) ([]byte, error) {
	if s.Password == "" && s.PrivateKeyPEM == "" && s.Passphrase == "" {
		return nil, nil
	}
	if master == (seal.Key{}) {
		return nil, errMasterKeyUnavailable
	}
	plain, err := json.Marshal(s)
	if err != nil {
		return nil, errors.New("failed to encode ssh credentials")
	}
	sealed, err := seal.Seal(master, plain, nodeSSHAAD(nodeID))
	if err != nil {
		return nil, errors.New("failed to seal ssh credentials")
	}
	return sealed, nil
}

// openNodeSSHSecret decrypts SSH credential material previously sealed for nodeID.
func openNodeSSHSecret(master seal.Key, nodeID string, sealed []byte) (sshSecretPayload, error) {
	if len(sealed) == 0 {
		return sshSecretPayload{}, nil
	}
	if master == (seal.Key{}) {
		return sshSecretPayload{}, errMasterKeyUnavailable
	}
	plain, err := seal.Open(master, sealed, nodeSSHAAD(nodeID))
	if err != nil {
		return sshSecretPayload{}, errors.New("failed to decrypt ssh credentials")
	}
	var s sshSecretPayload
	if err := json.Unmarshal(plain, &s); err != nil {
		return sshSecretPayload{}, errors.New("failed to decode ssh credentials")
	}
	return s, nil
}

type sshProbeTarget struct {
	Host          string
	Port          int
	User          string
	AuthType      string
	Password      string
	PrivateKeyPEM string
	Passphrase    string
	HostKeyFP     string
	Jump          *sshdeploy.JumpParams
}

type sshProbeResult struct {
	OS                     string `json:"os"`
	Arch                   string `json:"arch"`
	DockerVersion          string `json:"docker_version,omitempty"`
	HostKeyFingerprint     string `json:"host_key_fingerprint,omitempty"`
	JumpHostKeyFingerprint string `json:"jump_host_key_fingerprint,omitempty"`
}

type sshProbeFunc func(ctx context.Context, target sshProbeTarget) (sshProbeResult, error)

// defaultSSHProbe and bootstrapAgentFn are package-level hooks overridden in unit tests.
var (
	defaultSSHProbe  sshProbeFunc = probeSSHHost
	bootstrapAgentFn              = sshtunnel.BootstrapAgent
)

func probeSSHHost(ctx context.Context, target sshProbeTarget) (sshProbeResult, error) {
	var res sshProbeResult
	client, observedFP, err := sshdeploy.Dial(ctx, sshdeploy.ConnParams{
		Host:          target.Host,
		Port:          target.Port,
		User:          target.User,
		AuthType:      target.AuthType,
		Password:      target.Password,
		PrivateKeyPEM: target.PrivateKeyPEM,
		Passphrase:    target.Passphrase,
		HostKeyFP:     target.HostKeyFP,
		Jump:          target.Jump,
	})
	if err != nil {
		return res, err
	}
	defer client.Close()

	out, err := client.Exec(ctx, "uname -s && uname -m && (docker --version 2>/dev/null || true)", nil)
	if err != nil {
		return res, fmt.Errorf("probe command failed: %w", err)
	}

	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return res, errors.New("unexpected probe output from remote host")
	}
	res.OS = strings.TrimSpace(lines[0])
	res.Arch = normalizeProbeArch(strings.TrimSpace(lines[1]))
	if len(lines) >= 3 {
		res.DockerVersion = parseDockerVersion(strings.TrimSpace(lines[2]))
	}
	res.HostKeyFingerprint = observedFP
	res.JumpHostKeyFingerprint = client.JumpHostKeyFP()
	return res, nil
}

func buildProbeSSHAuth(authType, password, privateKeyPEM, passphrase string) (ssh.AuthMethod, error) {
	switch authType {
	case "password":
		if password == "" {
			return nil, errors.New("ssh password is required")
		}
		return ssh.Password(password), nil
	case "key":
		keyPEM := strings.TrimSpace(privateKeyPEM)
		if keyPEM == "" {
			return nil, errors.New("ssh private key is required")
		}
		var (
			signer ssh.Signer
			err    error
		)
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(keyPEM), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(keyPEM))
		}
		if err != nil {
			return nil, errors.New("failed to parse ssh private key")
		}
		return ssh.PublicKeys(signer), nil
	default:
		return nil, fmt.Errorf("unsupported ssh auth_type %q", authType)
	}
}

func normalizeProbeArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "loongarch64", "loong64":
		return "loong64"
	default:
		return strings.TrimSpace(raw)
	}
}

func parseDockerVersion(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	// Standard output: "Docker version 24.0.7, build afdd53b"
	if rest, ok := strings.CutPrefix(line, "Docker version "); ok {
		if ver, _, found := strings.Cut(rest, ","); found {
			return strings.TrimSpace(ver)
		}
		return strings.TrimSpace(rest)
	}
	return line
}

func validateSSHAuthType(raw, fallback string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		v = fallback
	}
	if v != "key" && v != "password" {
		return "", fmt.Errorf("auth_type must be \"key\" or \"password\"")
	}
	return v, nil
}

func validateSSHCredentialMode(raw, fallback string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		v = fallback
	}
	if v != store.SSHCredentialStored && v != store.SSHCredentialEphemeral {
		return "", fmt.Errorf("credential_mode must be \"stored\" or \"ephemeral\"")
	}
	return v, nil
}

func validateSSHHost(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("host is required")
	}
	if hasSpaceOrControl(v) {
		return "", errors.New("invalid host")
	}
	return v, nil
}

func validateSSHUser(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("user is required")
	}
	if hasSpaceOrControl(v) {
		return "", errors.New("invalid user")
	}
	return v, nil
}

func validateSSHPort(port, fallback int) (int, error) {
	if port == 0 {
		port = fallback
	}
	if port < 1 || port > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return port, nil
}

var forbiddenDeployRoots = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
	"/lib": true, "/lib64": true, "/proc": true, "/root": true, "/run": true,
	"/sbin": true, "/sys": true, "/usr": true, "/var": true,
}

func validateDeployRoot(raw, fallback string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		v = fallback
	}
	if hasSpaceOrControl(v) || strings.Contains(v, "\\") {
		return "", errors.New("invalid deploy_root")
	}
	if slices.Contains(strings.Split(v, "/"), "..") {
		return "", errors.New("deploy_root must not contain path traversal")
	}
	cleaned := path.Clean(v)
	if !path.IsAbs(cleaned) {
		return "", errors.New("deploy_root must be an absolute path")
	}
	if forbiddenDeployRoots[cleaned] {
		return "", errors.New("deploy_root must not be root or a system directory")
	}
	return cleaned, nil
}

func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func scrubSecretsFromMessage(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		if s != "" {
			out = strings.ReplaceAll(out, s, "***")
		}
	}
	return out
}

func writeNodeSSHAudit(r *http.Request, st *store.Store, action, targetID, result string, fields map[string]any) {
	actor := "unknown"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	params, err := json.Marshal(fields)
	if err != nil {
		params = []byte("{}")
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     action,
		TargetType: "node",
		TargetID:   targetID,
		Params:     string(params),
		Result:     result,
	}
	if err := audit.Log(r.Context(), st, entry); err != nil {
		slog.Error("api: write node ssh audit", "action", action, "target_id", targetID, "error", err)
	}
}

type sshOneShotCreds struct {
	AuthType           string
	Password           string
	PrivateKeyPEM      string
	Passphrase         string
	HostKeyFP          string
	HostKeyFingerprint string
	JumpPassword       string
	JumpPrivateKeyPEM  string
	JumpPassphrase     string
}

// resolveNodeSSHCreds resolves effective credentials for an SSH operation:
// explicit one-shot credentials override stored secrets; otherwise stored
// credentials are opened with master.
func resolveNodeSSHCreds(n store.Node, master seal.Key, oneShot sshOneShotCreds) (authType string, payload sshSecretPayload, hostKeyFP string, status int, err error) {
	authType = n.SSH.AuthType
	if authType == "" {
		authType = "key"
	}
	if strings.TrimSpace(oneShot.AuthType) != "" {
		authType, err = validateSSHAuthType(oneShot.AuthType, authType)
		if err != nil {
			return "", sshSecretPayload{}, "", http.StatusBadRequest, err
		}
	}
	hostKeyFP = strings.TrimSpace(n.SSH.HostKeyFP)
	if fp := strings.TrimSpace(oneShot.HostKeyFP); fp != "" {
		hostKeyFP = fp
	} else if fp := strings.TrimSpace(oneShot.HostKeyFingerprint); fp != "" {
		hostKeyFP = fp
	}

	if oneShot.Password != "" || strings.TrimSpace(oneShot.PrivateKeyPEM) != "" {
		payload = sshSecretPayload{
			Password:          oneShot.Password,
			PrivateKeyPEM:     strings.TrimSpace(oneShot.PrivateKeyPEM),
			Passphrase:        oneShot.Passphrase,
			JumpPassword:      oneShot.JumpPassword,
			JumpPrivateKeyPEM: strings.TrimSpace(oneShot.JumpPrivateKeyPEM),
			JumpPassphrase:    oneShot.JumpPassphrase,
		}
		if authType == "password" && payload.Password == "" {
			return "", sshSecretPayload{}, "", http.StatusBadRequest, errors.New("password is required for password auth")
		}
		if authType == "key" && payload.PrivateKeyPEM == "" {
			return "", sshSecretPayload{}, "", http.StatusBadRequest, errors.New("private_key_pem is required for key auth")
		}
		return authType, payload, hostKeyFP, http.StatusOK, nil
	}

	if n.SSH.CredentialMode == store.SSHCredentialStored && len(n.SSH.SecretSealed) > 0 {
		opened, openErr := openNodeSSHSecret(master, n.ID, n.SSH.SecretSealed)
		if openErr != nil {
			if errors.Is(openErr, errMasterKeyUnavailable) {
				return "", sshSecretPayload{}, "", http.StatusNotImplemented, openErr
			}
			return "", sshSecretPayload{}, "", http.StatusInternalServerError, openErr
		}
		if oneShot.JumpPassword != "" {
			opened.JumpPassword = oneShot.JumpPassword
		}
		if strings.TrimSpace(oneShot.JumpPrivateKeyPEM) != "" {
			opened.JumpPrivateKeyPEM = strings.TrimSpace(oneShot.JumpPrivateKeyPEM)
			opened.JumpPassphrase = oneShot.JumpPassphrase
		}
		return authType, opened, hostKeyFP, http.StatusOK, nil
	}

	return "", sshSecretPayload{}, "", http.StatusBadRequest, errors.New("ssh credentials are required (provide one-shot credentials or store credentials on the node)")
}

// createSSHNodeHandler serves POST /api/v1/nodes/ssh: registers an agentless
// SSH-managed node. Handler-owned audit ensures secrets never enter audit logs.
func createSSHNodeHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isAccessModeAllowed(r.Context(), st, store.AccessModeSSH) {
			writeError(w, http.StatusForbidden, "ssh access mode is disabled by policy")
			return
		}
		var req struct {
			ID                string `json:"id"`
			Hostname          string `json:"hostname"`
			Group             string `json:"group"`
			Host              string `json:"host"`
			Port              int    `json:"port"`
			User              string `json:"user"`
			AuthType          string `json:"auth_type"`
			CredentialMode    string `json:"credential_mode"`
			Password          string `json:"password"`
			PrivateKeyPEM     string `json:"private_key_pem"`
			Passphrase        string `json:"passphrase"`
			HostKeyFP         string `json:"host_key_fp"`
			DeployRoot        string `json:"deploy_root"`
			JumpHost          string `json:"jump_host"`
			JumpPort          int    `json:"jump_port"`
			JumpUser          string `json:"jump_user"`
			JumpAuthType      string `json:"jump_auth_type"`
			JumpPassword      string `json:"jump_password"`
			JumpPrivateKeyPEM string `json:"jump_private_key_pem"`
			JumpPassphrase    string `json:"jump_passphrase"`
			JumpHostKeyFP     string `json:"jump_host_key_fp"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		host, err := validateSSHHost(req.Host)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		user, err := validateSSHUser(req.User)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		port, err := validateSSHPort(req.Port, 22)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		authType, err := validateSSHAuthType(req.AuthType, "key")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		credMode, err := validateSSHCredentialMode(req.CredentialMode, store.SSHCredentialEphemeral)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		deployRoot, err := validateDeployRoot(req.DeployRoot, "/opt/apps")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}

		group := strings.TrimSpace(req.Group)
		if group == "" {
			group = "default"
		}
		allowed, ok := scopeAllows(w, r, st, authz.Resource{Group: group})
		if !ok {
			return
		}
		if !allowed {
			writeError(w, http.StatusForbidden, "forbidden")
			return
		}

		nodeID := strings.TrimSpace(req.ID)
		if nodeID == "" {
			nodeID = uuid.NewString()
		} else if hasSpaceOrControl(nodeID) || strings.Contains(nodeID, "/") {
			writeError(w, http.StatusBadRequest, "invalid node id")
			return
		}

		hostname := strings.TrimSpace(req.Hostname)
		if hostname == "" {
			hostname = host
		}

		jumpHost := strings.TrimSpace(req.JumpHost)
		jumpPort := 22
		jumpUser := strings.TrimSpace(req.JumpUser)
		jumpAuthType := "key"
		if jumpHost != "" {
			if hasSpaceOrControl(jumpHost) {
				writeError(w, http.StatusBadRequest, "invalid jump_host")
				return
			}
			var jerr error
			jumpPort, jerr = validateSSHPort(req.JumpPort, 22)
			if jerr != nil {
				writeError(w, http.StatusBadRequest, "jump_"+jerr.Error())
				return
			}
			if jumpUser != "" && hasSpaceOrControl(jumpUser) {
				writeError(w, http.StatusBadRequest, "invalid jump_user")
				return
			}
			jumpAuthType, jerr = validateSSHAuthType(req.JumpAuthType, authType)
			if jerr != nil {
				writeError(w, http.StatusBadRequest, "jump_"+jerr.Error())
				return
			}
		}

		var sealed []byte
		if credMode == store.SSHCredentialStored {
			var payload sshSecretPayload
			switch authType {
			case "password":
				if req.Password == "" {
					writeError(w, http.StatusBadRequest, "password is required when credential_mode is stored and auth_type is password")
					return
				}
				payload.Password = req.Password
			case "key":
				keyPEM := strings.TrimSpace(req.PrivateKeyPEM)
				if keyPEM == "" {
					writeError(w, http.StatusBadRequest, "private_key_pem is required when credential_mode is stored and auth_type is key")
					return
				}
				payload.PrivateKeyPEM = keyPEM
				payload.Passphrase = req.Passphrase
			}
			if jumpHost != "" {
				payload.JumpPassword = req.JumpPassword
				payload.JumpPrivateKeyPEM = strings.TrimSpace(req.JumpPrivateKeyPEM)
				payload.JumpPassphrase = req.JumpPassphrase
			}
			sealed, err = sealNodeSSHSecret(master, nodeID, payload)
			if err != nil {
				if errors.Is(err, errMasterKeyUnavailable) {
					writeError(w, http.StatusNotImplemented, "master key not configured; cannot store ssh credentials")
					return
				}
				slog.Error("api: seal node ssh credentials", "node_id", nodeID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
		// When credential_mode == "ephemeral", sealed remains nil even if
		// the request accidentally included password/private_key_pem/passphrase.

		node := store.Node{
			ID:         nodeID,
			Hostname:   hostname,
			Role:       pki.RoleAgent,
			Group:      group,
			Identity:   identity.Features{Hostname: hostname},
			Status:     store.StatusPending,
			LastAddr:   host,
			CreatedAt:  time.Now(),
			AccessMode: store.AccessModeSSH,
			SSH: store.NodeSSHConfig{
				Host:           host,
				Port:           port,
				User:           user,
				AuthType:       authType,
				CredentialMode: credMode,
				SecretSealed:   sealed,
				HostKeyFP:      strings.TrimSpace(req.HostKeyFP),
				DeployRoot:     deployRoot,
				JumpHost:       jumpHost,
				JumpPort:       jumpPort,
				JumpUser:       jumpUser,
				JumpAuthType:   jumpAuthType,
				JumpHostKeyFP:  strings.TrimSpace(req.JumpHostKeyFP),
			},
		}
		if err := st.CreateNode(r.Context(), node); err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") || strings.Contains(strings.ToLower(err.Error()), "primary key") {
				writeError(w, http.StatusConflict, "node id already exists")
				return
			}
			slog.Error("api: create ssh node", "node_id", nodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		writeNodeSSHAudit(r, st, "node.ssh_create", node.ID, "success", map[string]any{
			"hostname":        node.Hostname,
			"group":           node.Group,
			"host":            node.SSH.Host,
			"port":            node.SSH.Port,
			"user":            node.SSH.User,
			"auth_type":       node.SSH.AuthType,
			"credential_mode": node.SSH.CredentialMode,
			"has_credential":  len(node.SSH.SecretSealed) > 0,
			"deploy_root":     node.SSH.DeployRoot,
		})
		writeJSON(w, http.StatusCreated, map[string]any{"node": newNodeView(node)})
	}
}

// updateSSHNodeHandler serves PUT /api/v1/nodes/{id}/ssh: updates a node's
// SSH connection configuration and credentials.
func updateSSHNodeHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		existing, err := st.GetNode(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: get node for ssh update", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, existing.Group) {
			return
		}

		var req struct {
			Host              string  `json:"host"`
			Port              int     `json:"port"`
			User              string  `json:"user"`
			AuthType          string  `json:"auth_type"`
			CredentialMode    string  `json:"credential_mode"`
			Password          string  `json:"password"`
			PrivateKeyPEM     string  `json:"private_key_pem"`
			Passphrase        string  `json:"passphrase"`
			ClearCredential   bool    `json:"clear_credential"`
			ClearHostKeyFP    bool    `json:"clear_host_key_fp"`
			HostKeyFP         string  `json:"host_key_fp"`
			DeployRoot        string  `json:"deploy_root"`
			JumpHost          *string `json:"jump_host"`
			JumpPort          int     `json:"jump_port"`
			JumpUser          string  `json:"jump_user"`
			JumpAuthType      string  `json:"jump_auth_type"`
			JumpPassword      string  `json:"jump_password"`
			JumpPrivateKeyPEM string  `json:"jump_private_key_pem"`
			JumpPassphrase    string  `json:"jump_passphrase"`
			JumpHostKeyFP     string  `json:"jump_host_key_fp"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		cfg := existing.SSH
		hostChanged := false
		if strings.TrimSpace(req.Host) != "" {
			host, err := validateSSHHost(req.Host)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			hostChanged = host != existing.SSH.Host
			cfg.Host = host
		} else if cfg.Host == "" {
			writeError(w, http.StatusBadRequest, "host is required")
			return
		}

		if strings.TrimSpace(req.User) != "" {
			user, err := validateSSHUser(req.User)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			cfg.User = user
		} else if cfg.User == "" {
			writeError(w, http.StatusBadRequest, "user is required")
			return
		}

		defaultPort := cfg.Port
		if defaultPort == 0 {
			defaultPort = 22
		}
		port, err := validateSSHPort(req.Port, defaultPort)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.Port = port

		defaultAuth := cfg.AuthType
		if defaultAuth == "" {
			defaultAuth = "key"
		}
		authType, err := validateSSHAuthType(req.AuthType, defaultAuth)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		authChanged := authType != existing.SSH.AuthType
		cfg.AuthType = authType

		defaultCredMode := cfg.CredentialMode
		if defaultCredMode == "" {
			defaultCredMode = store.SSHCredentialEphemeral
		}
		credMode, err := validateSSHCredentialMode(req.CredentialMode, defaultCredMode)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.CredentialMode = credMode

		defaultDeployRoot := cfg.DeployRoot
		if defaultDeployRoot == "" {
			defaultDeployRoot = "/opt/apps"
		}
		deployRoot, err := validateDeployRoot(req.DeployRoot, defaultDeployRoot)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.DeployRoot = deployRoot

		if req.ClearHostKeyFP || (hostChanged && strings.TrimSpace(req.HostKeyFP) == "") {
			cfg.HostKeyFP = ""
		}
		if fp := strings.TrimSpace(req.HostKeyFP); fp != "" {
			cfg.HostKeyFP = fp
		}

		jumpHostChanged := false
		if req.JumpHost != nil {
			jh := strings.TrimSpace(*req.JumpHost)
			if jh == "" {
				cfg.JumpHost = ""
				cfg.JumpPort = 22
				cfg.JumpUser = ""
				cfg.JumpAuthType = "key"
				cfg.JumpHostKeyFP = ""
			} else {
				if hasSpaceOrControl(jh) {
					writeError(w, http.StatusBadRequest, "invalid jump_host")
					return
				}
				jumpHostChanged = jh != existing.SSH.JumpHost
				cfg.JumpHost = jh
			}
		}
		if cfg.JumpHost != "" {
			jp, jerr := validateSSHPort(req.JumpPort, cfg.JumpPort)
			if jerr != nil {
				writeError(w, http.StatusBadRequest, "jump_"+jerr.Error())
				return
			}
			cfg.JumpPort = jp
			if ju := strings.TrimSpace(req.JumpUser); ju != "" {
				if hasSpaceOrControl(ju) {
					writeError(w, http.StatusBadRequest, "invalid jump_user")
					return
				}
				cfg.JumpUser = ju
			}
			ja, jerr := validateSSHAuthType(req.JumpAuthType, cfg.JumpAuthType)
			if jerr != nil {
				writeError(w, http.StatusBadRequest, "jump_"+jerr.Error())
				return
			}
			cfg.JumpAuthType = ja
			if jumpHostChanged && strings.TrimSpace(req.JumpHostKeyFP) == "" {
				cfg.JumpHostKeyFP = ""
			}
			if jfp := strings.TrimSpace(req.JumpHostKeyFP); jfp != "" {
				cfg.JumpHostKeyFP = jfp
			}
		}

		if credMode == store.SSHCredentialEphemeral {
			// Ephemeral mode MUST always drop any stored secret and ignore
			// any accidental password/key in the request.
			cfg.SecretSealed = nil
		} else {
			hasNewCred := req.Password != "" || strings.TrimSpace(req.PrivateKeyPEM) != ""
			hasNewJumpCred := req.JumpPassword != "" || strings.TrimSpace(req.JumpPrivateKeyPEM) != ""
			switch {
			case req.ClearCredential:
				cfg.SecretSealed = nil
			case hasNewCred || hasNewJumpCred:
				var payload sshSecretPayload
				if len(existing.SSH.SecretSealed) > 0 {
					opened, oerr := openNodeSSHSecret(master, existing.ID, existing.SSH.SecretSealed)
					if oerr != nil {
						slog.Error("api: open existing ssh secret during partial update", "node_id", existing.ID, "error", oerr)
						writeError(w, http.StatusInternalServerError, "failed to decrypt existing ssh credentials")
						return
					}
					payload = opened
				}
				if hasNewCred {
					switch authType {
					case "password":
						if req.Password == "" {
							writeError(w, http.StatusBadRequest, "password is required for password auth")
							return
						}
						payload.Password = req.Password
						payload.PrivateKeyPEM = ""
						payload.Passphrase = ""
					case "key":
						keyPEM := strings.TrimSpace(req.PrivateKeyPEM)
						if keyPEM == "" {
							writeError(w, http.StatusBadRequest, "private_key_pem is required for key auth")
							return
						}
						payload.PrivateKeyPEM = keyPEM
						payload.Passphrase = req.Passphrase
						payload.Password = ""
					}
				}
				if hasNewJumpCred {
					payload.JumpPassword = req.JumpPassword
					payload.JumpPrivateKeyPEM = strings.TrimSpace(req.JumpPrivateKeyPEM)
					payload.JumpPassphrase = req.JumpPassphrase
				}
				sealed, err := sealNodeSSHSecret(master, existing.ID, payload)
				if err != nil {
					if errors.Is(err, errMasterKeyUnavailable) {
						writeError(w, http.StatusNotImplemented, "master key not configured; cannot store ssh credentials")
						return
					}
					slog.Error("api: seal updated node ssh credentials", "node_id", existing.ID, "error", err)
					writeError(w, http.StatusInternalServerError, "internal error")
					return
				}
				cfg.SecretSealed = sealed
			default:
				if authChanged || len(cfg.SecretSealed) == 0 {
					writeError(w, http.StatusBadRequest, "credentials are required when credential_mode is stored")
					return
				}
			}
		}

		if err := st.UpdateNodeSSH(r.Context(), existing.ID, cfg); err != nil {
			slog.Error("api: update node ssh", "id", existing.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		updated, err := st.GetNode(r.Context(), existing.ID)
		if err != nil {
			slog.Error("api: reload node after ssh update", "id", existing.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		writeNodeSSHAudit(r, st, "node.ssh_update", updated.ID, "success", map[string]any{
			"host":            updated.SSH.Host,
			"port":            updated.SSH.Port,
			"user":            updated.SSH.User,
			"auth_type":       updated.SSH.AuthType,
			"credential_mode": updated.SSH.CredentialMode,
			"has_credential":  len(updated.SSH.SecretSealed) > 0,
			"deploy_root":     updated.SSH.DeployRoot,
		})
		writeJSON(w, http.StatusOK, map[string]any{"node": newNodeView(updated)})
	}
}

// testSSHNodeHandler serves POST /api/v1/nodes/{id}/test-ssh: tests SSH
// connectivity, Linux arch, and Docker version, updating node status and Facts.
func testSSHNodeHandler(st *store.Store, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		n, err := st.GetNode(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: get node for test-ssh", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		if n.SSH.Host == "" {
			writeError(w, http.StatusBadRequest, "node has no SSH configuration")
			return
		}

		var req struct {
			AuthType           string `json:"auth_type"`
			Password           string `json:"password"`
			PrivateKeyPEM      string `json:"private_key_pem"`
			Passphrase         string `json:"passphrase"`
			HostKeyFP          string `json:"host_key_fp"`
			HostKeyFingerprint string `json:"host_key_fingerprint"`
			JumpPassword       string `json:"jump_password"`
			JumpPrivateKeyPEM  string `json:"jump_private_key_pem"`
			JumpPassphrase     string `json:"jump_passphrase"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		authType, creds, hostKeyFP, code, err := resolveNodeSSHCreds(n, master, sshOneShotCreds{
			AuthType:           req.AuthType,
			Password:           req.Password,
			PrivateKeyPEM:      req.PrivateKeyPEM,
			Passphrase:         req.Passphrase,
			HostKeyFP:          req.HostKeyFP,
			HostKeyFingerprint: req.HostKeyFingerprint,
			JumpPassword:       req.JumpPassword,
			JumpPrivateKeyPEM:  req.JumpPrivateKeyPEM,
			JumpPassphrase:     req.JumpPassphrase,
		})
		if err != nil {
			writeError(w, code, err.Error())
			return
		}

		var jump *sshdeploy.JumpParams
		if jh := strings.TrimSpace(n.SSH.JumpHost); jh != "" {
			jp := n.SSH.JumpPort
			if jp == 0 {
				jp = 22
			}
			ju := strings.TrimSpace(n.SSH.JumpUser)
			if ju == "" {
				ju = n.SSH.User
			}
			ja := strings.TrimSpace(n.SSH.JumpAuthType)
			if ja == "" {
				ja = authType
			}
			jump = &sshdeploy.JumpParams{
				Host:          jh,
				Port:          jp,
				User:          ju,
				AuthType:      ja,
				Password:      creds.JumpPassword,
				PrivateKeyPEM: creds.JumpPrivateKeyPEM,
				Passphrase:    creds.JumpPassphrase,
				HostKeyFP:     strings.TrimSpace(n.SSH.JumpHostKeyFP),
			}
		}
		res, probeErr := defaultSSHProbe(r.Context(), sshProbeTarget{
			Host:          n.SSH.Host,
			Port:          n.SSH.Port,
			User:          n.SSH.User,
			AuthType:      authType,
			Password:      creds.Password,
			PrivateKeyPEM: creds.PrivateKeyPEM,
			Passphrase:    creds.Passphrase,
			HostKeyFP:     hostKeyFP,
			Jump:          jump,
		})
		if probeErr != nil {
			_, _ = st.SetNodeStatusIf(r.Context(), n.ID, n.Status, store.StatusOffline)
			safeMsg := scrubSecretsFromMessage(probeErr.Error(),
				creds.Password, creds.PrivateKeyPEM, creds.Passphrase,
				creds.JumpPassword, creds.JumpPrivateKeyPEM, creds.JumpPassphrase,
			)
			writeNodeSSHAudit(r, st, "node.ssh_test", n.ID, "failure", map[string]any{
				"host": n.SSH.Host,
				"port": n.SSH.Port,
				"user": n.SSH.User,
			})
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":      false,
				"status":  store.StatusOffline,
				"message": safeMsg,
			})
			return
		}

		now := time.Now()
		if err := st.UpdateNodeSession(r.Context(), n.ID, store.SessionUpdate{
			Status:   store.StatusOnline,
			Addr:     n.SSH.Host,
			Seen:     now,
			Outdated: n.Outdated,
		}); err != nil {
			slog.Error("api: update node status after ssh probe", "id", n.ID, "error", err)
		}
		needSSHUpdate := false
		cfg := n.SSH
		if cfg.HostKeyFP == "" && res.HostKeyFingerprint != "" {
			cfg.HostKeyFP = res.HostKeyFingerprint
			needSSHUpdate = true
		}
		if cfg.JumpHost != "" && cfg.JumpHostKeyFP == "" && res.JumpHostKeyFingerprint != "" {
			cfg.JumpHostKeyFP = res.JumpHostKeyFingerprint
			needSSHUpdate = true
		}
		if needSSHUpdate {
			if err := st.UpdateNodeSSH(r.Context(), n.ID, cfg); err != nil {
				slog.Error("api: pin host key fp after ssh probe", "id", n.ID, "error", err)
			}
		}

		// Merge discovered OS/arch/Docker facts into node_facts so host details
		// stay populated for agentless SSH nodes as well.
		var facts agentv1.Facts
		if existingBlob, err := st.GetFacts(r.Context(), n.ID); err == nil && len(existingBlob) > 0 {
			_ = proto.Unmarshal(existingBlob, &facts)
		}
		if facts.Hostname == "" {
			facts.Hostname = n.Hostname
		}
		if res.OS != "" {
			facts.Os = strings.ToLower(strings.TrimSpace(res.OS))
		}
		if res.Arch != "" {
			facts.Arch = strings.ToLower(strings.TrimSpace(res.Arch))
		}
		if res.DockerVersion != "" {
			facts.DockerVersion = res.DockerVersion
		}
		if blob, err := proto.Marshal(&facts); err == nil {
			if _, err := st.SaveFacts(r.Context(), n.ID, blob, now); err != nil {
				slog.Error("api: save ssh probe facts", "id", n.ID, "error", err)
			}
		}

		writeNodeSSHAudit(r, st, "node.ssh_test", n.ID, "success", map[string]any{
			"host":           n.SSH.Host,
			"port":           n.SSH.Port,
			"user":           n.SSH.User,
			"os":             res.OS,
			"arch":           res.Arch,
			"docker_version": res.DockerVersion,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                   true,
			"status":               store.StatusOnline,
			"os":                   res.OS,
			"arch":                 res.Arch,
			"docker_version":       res.DockerVersion,
			"host_key_fingerprint": res.HostKeyFingerprint,
			"message":              fmt.Sprintf("SSH connected (%s/%s)", res.OS, res.Arch),
		})
	}
}

// installAgentHandler serves POST /api/v1/nodes/{id}/install-agent: installs
// opsx-agent onto an existing SSH node via sshtunnel.BootstrapAgent, preserving
// the node's SSH configuration and transitioning access_mode to "agent".
func installAgentHandler(
	st *store.Store,
	master seal.Key,
	mgr *sshtunnel.Manager,
	enrollSvc *enroll.Service,
	artifacts *artifact.Service,
	dataDir string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isAccessModeAllowed(r.Context(), st, store.AccessModeAgent) {
			writeError(w, http.StatusForbidden, "agent access mode is disabled by policy")
			return
		}
		id := chi.URLParam(r, "id")
		n, err := st.GetNode(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: get node for install-agent", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}
		if enrollSvc == nil || enrollSvc.CA == nil {
			writeError(w, http.StatusNotImplemented, "enrollment service not configured")
			return
		}
		if n.SSH.Host == "" {
			writeError(w, http.StatusBadRequest, "node has no SSH configuration")
			return
		}

		var req struct {
			ServerURL          string `json:"server_url"`
			UseReverseTunnel   bool   `json:"use_reverse_tunnel"`
			RemoteBindPort     int    `json:"remote_bind_port"`
			EnablePortForward  bool   `json:"enable_port_forward"`
			EnableManage       bool   `json:"enable_manage"`
			ArtifactSHA256     string `json:"artifact_sha256"`
			AuthType           string `json:"auth_type"`
			Password           string `json:"password"`
			PrivateKeyPEM      string `json:"private_key_pem"`
			Passphrase         string `json:"passphrase"`
			HostKeyFP          string `json:"host_key_fp"`
			HostKeyFingerprint string `json:"host_key_fingerprint"`
			JumpPassword       string `json:"jump_password"`
			JumpPrivateKeyPEM  string `json:"jump_private_key_pem"`
			JumpPassphrase     string `json:"jump_passphrase"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		authType, creds, hostKeyFP, code, err := resolveNodeSSHCreds(n, master, sshOneShotCreds{
			AuthType:           req.AuthType,
			Password:           req.Password,
			PrivateKeyPEM:      req.PrivateKeyPEM,
			Passphrase:         req.Passphrase,
			HostKeyFP:          req.HostKeyFP,
			HostKeyFingerprint: req.HostKeyFingerprint,
			JumpPassword:       req.JumpPassword,
			JumpPrivateKeyPEM:  req.JumpPrivateKeyPEM,
			JumpPassphrase:     req.JumpPassphrase,
		})
		if err != nil {
			writeError(w, code, err.Error())
			return
		}

		var jumpOpts *sshtunnel.JumpOptions
		if jh := strings.TrimSpace(n.SSH.JumpHost); jh != "" {
			jp := n.SSH.JumpPort
			if jp == 0 {
				jp = 22
			}
			ju := strings.TrimSpace(n.SSH.JumpUser)
			if ju == "" {
				ju = n.SSH.User
			}
			ja := strings.TrimSpace(n.SSH.JumpAuthType)
			if ja == "" {
				ja = authType
			}
			jumpOpts = &sshtunnel.JumpOptions{
				Host:               jh,
				Port:               jp,
				User:               ju,
				AuthType:           ja,
				Password:           creds.JumpPassword,
				PrivateKeyPEM:      creds.JumpPrivateKeyPEM,
				Passphrase:         creds.JumpPassphrase,
				HostKeyFingerprint: strings.TrimSpace(n.SSH.JumpHostKeyFP),
			}
		}

		actor := "unknown"
		if sess := SessionFromContext(r.Context()); sess != nil {
			actor = sess.Username
		}

		serverURL := strings.TrimSpace(req.ServerURL)
		var createdTunnel *sshtunnel.TunnelView
		if req.UseReverseTunnel {
			if mgr == nil {
				writeError(w, http.StatusNotImplemented, "ssh tunnel manager not configured")
				return
			}
			tView, err := mgr.Start(r.Context(), sshtunnel.StartOptions{
				Name:               n.Hostname,
				SSHHost:            n.SSH.Host,
				SSHPort:            n.SSH.Port,
				SSHUser:            n.SSH.User,
				AuthType:           authType,
				Password:           creds.Password,
				PrivateKeyPEM:      creds.PrivateKeyPEM,
				Passphrase:         creds.Passphrase,
				HostKeyFingerprint: hostKeyFP,
				Jump:               jumpOpts,
				RemoteBindPort:     req.RemoteBindPort,
				CreatedBy:          actor,
			})
			if err != nil {
				writeNodeSSHAudit(r, st, "node.agent_install", n.ID, "failure", map[string]any{
					"host":               n.SSH.Host,
					"port":               n.SSH.Port,
					"user":               n.SSH.User,
					"use_reverse_tunnel": true,
				})
				writeError(w, http.StatusBadRequest, scrubSecretsFromMessage(err.Error(), creds.Password, creds.PrivateKeyPEM, creds.Passphrase, creds.JumpPassword, creds.JumpPrivateKeyPEM, creds.JumpPassphrase))
				return
			}
			createdTunnel = &tView
			serverURL = tView.RemoteServerURL
			if hostKeyFP == "" {
				hostKeyFP = tView.HostKeyFingerprint
			}
		}
		if serverURL == "" {
			writeError(w, http.StatusBadRequest, "server_url is required when use_reverse_tunnel is false")
			return
		}

		group := n.Group
		if group == "" {
			group = "default"
		}
		token, err := enrollSvc.CreateToken(r.Context(), group, 15*time.Minute)
		if err != nil {
			slog.Error("api: create join token for install-agent", "node_id", n.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "failed to create join token")
			return
		}
		caPin := pki.Fingerprint(enrollSvc.CA.Cert)

		artSHA := strings.TrimSpace(req.ArtifactSHA256)
		provider := func(arch string) (io.ReadCloser, string, error) {
			if artSHA != "" {
				if artifacts == nil {
					return nil, "", errors.New("artifact service not configured")
				}
				f, meta, err := artifacts.Open(artSHA)
				if err != nil {
					return nil, "", err
				}
				label := meta.Name
				if label == "" {
					label = artSHA[:min(12, len(artSHA))]
				}
				return f, "artifact:" + label, nil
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

		res, err := bootstrapAgentFn(r.Context(), sshtunnel.BootstrapOptions{
			SSHHost:            n.SSH.Host,
			SSHPort:            n.SSH.Port,
			SSHUser:            n.SSH.User,
			AuthType:           authType,
			Password:           creds.Password,
			PrivateKeyPEM:      creds.PrivateKeyPEM,
			Passphrase:         creds.Passphrase,
			HostKeyFingerprint: hostKeyFP,
			Jump:               jumpOpts,
			ServerURL:          serverURL,
			Token:              token,
			CAPin:              caPin,
			EnablePortForward:  req.EnablePortForward,
			EnableTerminal:     false,
			EnableManage:       req.EnableManage,
			BinaryProvider:     provider,
		})
		if err != nil {
			writeNodeSSHAudit(r, st, "node.agent_install", n.ID, "failure", map[string]any{
				"host":               n.SSH.Host,
				"port":               n.SSH.Port,
				"user":               n.SSH.User,
				"server_url":         serverURL,
				"use_reverse_tunnel": req.UseReverseTunnel,
			})
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":  scrubSecretsFromMessage(err.Error(), creds.Password, creds.PrivateKeyPEM, creds.Passphrase, creds.JumpPassword, creds.JumpPrivateKeyPEM, creds.JumpPassphrase, token),
				"result": res,
				"tunnel": createdTunnel,
			})
			return
		}

		// Preserve existing SSH configuration and transition access_mode to "agent".
		if res.NodeID != "" && res.NodeID != n.ID {
			slog.Warn("api: install-agent enrolled under different node_id", "ssh_node_id", n.ID, "enrolled_node_id", res.NodeID)
		}
		if err := st.SetNodeAccessMode(r.Context(), n.ID, store.AccessModeAgent); err != nil {
			slog.Error("api: set access_mode=agent after install-agent", "node_id", n.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if n.SSH.HostKeyFP == "" && res.HostKeyFingerprint != "" {
			cfg := n.SSH
			cfg.HostKeyFP = res.HostKeyFingerprint
			_ = st.UpdateNodeSSH(r.Context(), n.ID, cfg)
		}
		// Refresh the node record from the store so fields updated during
		// enroll.Service.Join (cert serial, machine identity, access_mode)
		// are reflected when res.NodeID == n.ID.
		updated, err := st.GetNode(r.Context(), n.ID)
		if err != nil {
			slog.Error("api: reload node after install-agent", "node_id", n.ID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		writeNodeSSHAudit(r, st, "node.agent_install", n.ID, "success", map[string]any{
			"host":               n.SSH.Host,
			"port":               n.SSH.Port,
			"user":               n.SSH.User,
			"server_url":         serverURL,
			"use_reverse_tunnel": req.UseReverseTunnel,
			"access_mode":        updated.AccessMode,
			"arch":               res.Arch,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"node":   newNodeView(updated),
			"result": res,
			"tunnel": createdTunnel,
		})
	}
}

// uninstallAgentHandler serves POST /api/v1/nodes/{id}/uninstall-agent:
// dispatches the agent.uninstall task step (falling back to SSH when the agent
// is offline and SSH config is present), revokes the node cert serial if
// present, and either downgrades the node to access_mode="ssh" (preserving
// node.ID), deletes the node (when delete_node=true), or marks it stopped.
func uninstallAgentHandler(st *store.Store, tasks *task.Service, master seal.Key) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		n, err := st.GetNode(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: get node for uninstall-agent", "id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, n.Group) {
			return
		}

		var req struct {
			Purge          bool           `json:"purge"`
			DeleteNode     bool           `json:"delete_node"`
			Force          bool           `json:"force"`
			SSHCredentials sshOneShotCred `json:"ssh_credentials"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}

		var (
			taskID       string
			sshFallback  bool
			remoteFailed error
		)
		if tasks != nil && n.Status == store.StatusOnline {
			stepArgs, _ := json.Marshal(map[string]any{
				"purge":         req.Purge,
				"delay_seconds": 2,
			})
			steps := []*agentv1.Step{{
				Id:             "agent-uninstall",
				IdempotencyKey: "agent-uninstall-" + uuid.NewString(),
				Module:         "agent.uninstall",
				Args:           stepArgs,
				TimeoutSeconds: 30,
			}}
			createdTask, taskErr := tasks.Create(r.Context(), n.ID, "agent-uninstall", steps)
			if taskErr != nil {
				if errors.Is(taskErr, store.ErrTaskLocked) {
					writeError(w, http.StatusConflict, "node already has an active uninstall task")
					return
				}
				remoteFailed = taskErr
				slog.Warn("api: create agent.uninstall task failed", "node_id", n.ID, "error", taskErr)
			} else {
				taskID = createdTask.ID
			}
		}

		// When the agent is offline (or task dispatch failed) and SSH config
		// exists, fall back to SSH-based uninstall so the remote service is
		// actually removed rather than silently leaving opsx-agent running.
		if taskID == "" && n.SSH.Host != "" {
			conn, secrets, _, cerr := resolveSSHConnParams(n, master, req.SSHCredentials)
			if cerr != nil {
				remoteFailed = cerr
			} else {
				dialCtx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
				client, _, derr := sshDeployDialFn(dialCtx, conn)
				if derr != nil {
					cancel()
					remoteFailed = errors.New(scrubSecretsFromMessage(derr.Error(), secrets...))
				} else {
					uninstallCmd := buildSSHAgentUninstallCmd(req.Purge)
					out, rerr := client.RunPriv(dialCtx, uninstallCmd)
					_ = client.Close()
					cancel()
					if rerr != nil {
						remoteFailed = fmt.Errorf("%s (%s)", scrubSecretsFromMessage(rerr.Error(), secrets...), strings.TrimSpace(scrubSecretsFromMessage(out, secrets...)))
					} else {
						sshFallback = true
						remoteFailed = nil
					}
				}
			}
			if remoteFailed != nil && !req.Force {
				writeNodeSSHAudit(r, st, "node.agent_uninstall", n.ID, "failed", map[string]any{
					"purge":       req.Purge,
					"delete_node": req.DeleteNode,
					"error":       remoteFailed.Error(),
				})
				writeError(w, http.StatusBadGateway, "agent offline and SSH uninstall fallback failed (pass force=true to revoke on control plane only): "+remoteFailed.Error())
				return
			}
		}

		revokedCert := n.CertSerial
		if !req.DeleteNode && revokedCert != "" {
			if err := st.UpdateNodeCert(r.Context(), n.ID, "", time.Time{}); err != nil {
				slog.Error("api: clear node cert on uninstall-agent", "node_id", n.ID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}

		newAccessMode := n.AccessMode
		newStatus := n.Status
		switch {
		case n.SSH.Host != "" && !req.DeleteNode:
			if err := st.SetNodeAccessMode(r.Context(), n.ID, store.AccessModeSSH); err != nil {
				slog.Error("api: downgrade node to ssh mode", "node_id", n.ID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
			newAccessMode = store.AccessModeSSH
		case req.DeleteNode:
			if err := st.DeleteNode(r.Context(), n.ID, "agent uninstalled"); err != nil && !errors.Is(err, store.ErrNotFound) {
				slog.Error("api: delete node on uninstall-agent", "node_id", n.ID, "error", err)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		default:
			if n.Status != store.StatusStopped {
				if _, err := st.SetNodeStatusIf(r.Context(), n.ID, n.Status, store.StatusStopped); err != nil {
					slog.Error("api: mark node stopped on uninstall-agent", "node_id", n.ID, "error", err)
					writeError(w, http.StatusInternalServerError, "internal error")
					return
				}
			}
			newStatus = store.StatusStopped
		}

		writeNodeSSHAudit(r, st, "node.agent_uninstall", n.ID, "success", map[string]any{
			"purge":               req.Purge,
			"delete_node":         req.DeleteNode,
			"task_id":             taskID,
			"ssh_fallback":        sshFallback,
			"force":               req.Force,
			"new_access_mode":     newAccessMode,
			"new_status":          newStatus,
			"revoked_cert_serial": revokedCert != "",
		})

		resp := map[string]any{
			"task_id":      taskID,
			"ssh_fallback": sshFallback,
			"deleted":      req.DeleteNode,
		}
		if !req.DeleteNode {
			if updated, err := st.GetNode(r.Context(), n.ID); err == nil {
				resp["node"] = newNodeView(updated)
			}
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// buildSSHAgentUninstallCmd builds an idempotent shell command to uninstall
// opsx-agent over SSH when the agent session is offline. When purge is true it
// removes only agent-owned state/config so co-located control-plane data is
// never touched.
func buildSSHAgentUninstallCmd(purge bool) string {
	if purge {
		return `if [ -x /opt/opsx/bin/opsx-agent ]; then /opt/opsx/bin/opsx-agent uninstall --purge-data --yes; else systemctl stop opsx-agent >/dev/null 2>&1 || true; systemctl disable opsx-agent >/dev/null 2>&1 || true; rm -f /etc/systemd/system/opsx-agent.service /opt/opsx/bin/opsx-agent; systemctl daemon-reload >/dev/null 2>&1 || true; rm -rf /var/lib/opsx/agent /etc/opsx/agent /etc/opsx/agent.yaml /etc/opsx/policy.yaml /etc/opsx/pki; fi`
	}
	return `if [ -x /opt/opsx/bin/opsx-agent ]; then /opt/opsx/bin/opsx-agent uninstall --yes; else systemctl stop opsx-agent >/dev/null 2>&1 || true; systemctl disable opsx-agent >/dev/null 2>&1 || true; rm -f /etc/systemd/system/opsx-agent.service /opt/opsx/bin/opsx-agent; systemctl daemon-reload >/dev/null 2>&1 || true; fi`
}
