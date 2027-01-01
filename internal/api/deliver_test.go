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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/suaniao-tech/opsx/internal/artifact"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/authz"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/deployment"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/storebundle"
)

type deliverMockOCI struct {
	server    *httptest.Server
	imageRef  string
	pullCount atomic.Int32
	failNext  atomic.Bool
}

func startDeliverMockOCI(t *testing.T) *deliverMockOCI {
	t.Helper()

	cfgBytes := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])

	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	payload := []byte("hello-delivery-bundle\n")
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "app/hello.txt", Mode: 0o644, Size: int64(len(payload))}))
	_, err := tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	layerBytes := layerBuf.Bytes()
	layerSum := sha256.Sum256(layerBytes)
	layerDigest := "sha256:" + hex.EncodeToString(layerSum[:])

	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.docker.distribution.manifest.v2+json",
		"config":        map[string]any{"mediaType": "application/vnd.docker.container.image.v1+json", "size": len(cfgBytes), "digest": cfgDigest},
		"layers":        []map[string]any{{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "size": len(layerBytes), "digest": layerDigest}},
	})

	m := &deliverMockOCI{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.failNext.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream registry exploded"))
			return
		}
		switch r.URL.Path {
		case "/v2/team/demo/manifests/1.2.0":
			m.pullCount.Add(1)
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
			_, _ = w.Write(manifest)
		case "/v2/team/demo/blobs/" + cfgDigest:
			_, _ = w.Write(cfgBytes)
		case "/v2/team/demo/blobs/" + layerDigest:
			_, _ = w.Write(layerBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.server.Close)
	m.imageRef = strings.TrimPrefix(m.server.URL, "http://") + "/team/demo:1.2.0"
	return m
}

func seedDeliverComposePackage(t *testing.T, st *store.Store, imageRef string) string {
	t.Helper()
	manifest := fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demoapp, version: "1.2.0", revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
provides: [demoapp]
params:
  type: object
  properties:
    image:    { type: string, default: %q }
    port:     { type: integer, default: 8088 }
    password: { type: string, default: "changeme" }
runtimes:
  compose:
    images:
      - ref: "{{ .Params.image }}"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
      - template: templates/app.env.tmpl
        dest: shared/app.env
        mode: "0600"
health:
  readiness:
    tcp:
      addr: "127.0.0.1:{{ .Params.port }}"
    period: 2s
    failures: 5
upgrade:
  rollback: switch
`, imageRef)
	tmpls, err := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  demoapp:\n    image: {{ .Params.image }}\n    ports:\n      - \"{{ .Params.port }}:8088\"\n",
		"templates/app.env.tmpl":            "APP_PASSWORD={{ .Params.password }}\n",
	})
	require.NoError(t, err)

	pkgID := "demoapp-1.2.0-1"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID:        pkgID,
		Name:      "demoapp",
		Version:   "1.2.0",
		Revision:  1,
		Manifest:  []byte(manifest),
		Lock:      []byte("artifacts: {}\n"),
		Templates: tmpls,
		Trust:     "signed",
		CreatedAt: time.Now(),
	}))
	return pkgID
}

func readTarGzEntries(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	require.NoError(t, err)
	defer gz.Close()

	tr := tar.NewReader(gz)
	entries := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		b, err := io.ReadAll(tr)
		require.NoError(t, err)
		entries[hdr.Name] = b
	}
	return entries
}

// --- In-process mock SSH server for push-bundle tests ---

type mockPushSSHFS struct {
	mu          sync.Mutex
	files       map[string][]byte
	parts       map[string][]byte
	modes       map[string]string
	cmds        []string
	activeJSON  string
	composePS   string
	inspectIDs  map[string]string
	healthOK    bool
	healthPort  string
	manifestSHA string
}

func newMockPushSSHFS() *mockPushSSHFS {
	return &mockPushSSHFS{
		files:      make(map[string][]byte),
		parts:      make(map[string][]byte),
		modes:      make(map[string]string),
		inspectIDs: make(map[string]string),
		healthOK:   true,
	}
}

func (m *mockPushSSHFS) setLiveState(activeJSON string, containers []map[string]string, inspectIDs map[string]string, healthOK bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.activeJSON = activeJSON
	rows := make([]string, 0, len(containers))
	for _, c := range containers {
		b, _ := json.Marshal(c)
		rows = append(rows, string(b))
	}
	m.composePS = strings.Join(rows, "\n")
	m.inspectIDs = inspectIDs
	m.healthOK = healthOK
}

func (m *mockPushSSHFS) pendingManifest() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.manifestSHA != "" {
		return m.manifestSHA
	}
	for p, data := range m.files {
		if strings.HasSuffix(p, "/SHA256SUMS") && strings.Contains(p, "/.opsx/") {
			sum := sha256.Sum256(data)
			return hex.EncodeToString(sum[:])
		}
	}
	for p, data := range m.files {
		if strings.HasSuffix(p, "/SHA256SUMS") {
			sum := sha256.Sum256(data)
			return hex.EncodeToString(sum[:])
		}
	}
	return "v2-manifest"
}

func (m *mockPushSSHFS) handle(cmd string, stdin []byte) (string, uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cmds = append(m.cmds, cmd)

	switch {
	case strings.Contains(cmd, "cat >"):
		partPath := deliverTestExtractQuoted(cmd, "cat > ")
		m.parts[partPath] = append([]byte(nil), stdin...)
		h := sha256.Sum256(stdin)
		return hex.EncodeToString(h[:]) + "  " + partPath + "\n", 0
	case strings.Contains(cmd, "sha256sum") && strings.HasPrefix(cmd, "if [ -f "):
		target := deliverTestExtractQuoted(cmd, "if [ -f ")
		if data, ok := m.files[target]; ok {
			h := sha256.Sum256(data)
			return hex.EncodeToString(h[:]) + "  " + target + "\n", 0
		}
		return "", 0
	case strings.HasPrefix(cmd, "chmod ") && strings.Contains(cmd, "mv -f "):
		fields := strings.Fields(cmd)
		mode := ""
		if len(fields) >= 2 {
			mode = fields[1]
		}
		if mvIdx := strings.Index(cmd, "mv -f "); mvIdx >= 0 {
			rest := cmd[mvIdx+len("mv -f "):]
			partPath, after := deliverTestConsumeQuoted(rest)
			destPath, _ := deliverTestConsumeQuoted(strings.TrimSpace(after))
			if data, ok := m.parts[partPath]; ok {
				m.files[destPath] = data
				m.modes[destPath] = mode
				delete(m.parts, partPath)
			}
		}
		return "", 0
	case strings.HasPrefix(cmd, "rm -f "):
		p := deliverTestExtractQuoted(cmd, "rm -f ")
		delete(m.parts, p)
		delete(m.files, p)
		return "", 0
	case strings.Contains(cmd, "rm -rf ") && strings.Contains(cmd, " mv "):
		rmPath := deliverTestExtractQuoted(cmd, "rm -rf ")
		mvIdx := strings.Index(cmd, " mv ")
		rest := strings.TrimSpace(cmd[mvIdx+len(" mv "):])
		src, after := deliverTestConsumeQuoted(rest)
		dst, _ := deliverTestConsumeQuoted(strings.TrimSpace(after))
		for p := range m.files {
			if p == rmPath || strings.HasPrefix(p, rmPath+"/") {
				delete(m.files, p)
				delete(m.modes, p)
			}
		}
		moved := map[string][]byte{}
		movedModes := map[string]string{}
		for p, data := range m.files {
			if p == src || strings.HasPrefix(p, src+"/") {
				np := dst + strings.TrimPrefix(p, src)
				moved[np] = data
				movedModes[np] = m.modes[p]
				delete(m.files, p)
				delete(m.modes, p)
			}
		}
		for p, data := range moved {
			m.files[p] = data
			m.modes[p] = movedModes[p]
		}
		if data, ok := m.files[dst+"/SHA256SUMS"]; ok {
			sum := sha256.Sum256(data)
			m.manifestSHA = hex.EncodeToString(sum[:])
		}
		return "", 0
	case strings.Contains(cmd, "cp -p "):
		src := deliverTestExtractQuoted(cmd, "cp -p ")
		rest := cmd[strings.Index(cmd, "cp -p ")+len("cp -p "):]
		_, after := deliverTestConsumeQuoted(strings.TrimSpace(rest))
		dst, _ := deliverTestConsumeQuoted(strings.TrimSpace(after))
		if data, ok := m.files[src]; ok {
			m.files[dst] = append([]byte(nil), data...)
		}
		return "", 0
	case strings.HasPrefix(cmd, "mkdir -p "):
		return "", 0
	case strings.Contains(cmd, "sha256sum") && strings.Contains(cmd, "if [ -f "):
		target := deliverTestExtractQuoted(cmd, "if [ -f ")
		if data, ok := m.files[target]; ok {
			h := sha256.Sum256(data)
			return hex.EncodeToString(h[:]) + "  " + target + "\n", 0
		}
		return "", 0
	case strings.Contains(cmd, "active.json"):
		if strings.Contains(cmd, "cat ") {
			if m.activeJSON == "__OPSX_NO_ACTIVE__" {
				return "__OPSX_NO_ACTIVE__\n", 0
			}
			if data, ok := m.files["/opt/deliver/demo-prod/.opsx/active.json"]; ok && m.activeJSON == "" {
				return string(data), 0
			}
			if m.activeJSON != "" {
				return m.activeJSON, 0
			}
			return "", 2
		}
		return "", 0
	case strings.Contains(cmd, "docker") && strings.Contains(cmd, "ps"):
		return m.composePS, 0
	case strings.Contains(cmd, "docker") && strings.Contains(cmd, "inspect"):
		for svc, id := range m.inspectIDs {
			if strings.Contains(cmd, svc) {
				return id + "\n", 0
			}
		}
		for _, id := range m.inspectIDs {
			return id + "\n", 0
		}
		return "", 1
	case strings.Contains(cmd, "curl") || strings.Contains(cmd, "nc ") || strings.Contains(cmd, "/dev/tcp"):
		if m.healthPort != "" && !strings.Contains(cmd, m.healthPort) {
			return "not ready", 1
		}
		if m.healthOK {
			return "", 0
		}
		return "not ready", 1
	default:
		return "", 0
	}
}

func deliverTestExtractQuoted(s, marker string) string {
	idx := strings.Index(s, marker)
	if idx < 0 {
		return ""
	}
	q, _ := deliverTestConsumeQuoted(strings.TrimSpace(s[idx+len(marker):]))
	return q
}

func deliverTestConsumeQuoted(s string) (string, string) {
	if !strings.HasPrefix(s, "'") {
		return "", s
	}
	var out strings.Builder
	i := 1
	for i < len(s) {
		if s[i] == '\'' {
			if strings.HasPrefix(s[i:], `'\''`) {
				out.WriteByte('\'')
				i += 4
				continue
			}
			return out.String(), s[i+1:]
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), ""
}

func startDeliverMockSSH(t *testing.T, user, pass string, fs *mockPushSSHFS) (string, int) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	require.NoError(t, err)

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == user && string(p) == pass {
				return nil, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer channel.Close()
						for req := range requests {
							if req.Type != "exec" {
								_ = req.Reply(false, nil)
								continue
							}
							var payload struct{ Cmd string }
							_ = ssh.Unmarshal(req.Payload, &payload)
							_ = req.Reply(true, nil)

							var stdinBytes []byte
							if strings.Contains(payload.Cmd, "cat >") {
								stdinBytes, _ = io.ReadAll(channel)
							}
							out, code := fs.handle(payload.Cmd, stdinBytes)
							if out != "" {
								_, _ = channel.Write([]byte(out))
							}
							_ = channel.CloseWrite()
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{Code: code}))
							return
						}
					}(ch, chReqs)
				}
			}(raw)
		}
	}()

	return host, port
}

func TestExportDeliveryBundleStreamsTarGzAndAudits(t *testing.T) {
	ctx := context.Background()
	oci := startDeliverMockOCI(t)
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	mk := testMasterKey(t)

	pkgID := seedDeliverComposePackage(t, st, oci.imageRef)

	// Store a container registry with a secret password to verify zero leakage.
	regPass := "RegSecret-Export!987"
	sealedReg, err := seal.Seal(mk, []byte(regPass), registryAAD("reg-1"))
	require.NoError(t, err)
	require.NoError(t, st.PutContainerRegistry(ctx, store.ContainerRegistry{
		ID:           "reg-1",
		Name:         "test-reg",
		Server:       strings.TrimPrefix(oci.server.URL, "http://"),
		Prefix:       strings.TrimPrefix(oci.server.URL, "http://"),
		Username:     "ci-pull",
		SecretSealed: sealedReg,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}))

	h := NewRouter(st, RouterOptions{
		CSRFEnabled:       true,
		Artifacts:         arts,
		MasterKey:         mk,
		StoreBundlePuller: &storebundle.OCIPuller{Client: oci.server.Client(), Scheme: "http"},
	})
	sess := newSession(t, st)

	appSecret := "SuperSecretAppParam!2026"
	body, _ := json.Marshal(map[string]any{
		"instance": "crm-prod",
		"arch":     "amd64",
		"params": map[string]any{
			"port":     9090,
			"password": appSecret,
		},
	})
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/catalog/apps/"+pkgID+"/delivery-bundle", bytes.NewReader(body)), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Equal(t, "application/gzip", w.Header().Get("Content-Type"))
	require.Equal(t, `attachment; filename="crm-prod-1.2.0-amd64-delivery.tar.gz"`, w.Header().Get("Content-Disposition"))
	require.NotEmpty(t, w.Header().Get("X-Opsx-Bundle-Files"))
	require.Equal(t, "1", w.Header().Get("X-Opsx-Bundle-Images"))

	entries := readTarGzEntries(t, w.Body.Bytes())
	require.Contains(t, entries, "install.sh")
	require.Contains(t, entries, "upgrade.sh")
	require.Contains(t, entries, "rollback.sh")
	require.Contains(t, entries, "status.sh")
	require.Contains(t, entries, "README.txt")
	require.Contains(t, entries, "docker-compose.yml")
	require.Contains(t, entries, "SHA256SUMS")
	require.Contains(t, string(entries["docker-compose.yml"]), "9090:8088")
	require.Contains(t, string(entries["shared/app.env"]), appSecret)

	hasImageTar := false
	for name := range entries {
		if strings.HasPrefix(name, "images/") && strings.HasSuffix(name, ".tar") {
			hasImageTar = true
		}
	}
	require.True(t, hasImageTar, "expected offline image tarball under images/")

	// Verify deliver.export_bundle audit entry exists and scrubs all secrets.
	logs, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.NoError(t, audit.VerifyChain(ctx, st))
	var exportEntry *audit.StoredEntry
	exportAuditCount := 0
	for i := range logs {
		require.NotContains(t, logs[i].Params, appSecret, "audit must never contain secret app param")
		require.NotContains(t, logs[i].Params, regPass, "audit must never contain registry password")
		if logs[i].Action == "deliver.export_bundle" {
			exportAuditCount++
			cp := logs[i]
			exportEntry = &cp
		}
	}
	require.Equal(t, 1, exportAuditCount, "expected exactly one handler-owned deliver.export_bundle audit entry")
	require.NotNil(t, exportEntry, "expected deliver.export_bundle audit entry")
	require.Equal(t, "success", exportEntry.Result)
	require.Equal(t, pkgID, exportEntry.TargetID)

	// Verify empty body uses defaults (arch=amd64, include_images=true, instance=pkg name),
	// and explicit include_images=false omits images/*.tar.
	reqNoImg := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/catalog/apps/"+pkgID+"/delivery-bundle", strings.NewReader(`{"include_images":false}`)), sess)
	withCSRF(reqNoImg, newCSRFToken(t))
	wNoImg := httptest.NewRecorder()
	h.ServeHTTP(wNoImg, reqNoImg)
	require.Equal(t, http.StatusOK, wNoImg.Code, wNoImg.Body.String())
	require.Equal(t, `attachment; filename="demoapp-1.2.0-amd64-delivery.tar.gz"`, wNoImg.Header().Get("Content-Disposition"))
	require.Equal(t, "0", wNoImg.Header().Get("X-Opsx-Bundle-Images"))
	noImgEntries := readTarGzEntries(t, wNoImg.Body.Bytes())
	require.Contains(t, noImgEntries, "install.sh")
	require.Contains(t, noImgEntries, "SHA256SUMS")
	for name := range noImgEntries {
		require.False(t, strings.HasPrefix(name, "images/"), "include_images=false must not bundle images: %s", name)
	}

	// Verify OCI pull failure returns clean JSON error instead of half-written gzip.
	oci.failNext.Store(true)
	reqFail := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/catalog/apps/"+pkgID+"/delivery-bundle", bytes.NewReader(body)), sess)
	withCSRF(reqFail, newCSRFToken(t))
	wFail := httptest.NewRecorder()
	h.ServeHTTP(wFail, reqFail)
	require.Equal(t, http.StatusBadRequest, wFail.Code)
	require.Contains(t, wFail.Header().Get("Content-Type"), "application/json")
	require.NotContains(t, wFail.Body.String(), appSecret)
	require.NotContains(t, wFail.Body.String(), regPass)
}

func TestExportDeliveryBundleRespectsPolicy(t *testing.T) {
	ctx := context.Background()
	oci := startDeliverMockOCI(t)
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	mk := testMasterKey(t)

	pkgID := seedDeliverComposePackage(t, st, oci.imageRef)
	require.NoError(t, st.PutSetting(ctx, SettingAllowedDeliveryModes, "direct,push_bundle"))

	h := NewRouter(st, RouterOptions{
		CSRFEnabled:       true,
		Artifacts:         arts,
		MasterKey:         mk,
		StoreBundlePuller: &storebundle.OCIPuller{Client: oci.server.Client(), Scheme: "http"},
	})
	sess := newSession(t, st)

	secretParam := "BlockedSecret!123"
	body, _ := json.Marshal(map[string]any{
		"instance":       "crm-blocked",
		"include_images": false,
		"params":         map[string]any{"password": secretParam},
	})
	req := withSession(httptest.NewRequest(http.MethodPost, "/api/v1/catalog/apps/"+pkgID+"/delivery-bundle", bytes.NewReader(body)), sess)
	withCSRF(req, newCSRFToken(t))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	require.Equal(t, http.StatusForbidden, w.Code, w.Body.String())

	logs, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.NoError(t, audit.VerifyChain(ctx, st))
	foundDenied := false
	for _, e := range logs {
		require.NotContains(t, e.Params, secretParam)
		if e.Action == "deliver.export_bundle" && e.Result == "denied" {
			foundDenied = true
		}
	}
	require.True(t, foundDenied, "expected denied deliver.export_bundle audit entry")
}

func TestPushBundleDistributesWithoutExecutingAndRedactsSecrets(t *testing.T) {
	ctx := context.Background()
	oci := startDeliverMockOCI(t)
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	mk := testMasterKey(t)

	pkgID := seedDeliverComposePackage(t, st, oci.imageRef)

	const (
		sshPass   = "OneShotSSHPass!8899"
		regPass   = "PushRegSecret!7766"
		appSecret = "PushAppSecret!5544"
	)

	sealedReg, err := seal.Seal(mk, []byte(regPass), registryAAD("reg-push"))
	require.NoError(t, err)
	require.NoError(t, st.PutContainerRegistry(ctx, store.ContainerRegistry{
		ID:           "reg-push",
		Name:         "push-reg",
		Server:       strings.TrimPrefix(oci.server.URL, "http://"),
		Prefix:       strings.TrimPrefix(oci.server.URL, "http://"),
		Username:     "puller",
		SecretSealed: sealedReg,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}))

	fs1 := newMockPushSSHFS()
	host1, port1 := startDeliverMockSSH(t, "root", sshPass, fs1)
	fs2 := newMockPushSSHFS()
	host2, port2 := startDeliverMockSSH(t, "root", sshPass, fs2)

	h := NewRouter(st, RouterOptions{
		CSRFEnabled:       true,
		Artifacts:         arts,
		MasterKey:         mk,
		StoreBundlePuller: &storebundle.OCIPuller{Client: oci.server.Client(), Scheme: "http"},
	})
	sess := newSession(t, st)

	// Register two SSH nodes (node 1 ephemeral, node 2 stored) and one agent node without SSH config.
	w1 := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-push-1",
		"hostname":        "push-host-1",
		"group":           "prod",
		"host":            host1,
		"port":            port1,
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "ephemeral",
	})
	require.Equal(t, http.StatusCreated, w1.Code, w1.Body.String())

	w2 := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-push-2",
		"hostname":        "push-host-2",
		"group":           "prod",
		"host":            host2,
		"port":            port2,
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        sshPass,
	})
	require.Equal(t, http.StatusCreated, w2.Code, w2.Body.String())

	require.NoError(t, st.CreateNode(ctx, store.Node{
		ID:         "agent-no-ssh",
		Hostname:   "agent-only",
		Group:      "prod",
		AccessMode: store.AccessModeAgent,
		Status:     store.StatusOnline,
		CreatedAt:  time.Now(),
	}))

	// 1. Policy check: disabling push_bundle blocks with 403 and writes redacted denied audit.
	require.NoError(t, st.PutSetting(ctx, SettingAllowedDeliveryModes, "direct,export_bundle"))
	wBlocked := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id": pkgID,
		"node_ids":   []string{"ssh-push-1"},
		"instance":   "demo-blocked",
		"target_dir": "/opt/deliver/demo-blocked",
		"params":     map[string]any{"password": appSecret},
		"ssh_credentials": map[string]any{
			"ssh-push-1": map[string]any{"auth_type": "password", "password": sshPass},
		},
	})
	require.Equal(t, http.StatusForbidden, wBlocked.Code, wBlocked.Body.String())

	// Re-enable push_bundle.
	require.NoError(t, st.PutSetting(ctx, SettingAllowedDeliveryModes, "direct,push_bundle,export_bundle"))

	// 2. Reject invalid target_dir values ("/", "..", relative path, control chars).
	for _, badDir := range []string{"/", "relative/dir", "/opt/../etc", "/opt/deliver/bad\nrm"} {
		wBad := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
			"package_id": pkgID,
			"node_ids":   []string{"ssh-push-1"},
			"target_dir": badDir,
			"ssh_credentials": map[string]any{
				"ssh-push-1": map[string]any{"auth_type": "password", "password": sshPass},
			},
		})
		require.Equal(t, http.StatusBadRequest, wBad.Code, "expected 400 for bad target_dir %q, got %s", badDir, wBad.Body.String())
	}

	// 3. Reject node without SSH host configured and ephemeral node without credentials.
	wNoSSH := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id": pkgID,
		"node_ids":   []string{"agent-no-ssh"},
	})
	require.Equal(t, http.StatusBadRequest, wNoSSH.Code, wNoSSH.Body.String())

	wNoCred := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id": pkgID,
		"node_ids":   []string{"ssh-push-1"},
	})
	require.Equal(t, http.StatusBadRequest, wNoCred.Code, wNoCred.Body.String())

	// 4. Reject out-of-scope node for a group-scoped operator.
	hash, err := auth.HashPassword("OpsPass!2026")
	require.NoError(t, err)
	require.NoError(t, st.CreateUser(ctx, store.User{
		Username:     "dev-op",
		PasswordHash: hash,
		Role:         "ops",
		Scope:        authz.Scope{Groups: []string{"dev"}},
		CreatedAt:    time.Now(),
	}))
	devSess, err := auth.CreateSession(ctx, st, "dev-op")
	require.NoError(t, err)
	wOOS := doAuthedJSON(t, h, devSess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id": pkgID,
		"node_ids":   []string{"ssh-push-2"},
	})
	require.Equal(t, http.StatusNotFound, wOOS.Code, wOOS.Body.String())

	// 5. Push to BOTH SSH nodes (same arch) and verify:
	//    - OCI image is pulled ONCE across both nodes
	//    - Both hosts receive docker-compose.yml, install.sh, SHA256SUMS, images/*.tar
	//    - NEITHER host executes install.sh, upgrade.sh, rollback.sh, status.sh, or docker
	//    - Response includes run_command and uploaded_files
	remoteDir := "/opt/deliver/demo-prod"
	wPush := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id":     pkgID,
		"node_ids":       []string{"ssh-push-1", "ssh-push-2"},
		"instance":       "demo-prod",
		"arch":           "amd64",
		"include_images": true,
		"target_dir":     remoteDir,
		"params": map[string]any{
			"port":     9191,
			"password": appSecret,
		},
		"ssh_credentials": map[string]any{
			"ssh-push-1": map[string]any{
				"auth_type": "password",
				"password":  sshPass,
			},
		},
	})
	require.Equal(t, http.StatusOK, wPush.Code, wPush.Body.String())

	var pushResp struct {
		Results []pushBundleNodeResult `json:"results"`
	}
	require.NoError(t, json.Unmarshal(wPush.Body.Bytes(), &pushResp))
	require.Len(t, pushResp.Results, 2)
	require.Equal(t, int32(1), oci.pullCount.Load(), "OCI image should be pulled only once per architecture across multiple target nodes")

	for i, wantNode := range []struct {
		id, hostname string
		fs           *mockPushSSHFS
	}{
		{"ssh-push-1", "push-host-1", fs1},
		{"ssh-push-2", "push-host-2", fs2},
	} {
		res := pushResp.Results[i]
		require.Equal(t, wantNode.id, res.NodeID)
		require.Equal(t, wantNode.hostname, res.Hostname)
		require.Equal(t, remoteDir, res.RemoteDir)
		require.Empty(t, res.Error)
		require.Equal(t, "cd '/opt/deliver/demo-prod/.opsx/candidates/demoapp-1.2.0-1' && sudo OPSX_INSTANCE_DIR='/opt/deliver/demo-prod' ./install.sh", res.RunCommand)
		require.Contains(t, res.UploadedFiles, "docker-compose.yml")
		require.Contains(t, res.UploadedFiles, "install.sh")
		require.Contains(t, res.UploadedFiles, "SHA256SUMS")

		candidateDir := remoteDir + "/.opsx/candidates/demoapp-1.2.0-1"
		wantNode.fs.mu.Lock()
		require.Contains(t, wantNode.fs.files, candidateDir+"/docker-compose.yml")
		require.Contains(t, wantNode.fs.files, candidateDir+"/install.sh")
		require.Contains(t, wantNode.fs.files, candidateDir+"/SHA256SUMS")
		require.NotContains(t, wantNode.fs.files, remoteDir+"/docker-compose.yml")
		for _, cmd := range wantNode.fs.cmds {
			require.NotContains(t, cmd, regPass, "registry password must never appear in SSH commands")
			require.NotContains(t, cmd, sshPass, "SSH password must never appear in SSH commands")
			require.NotContains(t, cmd, "docker ", "push-bundle must never invoke docker: %s", cmd)
			require.NotContains(t, cmd, "./install.sh", "push-bundle must never execute install.sh: %s", cmd)
			require.NotContains(t, cmd, "./upgrade.sh", "push-bundle must never execute upgrade.sh: %s", cmd)
			require.NotContains(t, cmd, "./rollback.sh", "push-bundle must never execute rollback.sh: %s", cmd)
			require.NotContains(t, cmd, "./status.sh", "push-bundle must never execute status.sh: %s", cmd)
			require.NotContains(t, cmd, "bash ", "push-bundle must never run bash scripts: %s", cmd)
			require.NotContains(t, cmd, "sh ", "push-bundle must never run sh scripts: %s", cmd)
		}
		wantNode.fs.mu.Unlock()
	}

	dep, err := st.GetDeploymentByName(ctx, "demo-prod")
	require.NoError(t, err)
	for _, nodeID := range []string{"ssh-push-1", "ssh-push-2"} {
		dn, gerr := st.GetDeploymentNode(ctx, dep.ID, nodeID)
		require.NoError(t, gerr)
		require.Equal(t, store.DeploymentNodeStatusPushed, dn.Status)
		require.Empty(t, dn.CurrentVersion)
		require.NotEmpty(t, dn.PendingVersion)
	}

	// 5b. Repeat identical push to ssh-push-2 -> every file is skipped by SHA-256 hash-skip.
	wPushAgain := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id":     pkgID,
		"node_ids":       []string{"ssh-push-2"},
		"instance":       "demo-prod",
		"arch":           "amd64",
		"include_images": true,
		"target_dir":     remoteDir,
		"params": map[string]any{
			"port":     9191,
			"password": appSecret,
		},
	})
	require.Equal(t, http.StatusOK, wPushAgain.Code, wPushAgain.Body.String())
	var againResp struct {
		Results []pushBundleNodeResult `json:"results"`
	}
	require.NoError(t, json.Unmarshal(wPushAgain.Body.Bytes(), &againResp))
	require.Len(t, againResp.Results, 1)
	require.Empty(t, againResp.Results[0].Error)
	require.Empty(t, againResp.Results[0].UploadedFiles)
	require.Contains(t, againResp.Results[0].SkippedFiles, "docker-compose.yml")
	require.Contains(t, againResp.Results[0].SkippedFiles, "install.sh")

	// 5c. Dial error containing SSH secret must be scrubbed in per-node error response.
	origDial := pushBundleDialFn
	pushBundleDialFn = func(_ context.Context, _ sshdeploy.ConnParams) (*sshdeploy.Client, string, error) {
		return nil, "", fmt.Errorf("dial failed with password=%s", sshPass)
	}
	t.Cleanup(func() { pushBundleDialFn = origDial })
	wDialFail := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id":     pkgID,
		"node_ids":       []string{"ssh-push-1"},
		"include_images": false,
		"ssh_credentials": map[string]any{
			"ssh-push-1": map[string]any{"auth_type": "password", "password": sshPass},
		},
	})
	pushBundleDialFn = origDial
	require.Equal(t, http.StatusOK, wDialFail.Code, wDialFail.Body.String())
	require.NotContains(t, wDialFail.Body.String(), sshPass, "dial error must scrub SSH password")

	// 6. Audit logs must record deliver.push_bundle and contain ZERO secrets.
	logs, err := audit.List(ctx, st, time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	require.NoError(t, audit.VerifyChain(ctx, st))
	var (
		foundSuccess bool
		foundDenied  bool
	)
	for _, e := range logs {
		require.NotContains(t, e.Params, sshPass, "audit must never contain SSH password")
		require.NotContains(t, e.Params, regPass, "audit must never contain registry password")
		require.NotContains(t, e.Params, appSecret, "audit must never contain secret app param")
		require.NotContains(t, e.Params, "ssh_credentials")
		require.NotContains(t, e.Action, "post /api/v1/packages/push-bundle", "middleware must not double-audit handler-owned route")
		if e.Action == "deliver.push_bundle" {
			if e.Result == "success" {
				foundSuccess = true
			}
			if e.Result == "denied" {
				foundDenied = true
			}
		}
	}
	require.True(t, foundSuccess, "expected success deliver.push_bundle audit entry")
	require.True(t, foundDenied, "expected denied deliver.push_bundle audit entry")
}

func seedPushLifecyclePackage(t *testing.T, st *store.Store, version string) string {
	t.Helper()
	manifest := fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: demoapp, version: %q, revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
provides: [demoapp]
params:
  type: object
  properties:
    port: { type: integer, default: 8088 }
runtimes:
  compose:
    images:
      - ref: "demoapp:%s"
      - ref: "demo-sidecar:%s"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
health:
  readiness:
    tcp:
      addr: "127.0.0.1:{{ .Params.port }}"
    period: 1s
    failures: 1
upgrade:
  rollback: switch
`, version, version, version)
	tmpls, err := json.Marshal(map[string]string{
		"templates/docker-compose.yml.tmpl": "services:\n  demoapp:\n    image: demoapp:" + version + "\n  sidecar:\n    image: demo-sidecar:" + version + "\n",
	})
	require.NoError(t, err)
	pkgID := "demoapp-" + version + "-1"
	require.NoError(t, st.PutPackage(context.Background(), store.PackageRecord{
		ID:        pkgID,
		Name:      "demoapp",
		Version:   version,
		Revision:  1,
		Manifest:  []byte(manifest),
		Lock:      []byte("artifacts: {}\n"),
		Templates: tmpls,
		Trust:     "signed",
		CreatedAt: time.Now(),
	}))
	return pkgID
}

func TestPushBundleDoesNotPromoteRunningV1(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	mk := testMasterKey(t)
	v1ID := seedPushLifecyclePackage(t, st, "v1")
	v2ID := seedPushLifecyclePackage(t, st, "v2")

	const sshPass = "PushLifeSSH!2026"
	fs := newMockPushSSHFS()
	host, port := startDeliverMockSSH(t, "root", sshPass, fs)

	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Artifacts:   arts,
		MasterKey:   mk,
		Deployments: deployment.NewService(st, nil, nil, nil, nil, nil, nil),
	})
	sess := newSession(t, st)

	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-push-life",
		"hostname":        "push-life-host",
		"group":           "prod",
		"host":            host,
		"port":            port,
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        sshPass,
		"deploy_root":     "/opt/deliver",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	now := time.Now()
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID:        "dep-push-life",
		Name:      "demo-prod",
		PackageID: v1ID,
		Runtime:   "compose",
		Targets:   `{"nodes":["ssh-push-life"]}`,
		Values:    `{"port":8088}`,
		Bind:      "{}",
		Rollout:   "{}",
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID:   "dep-push-life",
		NodeID:         "ssh-push-life",
		CurrentVersion: "v1",
		Status:         store.DeploymentNodeStatusRunning,
		ReleaseDir:     "/opt/deliver/demo-prod",
		UpdatedAt:      now,
	}))

	remoteDir := "/opt/deliver/demo-prod"
	fs.mu.Lock()
	fs.files[remoteDir+"/docker-compose.yml"] = []byte("v1-live-compose")
	fs.files[remoteDir+"/.opsx/active.json"] = []byte(`{"instance":"demo-prod","package_id":"` + v1ID + `","version":"v1","manifest_sha256":"v1-manifest","images":{"demoapp":"sha256:v1app","sidecar":"sha256:v1side"}}`)
	fs.mu.Unlock()

	wPush := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id":     v2ID,
		"node_ids":       []string{"ssh-push-life"},
		"instance":       "demo-prod",
		"arch":           "amd64",
		"include_images": false,
		"target_dir":     remoteDir,
	})
	require.Equal(t, http.StatusOK, wPush.Code, wPush.Body.String())

	dn, err := st.GetDeploymentNode(ctx, "dep-push-life", "ssh-push-life")
	require.NoError(t, err)
	require.Equal(t, "v1", dn.CurrentVersion, "pushing v2 must not replace the running v1 current_version")

	wGet := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/deployments/dep-push-life", nil)
	require.Equal(t, http.StatusOK, wGet.Code, wGet.Body.String())
	var depView struct {
		Nodes []struct {
			CurrentVersion string `json:"current_version"`
			PendingVersion string `json:"pending_version"`
			Status         string `json:"status"`
		} `json:"nodes"`
	}
	require.NoError(t, json.Unmarshal(wGet.Body.Bytes(), &depView))
	require.Len(t, depView.Nodes, 1)
	require.Equal(t, "v1", depView.Nodes[0].CurrentVersion)
	require.Equal(t, "v2", depView.Nodes[0].PendingVersion)

	readNode := func() (current, pending, status string) {
		t.Helper()
		w := doAuthedJSON(t, h, sess, http.MethodGet, "/api/v1/deployments/dep-push-life", nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var view struct {
			Nodes []struct {
				CurrentVersion string `json:"current_version"`
				PendingVersion string `json:"pending_version"`
				Status         string `json:"status"`
			} `json:"nodes"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &view))
		require.Len(t, view.Nodes, 1)
		return view.Nodes[0].CurrentVersion, view.Nodes[0].PendingVersion, view.Nodes[0].Status
	}

	assertStillV1 := func(t *testing.T) {
		t.Helper()
		current, pending, _ := readNode()
		require.Equal(t, "v1", current)
		require.Equal(t, "v2", pending)
	}

	sync := func() *httptest.ResponseRecorder {
		return doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/deployments/dep-push-life/sync-status", map[string]any{})
	}

	t.Run("missing marker cannot promote", func(t *testing.T) {
		fs.setLiveState(
			"__OPSX_NO_ACTIVE__",
			[]map[string]string{
				{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes"},
				{"Name": "demo-prod-sidecar-1", "Service": "sidecar", "State": "running", "Status": "Up 2 minutes"},
			},
			map[string]string{"demoapp": "sha256:v1app", "sidecar": "sha256:v1side"},
			true,
		)
		w := sync()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		current, pending, status := readNode()
		require.Equal(t, "v1", current)
		require.Equal(t, "v2", pending)
		require.Equal(t, store.DeploymentNodeStatusUnknown, status)
	})

	t.Run("old marker cannot promote", func(t *testing.T) {
		fs.setLiveState(
			`{"instance":"demo-prod","package_id":"`+v1ID+`","version":"v1","manifest_sha256":"v1-manifest","images":{"demoapp":"sha256:v1app","sidecar":"sha256:v1side"}}`,
			[]map[string]string{
				{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes"},
				{"Name": "demo-prod-sidecar-1", "Service": "sidecar", "State": "running", "Status": "Up 2 minutes"},
			},
			map[string]string{"demoapp": "sha256:v1app", "sidecar": "sha256:v1side"},
			true,
		)
		w := sync()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertStillV1(t)
	})

	t.Run("failed readiness keeps running v1 pending", func(t *testing.T) {
		fs.setLiveState(
			`{"instance":"demo-prod","package_id":"`+v1ID+`","version":"v1","manifest_sha256":"v1-manifest","images":{"demoapp":"sha256:v1app","sidecar":"sha256:v1side"}}`,
			[]map[string]string{
				{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes"},
				{"Name": "demo-prod-sidecar-1", "Service": "sidecar", "State": "running", "Status": "Up 2 minutes"},
			},
			map[string]string{"demoapp": "sha256:v1app", "sidecar": "sha256:v1side"},
			false,
		)
		w := sync()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		current, pending, status := readNode()
		require.Equal(t, "v1", current)
		require.Equal(t, "v2", pending)
		require.Equal(t, store.DeploymentNodeStatusRunning, status, "failed verification must keep the last confirmed running state")
	})

	t.Run("image mismatch cannot promote", func(t *testing.T) {
		fs.setLiveState(
			fmt.Sprintf(`{"instance":"demo-prod","package_id":"%s","version":"v2","manifest_sha256":"%s","images":{"demoapp":"sha256:v2app","sidecar":"sha256:v2side"}}`, v2ID, fs.pendingManifest()),
			[]map[string]string{
				{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes"},
				{"Name": "demo-prod-sidecar-1", "Service": "sidecar", "State": "running", "Status": "Up 2 minutes"},
			},
			map[string]string{"demoapp": "sha256:wrong", "sidecar": "sha256:v2side"},
			true,
		)
		w := sync()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertStillV1(t)
	})

	t.Run("single running service cannot promote", func(t *testing.T) {
		fs.setLiveState(
			fmt.Sprintf(`{"instance":"demo-prod","package_id":"%s","version":"v2","manifest_sha256":"%s","images":{"demoapp":"sha256:v2app","sidecar":"sha256:v2side"}}`, v2ID, fs.pendingManifest()),
			[]map[string]string{
				{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes"},
			},
			map[string]string{"demoapp": "sha256:v2app"},
			true,
		)
		w := sync()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assertStillV1(t)
	})

	assertThinMarkerUnknown := func(t *testing.T, marker string) {
		t.Helper()
		fs.setLiveState(
			marker,
			[]map[string]string{
				{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes (healthy)"},
				{"Name": "demo-prod-sidecar-1", "Service": "sidecar", "State": "running", "Status": "Up 2 minutes (healthy)"},
			},
			map[string]string{"demoapp": "sha256:v2app", "sidecar": "sha256:v2side"},
			true,
		)
		w := sync()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		current, pending, status := readNode()
		require.Equal(t, "v1", current)
		require.Equal(t, "v2", pending)
		require.Equal(t, store.DeploymentNodeStatusUnknown, status)
	}

	t.Run("empty instance cannot promote", func(t *testing.T) {
		assertThinMarkerUnknown(t, fmt.Sprintf(`{"package_id":"%s","version":"v2","manifest_sha256":"%s","images":{"demoapp":"sha256:v2app","sidecar":"sha256:v2side"}}`, v2ID, fs.pendingManifest()))
	})

	t.Run("empty package id cannot promote", func(t *testing.T) {
		assertThinMarkerUnknown(t, fmt.Sprintf(`{"instance":"demo-prod","version":"v2","manifest_sha256":"%s","images":{"demoapp":"sha256:v2app","sidecar":"sha256:v2side"}}`, fs.pendingManifest()))
	})

	t.Run("empty image id cannot promote", func(t *testing.T) {
		assertThinMarkerUnknown(t, fmt.Sprintf(`{"instance":"demo-prod","package_id":"%s","version":"v2","manifest_sha256":"%s","images":{"demoapp":"","sidecar":"sha256:v2side"}}`, v2ID, fs.pendingManifest()))
	})

	t.Run("version-only marker cannot promote", func(t *testing.T) {
		assertThinMarkerUnknown(t, `{"version":"v2"}`)
	})

	t.Run("matching live v2 promotes and clears pending", func(t *testing.T) {
		fs.setLiveState(
			fmt.Sprintf(`{"instance":"demo-prod","package_id":"%s","version":"v2","manifest_sha256":"%s","images":{"demoapp":"sha256:v2app","sidecar":"sha256:v2side"}}`, v2ID, fs.pendingManifest()),
			[]map[string]string{
				{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes (healthy)"},
				{"Name": "demo-prod-sidecar-1", "Service": "sidecar", "State": "running", "Status": "Up 2 minutes (healthy)"},
			},
			map[string]string{"demoapp": "sha256:v2app", "sidecar": "sha256:v2side"},
			true,
		)
		w := sync()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		current, pending, status := readNode()
		require.Equal(t, "v2", current)
		require.Empty(t, pending)
		require.Equal(t, store.DeploymentNodeStatusRunning, status)

		fs.mu.Lock()
		defer fs.mu.Unlock()
		var probeCmd string
		for _, cmd := range fs.cmds {
			if strings.Contains(cmd, "/dev/tcp") || strings.Contains(cmd, "nc ") || strings.Contains(cmd, "curl") {
				probeCmd = cmd
			}
		}
		require.Contains(t, probeCmd, "/dev/tcp", "sync readiness must use the same /dev/tcp probe as install/upgrade")
		require.NotContains(t, probeCmd, "nc -z")
	})
}

func TestPushBundlePendingPortReadiness(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	mk := testMasterKey(t)
	v1ID := seedPushLifecyclePackage(t, st, "v1")
	v2ID := seedPushLifecyclePackage(t, st, "v2")

	const sshPass = "PushPortSSH!2026"
	fs := newMockPushSSHFS()
	host, port := startDeliverMockSSH(t, "root", sshPass, fs)

	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Artifacts:   arts,
		MasterKey:   mk,
		Deployments: deployment.NewService(st, nil, nil, nil, nil, nil, nil),
	})
	sess := newSession(t, st)

	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-push-port",
		"hostname":        "push-port-host",
		"group":           "prod",
		"host":            host,
		"port":            port,
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        sshPass,
		"deploy_root":     "/opt/deliver",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	now := time.Now()
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID:        "dep-push-port",
		Name:      "demo-prod",
		PackageID: v1ID,
		Runtime:   "compose",
		Targets:   `{"nodes":["ssh-push-port"]}`,
		Values:    `{"port":8088}`,
		Bind:      "{}",
		Rollout:   "{}",
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID:   "dep-push-port",
		NodeID:         "ssh-push-port",
		CurrentVersion: "v1",
		Status:         store.DeploymentNodeStatusRunning,
		ReleaseDir:     "/opt/deliver/demo-prod",
		UpdatedAt:      now,
	}))

	remoteDir := "/opt/deliver/demo-prod"
	wPush := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id":     v2ID,
		"node_ids":       []string{"ssh-push-port"},
		"instance":       "demo-prod",
		"arch":           "amd64",
		"include_images": false,
		"target_dir":     remoteDir,
		"params":         map[string]any{"port": 9191},
	})
	require.Equal(t, http.StatusOK, wPush.Code, wPush.Body.String())

	fs.healthPort = "9191"
	fs.setLiveState(
		fmt.Sprintf(`{"instance":"demo-prod","package_id":"%s","version":"v2","manifest_sha256":"%s","images":{"demoapp":"sha256:v2app","sidecar":"sha256:v2side"}}`, v2ID, fs.pendingManifest()),
		[]map[string]string{
			{"Name": "demo-prod-demoapp-1", "Service": "demoapp", "State": "running", "Status": "Up 2 minutes (healthy)"},
			{"Name": "demo-prod-sidecar-1", "Service": "sidecar", "State": "running", "Status": "Up 2 minutes (healthy)"},
		},
		map[string]string{"demoapp": "sha256:v2app", "sidecar": "sha256:v2side"},
		true,
	)
	w := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/deployments/dep-push-port/sync-status", map[string]any{})
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	got, err := st.GetDeploymentNode(ctx, "dep-push-port", "ssh-push-port")
	require.NoError(t, err)
	require.Equal(t, "v2", got.CurrentVersion, "sync must probe the pending v2 listen port before promotion")
	require.Empty(t, got.PendingVersion)
	require.Equal(t, store.DeploymentNodeStatusRunning, got.Status)

	fs.mu.Lock()
	defer fs.mu.Unlock()
	var probeCmd string
	for _, cmd := range fs.cmds {
		if strings.Contains(cmd, "/dev/tcp") || strings.Contains(cmd, "nc ") {
			probeCmd = cmd
		}
	}
	require.Contains(t, probeCmd, "9191")
	require.NotContains(t, probeCmd, "8088")
}

func TestProbeDeploymentReadinessRejectsNonNumericPort(t *testing.T) {
	st := openTestStore(t)
	client := &recordingPrivSSHClient{}
	err := probeDeploymentReadiness(context.Background(), st, client, store.DeploymentRecord{
		Values: `{"port":"8088;id"}`,
	}, nil)
	require.Error(t, err)
	require.Empty(t, client.cmds, "non-numeric ports must not be interpolated into the remote command")

	err = probeDeploymentReadiness(context.Background(), st, client, store.DeploymentRecord{
		Values: `{"port":8088}`,
	}, nil)
	require.NoError(t, err)
	require.Len(t, client.cmds, 1)
	require.Contains(t, client.cmds[0], "/dev/tcp")
	require.Contains(t, client.cmds[0], "8088")
	require.NotContains(t, client.cmds[0], "nc -z")
}

func TestRecordPushedCandidateKeepsRunningNodeOnReadError(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	mk := testMasterKey(t)
	v1ID := seedPushLifecyclePackage(t, st, "v1")
	v2ID := seedPushLifecyclePackage(t, st, "v2")

	const sshPass = "PushReadSSH!2026"
	fs := newMockPushSSHFS()
	host, port := startDeliverMockSSH(t, "root", sshPass, fs)

	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Artifacts:   arts,
		MasterKey:   mk,
		Deployments: deployment.NewService(st, nil, nil, nil, nil, nil, nil),
	})
	sess := newSession(t, st)

	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-push-read",
		"hostname":        "push-read-host",
		"group":           "prod",
		"host":            host,
		"port":            port,
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        sshPass,
		"deploy_root":     "/opt/deliver",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	now := time.Now()
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID:        "dep-push-read",
		Name:      "demo-prod",
		PackageID: v1ID,
		Runtime:   "compose",
		Targets:   `{"nodes":["ssh-push-read"]}`,
		Values:    `{"port":8088}`,
		Bind:      "{}",
		Rollout:   "{}",
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID:   "dep-push-read",
		NodeID:         "ssh-push-read",
		CurrentVersion: "v1",
		Status:         store.DeploymentNodeStatusRunning,
		ReleaseDir:     "/opt/deliver/demo-prod",
		UpdatedAt:      now,
	}))

	_, err := st.DB().Exec(`ALTER TABLE tasks RENAME TO tasks_read_fail`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = st.DB().Exec(`ALTER TABLE tasks_read_fail RENAME TO tasks`)
	})

	wPush := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id":     v2ID,
		"node_ids":       []string{"ssh-push-read"},
		"instance":       "demo-prod",
		"arch":           "amd64",
		"include_images": false,
		"target_dir":     "/opt/deliver/demo-prod",
	})
	require.Equal(t, http.StatusOK, wPush.Code, wPush.Body.String())

	_, err = st.DB().Exec(`ALTER TABLE tasks_read_fail RENAME TO tasks`)
	require.NoError(t, err)

	dn, err := st.GetDeploymentNode(ctx, "dep-push-read", "ssh-push-read")
	require.NoError(t, err)
	require.Equal(t, "v1", dn.CurrentVersion, "a node read failure during v2 push must not wipe the running v1 ledger")
	require.Equal(t, store.DeploymentNodeStatusRunning, dn.Status)
}

func TestPushBundleFailsWhenPendingSaveFails(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	arts := artifact.NewService(filepath.Join(t.TempDir(), "artifacts"), st)
	mk := testMasterKey(t)
	v1ID := seedPushLifecyclePackage(t, st, "v1")
	v2ID := seedPushLifecyclePackage(t, st, "v2")

	const sshPass = "PushPendingSSH!2026"
	fs := newMockPushSSHFS()
	host, port := startDeliverMockSSH(t, "root", sshPass, fs)

	h := NewRouter(st, RouterOptions{
		CSRFEnabled: true,
		Artifacts:   arts,
		MasterKey:   mk,
		Deployments: deployment.NewService(st, nil, nil, nil, nil, nil, nil),
	})
	sess := newSession(t, st)

	wNode := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/nodes/ssh", map[string]any{
		"id":              "ssh-push-pending",
		"hostname":        "push-pending-host",
		"group":           "prod",
		"host":            host,
		"port":            port,
		"user":            "root",
		"auth_type":       "password",
		"credential_mode": "stored",
		"password":        sshPass,
		"deploy_root":     "/opt/deliver",
	})
	require.Equal(t, http.StatusCreated, wNode.Code, wNode.Body.String())

	now := time.Now()
	require.NoError(t, st.CreateDeployment(ctx, store.DeploymentRecord{
		ID:        "dep-push-pending",
		Name:      "demo-prod",
		PackageID: v1ID,
		Runtime:   "compose",
		Targets:   `{"nodes":["ssh-push-pending"]}`,
		Values:    `{"port":8088}`,
		Bind:      "{}",
		Rollout:   "{}",
		Replicas:  1,
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(ctx, store.DeploymentNode{
		DeploymentID:   "dep-push-pending",
		NodeID:         "ssh-push-pending",
		CurrentVersion: "v1",
		Status:         store.DeploymentNodeStatusRunning,
		ReleaseDir:     "/opt/deliver/demo-prod",
		UpdatedAt:      now,
	}))

	_, err := st.DB().Exec(`ALTER TABLE pending_deliveries RENAME TO pending_deliveries_fail`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = st.DB().Exec(`ALTER TABLE pending_deliveries_fail RENAME TO pending_deliveries`)
	})

	wPush := doAuthedJSON(t, h, sess, http.MethodPost, "/api/v1/packages/push-bundle", map[string]any{
		"package_id":     v2ID,
		"node_ids":       []string{"ssh-push-pending"},
		"instance":       "demo-prod",
		"arch":           "amd64",
		"include_images": false,
		"target_dir":     "/opt/deliver/demo-prod",
	})
	require.Equal(t, http.StatusOK, wPush.Code, wPush.Body.String())
	var resp struct {
		Results []struct {
			NodeID string `json:"node_id"`
			Error  string `json:"error"`
		} `json:"results"`
	}
	require.NoError(t, json.Unmarshal(wPush.Body.Bytes(), &resp))
	require.Len(t, resp.Results, 1)
	require.NotEmpty(t, resp.Results[0].Error, "push must fail the node when pending_version cannot be stored")

	_, err = st.DB().Exec(`ALTER TABLE pending_deliveries_fail RENAME TO pending_deliveries`)
	require.NoError(t, err)

	dn, err := st.GetDeploymentNode(ctx, "dep-push-pending", "ssh-push-pending")
	require.NoError(t, err)
	require.Equal(t, "v1", dn.CurrentVersion, "failed pending save must not promote v2")
	require.Empty(t, dn.PendingVersion, "failed pending save must not record pending_version")
}

type recordingPrivSSHClient struct {
	fakeSSHDeployClient
	cmds []string
}

func (c *recordingPrivSSHClient) RunPriv(_ context.Context, cmd string) (string, error) {
	c.cmds = append(c.cmds, cmd)
	return "", nil
}
