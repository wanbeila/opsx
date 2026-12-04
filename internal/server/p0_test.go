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

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

func writeSelfSignedCertPair(t *testing.T, dir, certName, keyName, commonName string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)

	certPath := filepath.Join(dir, certName)
	keyPath := filepath.Join(dir, keyName)
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600))
	return certPath, keyPath
}

func TestCertReloaderHotReload(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedCertPair(t, dir, "web.crt", "web.key", "web-v1.example.com")

	reloader, err := newCertReloader(certPath, keyPath, nil)
	require.NoError(t, err)
	reloader.interval = 0 // allow immediate re-stat in tests

	c1, err := reloader.GetCertificate(nil)
	require.NoError(t, err)
	leaf1, err := x509.ParseCertificate(c1.Certificate[0])
	require.NoError(t, err)
	require.Equal(t, "web-v1.example.com", leaf1.Subject.CommonName)

	// Replace cert with a new certificate and bump mtime so reload triggers.
	_, _ = writeSelfSignedCertPair(t, dir, "web.crt", "web.key", "web-v2.example.com")
	future := time.Now().Add(5 * time.Second)
	require.NoError(t, os.Chtimes(certPath, future, future))
	require.NoError(t, os.Chtimes(keyPath, future, future))

	c2, err := reloader.GetCertificate(nil)
	require.NoError(t, err)
	leaf2, err := x509.ParseCertificate(c2.Certificate[0])
	require.NoError(t, err)
	require.Equal(t, "web-v2.example.com", leaf2.Subject.CommonName)

	// Corrupt key file temporarily: reloader must keep serving web-v2 safely.
	require.NoError(t, os.WriteFile(keyPath, []byte("not-a-pem"), 0600))
	future2 := future.Add(5 * time.Second)
	require.NoError(t, os.Chtimes(keyPath, future2, future2))
	c3, err := reloader.GetCertificate(nil)
	require.NoError(t, err)
	leaf3, err := x509.ParseCertificate(c3.Certificate[0])
	require.NoError(t, err)
	require.Equal(t, "web-v2.example.com", leaf3.Subject.CommonName)
}

func TestServerCustomWebCertAgentCertIsolationReadyzAndHeaders(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedCertPair(t, dir, "web.crt", "web.key", "console.opsx.local")

	srv, err := New(context.Background(), Options{
		DataDir:       filepath.Join(dir, "data"),
		Listen:        "127.0.0.1:0",
		AgentListen:   "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
		TLSCertFile:   certPath,
		TLSKeyFile:    keyPath,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	defer srv.Close()

	// Web port serves external cert.
	webConn, err := tls.Dial("tcp", srv.Addr(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	require.Equal(t, "console.opsx.local", webConn.ConnectionState().PeerCertificates[0].Subject.CommonName)
	_ = webConn.Close()

	// Dedicated Agent port continues serving internal site-CA cert.
	agentConn, err := tls.Dial("tcp", srv.AgentAddr(), &tls.Config{RootCAs: caPool(t, srv), MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	require.NotEqual(t, "console.opsx.local", agentConn.ConnectionState().PeerCertificates[0].Subject.CommonName)
	_ = agentConn.Close()

	// GET /readyz responds 200 with security headers.
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := httpClient.Get("https://" + srv.Addr() + "/readyz")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.Equal(t, "DENY", resp.Header.Get("X-Frame-Options"))
	require.Contains(t, resp.Header.Get("Strict-Transport-Security"), "max-age=")
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body))
	require.Equal(t, "ready", body["status"])
	require.Equal(t, true, body["leader"])
}

func TestServerRejectsInvalidTLSAndProxyOptions(t *testing.T) {
	dir := t.TempDir()
	_, err := New(context.Background(), Options{
		DataDir:       filepath.Join(dir, "d1"),
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "m1.key"),
		TLSCertFile:   "/tmp/only-cert.pem",
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "--tls-cert")

	_, err = New(context.Background(), Options{
		DataDir:        filepath.Join(dir, "d2"),
		Listen:         "127.0.0.1:0",
		Advertise:      []string{"127.0.0.1"},
		MasterKeyFile:  filepath.Join(dir, "m2.key"),
		TrustedProxies: []string{"not-a-cidr"},
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "trusted proxies")
}

func TestRecoverOrphanSSHTasksOnStartup(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	require.NoError(t, os.MkdirAll(dataDir, 0700))

	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	now := time.Now()
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID:         "node-ssh-1",
		Hostname:   "ssh-host",
		AccessMode: store.AccessModeSSH,
		Status:     store.StatusOnline,
		CreatedAt:  now,
	}))
	require.NoError(t, st.CreateNode(context.Background(), store.Node{
		ID:         "node-agent-1",
		Hostname:   "agent-host",
		AccessMode: store.AccessModeAgent,
		Status:     store.StatusOnline,
		CreatedAt:  now,
	}))
	require.NoError(t, st.CreateTask(context.Background(), store.Task{
		ID:        "task-ssh-orphan",
		NodeID:    "node-ssh-1",
		Instance:  "nginx",
		Status:    store.TaskStatusRunning,
		Spec:      []byte(`[]`),
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.CreateTask(context.Background(), store.Task{
		ID:        "task-agent-inflight",
		NodeID:    "node-agent-1",
		Instance:  "nginx",
		Status:    store.TaskStatusRunning,
		Spec:      []byte(`[]`),
		CreatedAt: now,
		UpdatedAt: now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID: "dep-ssh",
		NodeID:       "node-ssh-1",
		Status:       store.DeploymentNodeStatusDeploying,
		UpdatedAt:    now,
	}))
	require.NoError(t, st.UpsertDeploymentNode(context.Background(), store.DeploymentNode{
		DeploymentID: "dep-agent",
		NodeID:       "node-agent-1",
		Status:       store.DeploymentNodeStatusDeploying,
		UpdatedAt:    now,
	}))
	require.NoError(t, st.Close())

	// Starting a new Server against the same dataDir recovers orphaned SSH work
	// while leaving resident Agent work intact for reconnect reconciliation.
	srv, err := New(context.Background(), Options{
		DataDir:       dataDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(dir, "master.key"),
	})
	require.NoError(t, err)
	defer srv.Close()

	sshTask, err := srv.store.GetTask(context.Background(), "task-ssh-orphan")
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusFailed, sshTask.Status)
	events, err := srv.store.TaskEvents(context.Background(), "task-ssh-orphan")
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, "task_failed", events[0].Type)

	agentTask, err := srv.store.GetTask(context.Background(), "task-agent-inflight")
	require.NoError(t, err)
	require.Equal(t, store.TaskStatusRunning, agentTask.Status)

	sshDN, err := srv.store.GetDeploymentNode(context.Background(), "dep-ssh", "node-ssh-1")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusFailed, sshDN.Status)

	agentDN, err := srv.store.GetDeploymentNode(context.Background(), "dep-agent", "node-agent-1")
	require.NoError(t, err)
	require.Equal(t, store.DeploymentNodeStatusDeploying, agentDN.Status)
}
