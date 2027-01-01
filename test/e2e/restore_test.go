//go:build e2e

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

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/backup"
	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/crypto/seal"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/server/builtin"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

const (
	restoreAgentVersion     = "0.1.0"
	restorePostSnapshotName = "restore-post-snapshot"
	restorePostSnapshotVal  = "written-after-backup"
	restoreOpContent        = "executed-once"
)

// restoreAgent holds the original node PKI so a restored control plane
// can be contacted with the same certificates (no re-join).
type restoreAgent struct {
	tlsCfg *tls.Config
}

func newRestoreAgent(t *testing.T, pkiDir string) *restoreAgent {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.CAFile))
	require.NoError(t, err)
	caCert, err := pki.ParseCertPEM(caPEM)
	require.NoError(t, err)
	certPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.CertFile))
	require.NoError(t, err)
	cert, err := pki.ParseCertPEM(certPEM)
	require.NoError(t, err)
	keyPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.KeyFile))
	require.NoError(t, err)
	key, err := pki.ParseKeyPEM(keyPEM)
	require.NoError(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return &restoreAgent{
		tlsCfg: &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{cert.Raw},
				PrivateKey:  key,
			}},
		},
	}
}

func restoreGetNode(t *testing.T, dataDir, nodeID string) store.Node {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	n, err := st.GetNode(context.Background(), nodeID)
	require.NoError(t, err)
	return n
}

func requireRestoreNodeStatus(t *testing.T, dataDir, nodeID, want string) {
	t.Helper()
	require.Eventually(t, func() bool {
		st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
		if err != nil {
			return false
		}
		defer st.Close()
		n, err := st.GetNode(context.Background(), nodeID)
		return err == nil && n.Status == want
	}, 8*time.Second, 50*time.Millisecond, "node %s never reached status %q", nodeID, want)
}

func restoreCopyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(dst), 0o755))
	require.NoError(t, os.WriteFile(dst, data, 0o600))
}

func restoreSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func restoreUploadArtifact(t *testing.T, client *http.Client, base, csrf, name string, content []byte) string {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", name)
	require.NoError(t, err)
	_, err = fw.Write(content)
	require.NoError(t, err)
	require.NoError(t, mw.Close())

	req, err := http.NewRequest(http.MethodPost, base+"/api/v1/artifacts", &buf)
	require.NoError(t, err)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set(auth.CSRFHeaderName, csrf)
	resp, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, "upload artifact: %s", body)
	var parsed struct {
		Artifact struct {
			SHA256 string `json:"sha256"`
		} `json:"artifact"`
	}
	require.NoError(t, json.Unmarshal(body, &parsed))
	require.Equal(t, restoreSHA256(content), parsed.Artifact.SHA256)
	return parsed.Artifact.SHA256
}

func restoreCAClient(t *testing.T, pkiDir string) *http.Client {
	t.Helper()
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, agent.CAFile))
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(caPEM))
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    roots,
				MinVersion: tls.VersionTLS13,
			},
		},
	}
}

func restoreTryServe(t *testing.T, dataDir, masterKeyFile string) error {
	t.Helper()
	cmd := cli.NewServerCommand()
	cmd.SetArgs([]string{"server",
		"--data-dir", dataDir,
		"--listen", "127.0.0.1:0",
		"--advertise", "127.0.0.1",
		"--master-key-file", masterKeyFile,
	})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return cmd.ExecuteContext(ctx)
}

func startRestoreManageAgent(t *testing.T, configPath, workDir string) (*syncBuffer, func()) {
	t.Helper()
	cfg, err := agent.LoadConfig(configPath)
	require.NoError(t, err)
	cfg.StateDir = filepath.Dir(configPath)
	cfg.PolicyFile = filepath.Join(cfg.StateDir, "policy.yaml")
	require.NoError(t, agent.SaveConfig(configPath, cfg))

	ctx, cancel := context.WithCancel(t.Context())
	log := &syncBuffer{}
	opts := startLocalExec(t, ctx, agent.Options{
		Config:     cfg,
		ConfigPath: configPath,
		Policy: agent.Policy{
			Mode:  agent.ModeManage,
			Paths: agent.Paths{Writable: []string{workDir}},
		},
		Timing:           wire.Timing{Interval: 100 * time.Millisecond},
		MetricsInterval:  time.Second,
		WALDir:           filepath.Join(cfg.StateDir, "wal"),
		ArtifactCacheDir: filepath.Join(cfg.StateDir, "cache"),
		Logger:           slog.New(slog.NewTextHandler(log, nil)),
	})
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, opts) }()
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err, "agent run: %s", log.String())
		case <-time.After(5 * time.Second):
			t.Error("agent run did not return within 5s of cancellation")
		}
	})
	t.Cleanup(stop)
	return log, stop
}

func restoreHasSetting(t *testing.T, dataDir, name, want string) bool {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	got, err := st.GetSetting(context.Background(), name)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	require.NoError(t, err)
	return got == want
}

func restoreAuditNonEmpty(t *testing.T, dataDir string) bool {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	defer st.Close()
	entries, err := audit.List(context.Background(), st, time.Now().Add(-time.Hour), time.Now().Add(time.Minute), 0)
	require.NoError(t, err)
	return len(entries) > 0
}

// TestRestorePreservesCAAndNodes recovers a local control plane from an
// online archive using a separately held master key. It drills into an
// isolated directory, restores into a second empty directory, and proves
// the original CA, node identity, artifact bytes and audit chain survive
// without replaying post-snapshot work.
func TestRestorePreservesCAAndNodes(t *testing.T) {
	t.Setenv("OPSX_MASTER_KEY", "")

	tempRoot := t.TempDir()
	dataDir := filepath.Join(tempRoot, "data")
	masterKeyFile := filepath.Join(tempRoot, "master.key")
	agentDir := t.TempDir()
	workDir := t.TempDir()
	custodyFile := filepath.Join(tempRoot, "master.key.enc")
	archiveCopy := filepath.Join(tempRoot, "archives", "online.tar.gz")
	drillDir := filepath.Join(tempRoot, "drill")
	restoreDir := filepath.Join(tempRoot, "restored")
	importedKeyDir := filepath.Join(tempRoot, "imported")
	importedKeyFile := filepath.Join(importedKeyDir, "master.key")
	require.NoError(t, os.MkdirAll(importedKeyDir, 0o700))
	wrongKeyFile := filepath.Join(tempRoot, "wrong.key")
	missingKeyFile := filepath.Join(tempRoot, "missing", "master.key")

	opts := server.Options{
		DataDir:       dataDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: masterKeyFile,
		Timing:        wire.Timing{Interval: 100 * time.Millisecond},
		DenySweep:     200 * time.Millisecond,
	}

	srv, err := server.New(context.Background(), opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })
	require.NoError(t, srv.Start())
	addr := srv.Addr()
	base := "https://" + addr

	client := initFlowClient(t)
	resp, body := postJSON(t, client, base+"/api/v1/init",
		map[string]string{"token": srv.InitToken(), "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "init: %s", body)
	resp, body = postJSON(t, client, base+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": testAdminPassword})
	require.Equal(t, http.StatusOK, resp.StatusCode, "login: %s", body)
	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &loginResp))
	csrf := loginResp.CSRFToken
	require.Len(t, csrf, 64)

	artifactBytes := []byte("opsx-restore-online-artifact")
	originalSHA := restoreUploadArtifact(t, client, base, csrf, "restore.bin", artifactBytes)

	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/deployments", csrf, map[string]any{
		"name":       "restore-ledger",
		"package_id": builtin.BaselinePackageID,
		"runtime":    "systemd",
		"targets":    map[string]string{"group": "restore-group"},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create deployment: %s", body)
	var createdDep struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &createdDep))
	require.NotEmpty(t, createdDep.ID)

	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tokens", csrf,
		map[string]string{"group": "restore-group", "ttl": "1h"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "create token: %s", body)
	var tokenResp struct {
		Token         string `json:"token"`
		CAFingerprint string `json:"ca_fingerprint"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &tokenResp))

	configPath := filepath.Join(agentDir, "agent.yaml")
	pkiDir := filepath.Join(agentDir, "pki")
	var joinOut bytes.Buffer
	joinCmd := cli.NewAgentCommand()
	joinCmd.SetArgs([]string{"join",
		"--server", base,
		"--token", tokenResp.Token,
		"--ca-pin", tokenResp.CAFingerprint,
		"--config", configPath,
		"--pki-dir", pkiDir,
	})
	joinCmd.SetOut(&joinOut)
	joinCmd.SetErr(io.Discard)
	require.NoError(t, joinCmd.Execute())
	oldNodeID := parseNodeID(t, joinOut.String())
	require.NotEmpty(t, oldNodeID)

	_, stopAgent := startRestoreManageAgent(t, configPath, workDir)
	requireRestoreNodeStatus(t, dataDir, oldNodeID, store.StatusOnline)

	metricsURL := base + "/api/v1/metrics/query?query=" + url.QueryEscape(`cpu_usage_idle{node_id="`+oldNodeID+`"}`)
	require.Eventually(t, func() bool {
		resp, body := adminCall(t, client, http.MethodGet, metricsURL, "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var queryResp queryEnvelope
		if err := json.Unmarshal([]byte(body), &queryResp); err != nil {
			return false
		}
		return queryResp.Status == "success" && len(queryResp.Data.Result) > 0
	}, 20*time.Second, 500*time.Millisecond, "pre-backup metrics never arrived")

	oldCA := srv.CAFingerprint()
	require.NotEmpty(t, oldCA)
	nBefore := restoreGetNode(t, dataDir, oldNodeID)
	require.Equal(t, "restore-group", nBefore.Group)
	require.NotEmpty(t, nBefore.CertSerial)
	require.True(t, restoreAuditNonEmpty(t, dataDir), "live audit must be non-empty before backup")

	passphrase := randomPassphrase(t)
	t.Setenv("OPSX_KEY_PASSPHRASE", passphrase)
	require.NoError(t, runServerCLI(t, io.Discard,
		"key-export", "--master-key-file", masterKeyFile, "--output", custodyFile))
	require.FileExists(t, custodyFile)

	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/backup", csrf, nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "online backup: %s", body)
	var backupResp struct {
		Name string `json:"name"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &backupResp))
	require.NotEmpty(t, backupResp.Name)
	liveArchive := filepath.Join(dataDir, "backups", backupResp.Name)
	require.FileExists(t, liveArchive)
	restoreCopyFile(t, liveArchive, archiveCopy)

	st, err := store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, st.PutSetting(context.Background(), restorePostSnapshotName, restorePostSnapshotVal))
	require.NoError(t, st.Close())
	require.True(t, restoreHasSetting(t, dataDir, restorePostSnapshotName, restorePostSnapshotVal))

	opPath := filepath.Join(workDir, "post-snapshot-op")
	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tasks", csrf, map[string]any{
		"node_id":  oldNodeID,
		"instance": "restore-count",
		"steps": []map[string]any{{
			"id":              "write",
			"idempotency_key": "restore-post-snapshot-1",
			"module":          "file.write",
			"args":            map[string]any{"path": opPath, "content": restoreOpContent},
			"timeout_seconds": 10,
		}},
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, "create post-snapshot task: %s", body)
	var createdTask struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &createdTask))
	require.NotEmpty(t, createdTask.Task.ID)
	require.Eventually(t, func() bool {
		got, err := os.ReadFile(opPath)
		return err == nil && string(got) == restoreOpContent
	}, 10*time.Second, 50*time.Millisecond, "post-snapshot operation never executed")
	opInfo, err := os.Stat(opPath)
	require.NoError(t, err)
	opModTime := opInfo.ModTime()
	require.Eventually(t, func() bool {
		resp, body := adminCall(t, client, http.MethodGet, base+"/api/v1/tasks/"+createdTask.Task.ID, "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var parsed struct {
			Task struct {
				Status string `json:"status"`
			} `json:"task"`
		}
		return json.Unmarshal([]byte(body), &parsed) == nil && parsed.Task.Status == "succeeded"
	}, 10*time.Second, 50*time.Millisecond, "post-snapshot task never succeeded")

	require.NoError(t, runServerCLI(t, io.Discard,
		"restore", "--drill",
		"--backup-file", archiveCopy,
		"--data-dir", drillDir,
		"--live-data-dir", dataDir,
	))
	_, err = os.Stat(filepath.Join(drillDir, backup.DrillMarker))
	drillMarker := err == nil
	serveErr := restoreTryServe(t, drillDir, masterKeyFile)
	canServeDrill := serveErr == nil || !strings.Contains(serveErr.Error(), "这是恢复演练目录")
	if drillSrv, newErr := server.New(context.Background(), server.Options{
		DataDir:       drillDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: masterKeyFile,
	}); newErr == nil {
		if startErr := drillSrv.Start(); startErr == nil {
			canServeDrill = true
		}
		_ = drillSrv.Close()
	} else if !strings.Contains(newErr.Error(), "这是恢复演练目录") {
		canServeDrill = true
	}
	require.True(t, drillMarker && !canServeDrill, "drill dir must keep the marker and refuse to serve")

	st, err = store.Open(context.Background(), filepath.Join(dataDir, "opsx.db"), "")
	require.NoError(t, err)
	require.NoError(t, audit.VerifyChain(context.Background(), st), "original audit chain must stay valid after drill")
	drillRows, err := audit.ListAction(context.Background(), st, "backup.drill", time.Now().Add(-time.Hour))
	require.NoError(t, err)
	require.NotEmpty(t, drillRows, "drill must record backup.drill on the original database")
	require.Equal(t, "success", drillRows[len(drillRows)-1].Result)
	require.NoError(t, st.Close())
	require.True(t, restoreHasSetting(t, dataDir, restorePostSnapshotName, restorePostSnapshotVal),
		"drill must not rewrite the live database")

	t.Setenv("OPSX_KEY_PASSPHRASE", randomPassphrase(t))
	err = runServerCLI(t, io.Discard,
		"key-import", "--input", custodyFile, "--master-key-file", importedKeyFile)
	require.Error(t, err, "wrong custody passphrase must fail")
	require.Contains(t, err.Error(), "口令")
	require.NoFileExists(t, importedKeyFile)

	badArchive := filepath.Join(tempRoot, "archives", "tampered.tar.gz")
	restoreCopyFile(t, archiveCopy, badArchive)
	badBytes, err := os.ReadFile(badArchive)
	require.NoError(t, err)
	require.Greater(t, len(badBytes), 32)
	badBytes[len(badBytes)/2] ^= 0xff
	require.NoError(t, os.WriteFile(badArchive, badBytes, 0o600))
	badDest := filepath.Join(tempRoot, "bad-restore")
	err = runServerCLI(t, io.Discard, "restore", "--backup-file", badArchive, "--data-dir", badDest)
	require.Error(t, err, "tampered archive must fail restore")
	require.NoFileExists(t, filepath.Join(badDest, "opsx.db"))

	stopAgent()
	require.NoError(t, srv.Close())

	require.NoError(t, runServerCLI(t, io.Discard,
		"restore", "--backup-file", archiveCopy, "--data-dir", restoreDir))
	require.FileExists(t, filepath.Join(restoreDir, "opsx.db"))
	require.True(t, restoreHasSetting(t, dataDir, restorePostSnapshotName, restorePostSnapshotVal),
		"original directory must be kept")

	t.Setenv("OPSX_KEY_PASSPHRASE", passphrase)
	require.NoError(t, runServerCLI(t, io.Discard,
		"key-import", "--input", custodyFile, "--master-key-file", importedKeyFile))
	require.FileExists(t, importedKeyFile)
	require.NotEqual(t, masterKeyFile, importedKeyFile)

	_, err = seal.LoadOrCreateKey(wrongKeyFile, true)
	require.NoError(t, err)
	_, err = server.New(context.Background(), server.Options{
		DataDir:       restoreDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: wrongKeyFile,
	})
	require.Error(t, err, "wrong master key must not take over the restored site")

	_, err = server.New(context.Background(), server.Options{
		DataDir:       restoreDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: missingKeyFile,
	})
	require.Error(t, err, "missing master key must not take over the restored site")
	require.NoFileExists(t, missingKeyFile, "missing key must not create a replacement identity")

	require.NoError(t, os.Remove(masterKeyFile), "takeover must not depend on the original key path")

	opts.DataDir = restoreDir
	opts.Listen = addr
	opts.MasterKeyFile = importedKeyFile
	srv2, err := server.New(context.Background(), opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv2.Close() })
	require.Eventually(t, func() bool {
		return srv2.Start() == nil
	}, 5*time.Second, 100*time.Millisecond, "restored control plane did not start on %s", addr)

	newCA := srv2.CAFingerprint()
	require.Equal(t, oldCA, newCA)

	caClient := restoreCAClient(t, pkiDir)
	readyResp, err := caClient.Get(base + "/readyz")
	require.NoError(t, err)
	readyBody, err := io.ReadAll(readyResp.Body)
	readyResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, readyResp.StatusCode, "readyz: %s", readyBody)
	require.Contains(t, string(readyBody), `"status":"ready"`)

	_, stopAgent = startRestoreManageAgent(t, configPath, workDir)
	requireRestoreNodeStatus(t, restoreDir, oldNodeID, store.StatusOnline)
	nAfter := restoreGetNode(t, restoreDir, oldNodeID)
	newNodeID := nAfter.ID
	require.Equal(t, oldNodeID, newNodeID)
	require.Equal(t, nBefore.CertSerial, nAfter.CertSerial)
	require.Equal(t, "restore-group", nAfter.Group)

	ta := newRestoreAgent(t, pkiDir)
	mtls := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: ta.tlsCfg},
	}
	dlResp, err := mtls.Get(base + "/api/v1/artifacts/" + originalSHA)
	require.NoError(t, err)
	dlBody, err := io.ReadAll(dlResp.Body)
	dlResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, dlResp.StatusCode, "artifact download: %s", dlBody)
	downloadSHA := restoreSHA256(dlBody)
	require.Equal(t, downloadSHA, originalSHA)
	require.Equal(t, artifactBytes, dlBody)

	postSnapshotMarker := restoreHasSetting(t, restoreDir, restorePostSnapshotName, restorePostSnapshotVal)
	require.False(t, postSnapshotMarker, "restored snapshot must not contain the post-backup marker")

	st, err = store.Open(context.Background(), filepath.Join(restoreDir, "opsx.db"), "")
	require.NoError(t, err)
	_, taskErr := st.GetTask(context.Background(), createdTask.Task.ID)
	require.Error(t, taskErr, "post-snapshot task must be outside the restored snapshot")
	require.NoError(t, st.Close())

	time.Sleep(1500 * time.Millisecond)
	gotOp, err := os.ReadFile(opPath)
	require.NoError(t, err)
	require.Equal(t, restoreOpContent, string(gotOp), "post-snapshot operation must not be rewritten")
	opInfo, err = os.Stat(opPath)
	require.NoError(t, err)
	require.Equal(t, opModTime, opInfo.ModTime(), "post-snapshot operation must not be resent")

	client2, csrf2 := loginCSRF(t, base, "admin", testAdminPassword)
	resp, body = adminCall(t, client2, http.MethodGet, base+"/api/v1/deployments/"+createdDep.ID, "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "deployment ledger: %s", body)
	require.Contains(t, body, createdDep.ID)
	require.Contains(t, body, "restore-ledger")

	logs, auditBody := fetchAdminAuditLogs(t, client2, base)
	require.NotEmpty(t, logs, "restored audit must be non-empty: %s", auditBody)
	resp, body = adminCall(t, client2, http.MethodPost, base+"/api/v1/audit/verify", csrf2, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "audit verify: %s", body)
	var verifyResp struct {
		Valid bool `json:"valid"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &verifyResp))
	valid := verifyResp.Valid && restoreAuditNonEmpty(t, restoreDir)
	require.True(t, valid && !postSnapshotMarker)

	restoreStarted := time.Now().Add(-2 * time.Second)
	metricsURL = base + "/api/v1/metrics/query?query=" + url.QueryEscape(`cpu_usage_idle{node_id="`+oldNodeID+`"}`)
	require.Eventually(t, func() bool {
		resp, body := adminCall(t, client2, http.MethodGet, metricsURL, "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var queryResp queryEnvelope
		if err := json.Unmarshal([]byte(body), &queryResp); err != nil {
			return false
		}
		if queryResp.Status != "success" || len(queryResp.Data.Result) == 0 {
			return false
		}
		for _, series := range queryResp.Data.Result {
			if len(series.Value) < 1 {
				continue
			}
			ts, ok := series.Value[0].(float64)
			if ok && ts >= float64(restoreStarted.Unix()) {
				return true
			}
		}
		return false
	}, 20*time.Second, 500*time.Millisecond, "restored control plane never received a new metric sample")

	require.DirExists(t, dataDir)

	stopAgent()
	require.NoError(t, srv2.Close())
}
