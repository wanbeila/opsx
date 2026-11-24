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

// End-to-end package flow: trusted key registration → signed bundle
// import through the CLI → artifact.fetch task executed by a real
// manage-mode agent over mTLS (download, cache commit, cache hit).
//
// The package/bundle construction helpers below are adapted from
// internal/pkgimport/import_test.go (which cannot be imported from
// another package's tests).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/cli"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/pkgsign"
	"github.com/suaniao-tech/opsx/internal/server"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// pkgSumHex returns the lowercase hex SHA-256 of b.
func pkgSumHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// pkgSortedKeys returns the map keys in sorted order for deterministic
// archive member and SHA256SUMS line ordering.
func pkgSortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// pkgManifest returns a structurally valid package.yaml: one static
// runtime, readiness health, linux/amd64 platform and a params schema
// whose log_level property has a default (so templates may reference it).
func pkgManifest(name, version string) []byte {
	return []byte(fmt.Sprintf(`apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata:
  name: %s
  version: %s
  revision: 1
platforms:
  - linux/amd64
runtimes:
  static:
    command: ["bin/app"]
health:
  readiness:
    type: tcp
    port: 8080
params:
  type: object
  properties:
    log_level:
      type: string
      default: info
`, name, version))
}

// buildPkgArchive builds a minimal valid .opsx tar.gz for name/version
// referencing lockEntries, with one JSON template that uses the
// defaulted param and the package version. Members are written in
// sorted name order.
func buildPkgArchive(t *testing.T, name, version string, entries map[string]pkgformat.LockEntry) []byte {
	t.Helper()
	lock, err := yaml.Marshal(pkgformat.Lock{Artifacts: entries})
	require.NoError(t, err)
	files := map[string][]byte{
		"package.yaml":               pkgManifest(name, version),
		"artifacts.lock":             lock,
		"templates/daemon.json.tmpl": []byte("{\"log_level\":\"{{ .Params.log_level }}\",\"version\":\"{{ .Version }}\"}\n"),
	}
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, fname := range pkgSortedKeys(files) {
		data := files[fname]
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: fname, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return buf.Bytes()
}

// buildPkgBundleFiles assembles the standard single-package bundle
// content (bundle.yaml, the signed package and its 1KB random artifact)
// without SHA256SUMS. It returns the file map plus the artifact's sha256
// and original bytes.
func buildPkgBundleFiles(t *testing.T, priv ed25519.PrivateKey) (map[string][]byte, string, []byte) {
	t.Helper()
	content := make([]byte, 1024)
	_, err := rand.Read(content)
	require.NoError(t, err)
	sha := pkgSumHex(content)
	entries := map[string]pkgformat.LockEntry{
		"app.bin": {SHA256: sha, Size: int64(len(content)), Arch: "amd64"},
	}
	archive := buildPkgArchive(t, "e2e-demo", "1.0.0", entries)
	sig, err := pkgsign.Sign(archive, priv)
	require.NoError(t, err)
	files := map[string][]byte{
		"bundle.yaml":                []byte("metadata:\n  name: e2e-bundle\n  version: \"2026.11\"\n"),
		"packages/e2e-demo.opsx":     archive,
		"packages/e2e-demo.opsx.sig": sig,
		"artifacts/" + sha:           content,
	}
	return files, sha, content
}

// pkgBuildSums renders SHA256SUMS content ("<sha256>  <relpath>" per
// line, sorted by path) over files.
func pkgBuildSums(files map[string][]byte) []byte {
	var sb strings.Builder
	for _, name := range pkgSortedKeys(files) {
		fmt.Fprintf(&sb, "%s  %s\n", pkgSumHex(files[name]), name)
	}
	return []byte(sb.String())
}

// pkgMakeTar writes files into a plain tar archive (the bundle format),
// sorted by name. It does NOT add SHA256SUMS; use pkgMakeBundleTar for
// a complete signed bundle, or add sums manually to tamper with them.
func pkgMakeTar(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range pkgSortedKeys(files) {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg,
		}))
		_, err := tw.Write(files[name])
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

// pkgMakeBundleTar completes files with a freshly computed SHA256SUMS
// signed by sumsPriv and returns the bundle tar bytes.
func pkgMakeBundleTar(t *testing.T, files map[string][]byte, sumsPriv ed25519.PrivateKey) []byte {
	t.Helper()
	sums := pkgBuildSums(files)
	sig, err := pkgsign.Sign(sums, sumsPriv)
	require.NoError(t, err)
	all := make(map[string][]byte, len(files)+2)
	for k, v := range files {
		all[k] = v
	}
	all["SHA256SUMS"] = sums
	all["SHA256SUMS.sig"] = sig
	return pkgMakeTar(t, all)
}

// writePkgBundleFile writes data to a temporary bundle tar file and
// returns its path, for "opsx pkg import-bundle".
func writePkgBundleFile(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bundle.tar")
	require.NoError(t, os.WriteFile(p, data, 0o644))
	return p
}

// addPkgTrustedKey generates an ed25519 key pair and registers the
// public key through "opsx pkg trust add" (PEM/PKIX), returning the key
// pair. The printed key id must match the derived one.
func addPkgTrustedKey(t *testing.T, serverDir string) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "publisher.pem")
	require.NoError(t, os.WriteFile(keyFile,
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644))

	var out bytes.Buffer
	require.NoError(t, runServerCLI(t, &out, "pkg", "trust", "add",
		"--data-dir", serverDir, "--name", "e2e-publisher", "--key", keyFile))
	require.Contains(t, out.String(), pkgsign.KeyID(pub))
	return pub, priv
}

// pkgListView mirrors the fields of "opsx pkg list --json" entries the
// package tests assert on.
type pkgListView struct {
	ID          string `json:"id"`
	Trust       string `json:"trust"`
	SignerKeyID string `json:"signer_key_id"`
}

// listPkgs runs "opsx pkg list --json" and decodes the result.
func listPkgs(t *testing.T, serverDir string) []pkgListView {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, runServerCLI(t, &buf, "pkg", "list", "--data-dir", serverDir, "--json"))
	var pkgs []pkgListView
	require.NoError(t, json.Unmarshal(buf.Bytes(), &pkgs))
	return pkgs
}

// nonBuiltinPkgs drops the platform-embedded baseline package that the
// server auto-registers at startup, so import assertions only see packages
// registered by the test itself.
func nonBuiltinPkgs(pkgs []pkgListView) []pkgListView {
	var out []pkgListView
	for _, p := range pkgs {
		if p.Trust != "builtin" {
			out = append(out, p)
		}
	}
	return out
}

// listPkgArtifacts runs "opsx artifact list --json" and decodes the
// sha256/size of every stored artifact.
func listPkgArtifacts(t *testing.T, serverDir string) []struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
} {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, runServerCLI(t, &buf, "artifact", "list", "--data-dir", serverDir, "--json"))
	var arts []struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &arts))
	return arts
}

// startPackageEnv mirrors startTaskEnv (init → login → join token →
// CLI join) but keeps the control plane's data directory accessible so
// the pkg CLI can import against the live store.
func startPackageEnv(t *testing.T) (*taskEnv, string) {
	t.Helper()
	t.Setenv("OPSX_MASTER_KEY", "")

	serverDir := t.TempDir()
	agentDir := t.TempDir()

	srv, err := server.New(context.Background(), server.Options{
		DataDir:       serverDir,
		Listen:        "127.0.0.1:0",
		Advertise:     []string{"127.0.0.1"},
		MasterKeyFile: filepath.Join(serverDir, "master.key"),
		Timing:        wire.Timing{Interval: 100 * time.Millisecond},
		DenySweep:     200 * time.Millisecond,
	})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Close() })
	base := "https://" + srv.Addr()

	client := initFlowClient(t)

	// Initialize the admin account and log in for a session + CSRF token.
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
	require.Len(t, loginResp.CSRFToken, 64)

	// Create a one-time join token and join the agent with its CA pin.
	resp, body = adminCall(t, client, http.MethodPost, base+"/api/v1/tokens", loginResp.CSRFToken,
		map[string]string{"group": "e2e-package", "ttl": "1h"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "create token: %s", body)
	var tokenResp struct {
		Token         string `json:"token"`
		CAFingerprint string `json:"ca_fingerprint"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &tokenResp))

	configPath := filepath.Join(agentDir, "agent.yaml")
	var joinOut syncBuffer
	joinCmd := cli.NewAgentCommand()
	joinCmd.SetArgs([]string{"join",
		"--server", base,
		"--token", tokenResp.Token,
		"--ca-pin", tokenResp.CAFingerprint,
		"--config", configPath,
		"--pki-dir", filepath.Join(agentDir, "pki"),
	})
	joinCmd.SetOut(&joinOut)
	joinCmd.SetErr(io.Discard)
	require.NoError(t, joinCmd.Execute())
	nodeID := parseNodeID(t, joinOut.String())
	require.NotEmpty(t, nodeID, "join output must contain the node ID: %q", joinOut.String())

	cfg, err := agent.LoadConfig(configPath)
	require.NoError(t, err)
	cfg.PolicyFile = filepath.Join(agentDir, "policy.yaml")
	cfg.StateDir = agentDir
	require.NoError(t, agent.SaveConfig(configPath, cfg))

	return &taskEnv{
		srv:      srv,
		base:     base,
		client:   client,
		csrf:     loginResp.CSRFToken,
		nodeID:   nodeID,
		agentDir: agentDir,
		cfg:      cfg,
	}, serverDir
}

// runPackageAgent starts agent.Run in manage mode like taskEnv.runAgent
// but with an explicit artifact cache directory and capacity, so the
// cache committed by artifact.fetch can be inspected. workDir is the
// only writable path prefix (fetch destinations must lie under it).
func runPackageAgent(t *testing.T, e *taskEnv, workDir, cacheDir string) {
	t.Helper()
	agentCtx, agentCancel := context.WithCancel(context.Background())
	agentLog := &syncBuffer{}
	agentDone := make(chan error, 1)
	opts := agent.Options{
		Config: e.cfg,
		Policy: agent.Policy{
			Mode:    agent.ModeManage,
			Paths:   agent.Paths{Writable: []string{workDir}},
			Systemd: agent.Systemd{UnitPrefix: "opsx-"},
		},
		Timing:                wire.Timing{Interval: 100 * time.Millisecond},
		MetricsInterval:       time.Hour,
		WALDir:                filepath.Join(e.agentDir, "wal"),
		ArtifactCacheDir:      cacheDir,
		ArtifactCacheMaxBytes: 64 << 20,
		Logger:                slog.New(slog.NewTextHandler(agentLog, nil)),
	}
	opts = startLocalExec(t, agentCtx, opts)
	go func() {
		agentDone <- agent.Run(agentCtx, opts)
	}()
	t.Cleanup(func() {
		agentCancel()
		select {
		case err := <-agentDone:
			require.NoError(t, err, "agent run: %s", agentLog.String())
		case <-time.After(5 * time.Second):
			t.Error("agent run did not return within 5s of cancellation")
		}
	})

	require.Eventually(t, func() bool {
		resp, body := adminCall(t, e.client, http.MethodGet, e.base+"/api/v1/nodes", "", nil)
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var parsed struct {
			Nodes []adminNodeEntry `json:"nodes"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			return false
		}
		for _, n := range parsed.Nodes {
			if n.ID == e.nodeID && n.Status == "online" {
				return true
			}
		}
		return false
	}, 5*time.Second, 100*time.Millisecond, "node %s never became online", e.nodeID)
}

// pkgFetchStep builds an artifact.fetch step downloading sha (size
// bytes) to dest.
func pkgFetchStep(id, key, sha string, size int64, dest string) e2eTaskStep {
	return e2eTaskStep{
		ID:             id,
		IdempotencyKey: key,
		Module:         "artifact.fetch",
		Args:           map[string]any{"sha256": sha, "size": size, "dest": dest},
		TimeoutSeconds: 30,
	}
}

// TestPackageImportAndFetch walks the full package pipeline against a
// real control plane and a manage-mode agent: ed25519 key registered via
// "pkg trust add" → signed single-package bundle (1KB artifact) imported
// via "pkg import-bundle" → package and artifact visible in the CLI
// listings → an artifact.fetch task downloads the artifact over mTLS
// within 5s, lands the exact bytes at dest and commits them to the
// agent cache → a second fetch of the same artifact to a different dest
// succeeds via the cache-hit path.
func TestPackageImportAndFetch(t *testing.T) {
	e, serverDir := startPackageEnv(t)

	// 1. Trusted publisher key through the CLI.
	pub, priv := addPkgTrustedKey(t, serverDir)

	// 2-3. Minimal signed package + bundle carrying a 1KB artifact.
	files, sha, content := buildPkgBundleFiles(t, priv)
	bundlePath := writePkgBundleFile(t, pkgMakeBundleTar(t, files, priv))

	// 4. Agent online with a manage policy and a temp artifact cache.
	workDir := t.TempDir()
	cacheDir := t.TempDir()
	runPackageAgent(t, e, workDir, cacheDir)

	// 5. Bundle import through the CLI against the live data directory.
	var importOut bytes.Buffer
	require.NoError(t, runServerCLI(t, &importOut, "pkg", "import-bundle", bundlePath,
		"--data-dir", serverDir))
	require.Contains(t, importOut.String(), "e2e-demo-1.0.0-1")

	pkgs := nonBuiltinPkgs(listPkgs(t, serverDir))
	require.Len(t, pkgs, 1)
	require.Equal(t, "e2e-demo-1.0.0-1", pkgs[0].ID)
	require.Equal(t, string(pkgsign.TrustSigned), pkgs[0].Trust)
	require.Equal(t, pkgsign.KeyID(pub), pkgs[0].SignerKeyID)

	arts := listPkgArtifacts(t, serverDir)
	require.Len(t, arts, 1)
	require.Equal(t, sha, arts[0].SHA256)
	require.Equal(t, int64(len(content)), arts[0].Size)

	// 6-7. The artifact.fetch task succeeds within 5 seconds; dest and
	// the agent cache both carry the exact original bytes.
	dest := filepath.Join(workDir, "app.bin")
	created := taskCreate(t, e, "pkg-fetch", []e2eTaskStep{
		pkgFetchStep("f1", "fetch-1", sha, int64(len(content)), dest),
	})
	_, events := taskWaitStatus(t, e, created.ID, "succeeded", 5*time.Second)
	blob, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, content, blob, "dest must carry the original artifact bytes")
	cached, err := os.ReadFile(filepath.Join(cacheDir, sha))
	require.NoError(t, err)
	require.Equal(t, content, cached, "cache entry must carry the original artifact bytes")

	// The event stream is complete and the step result echoes the
	// fetch arguments.
	requireSeqUnbroken(t, events)
	require.Equal(t, "task_started", events[0].Type)
	require.Equal(t, "task_succeeded", events[len(events)-1].Type)
	var result struct {
		SHA256 string `json:"sha256"`
		Dest   string `json:"dest"`
		Size   int64  `json:"size"`
	}
	var succeeded bool
	for _, ev := range events {
		if ev.StepID == "f1" && ev.Type == "step_succeeded" {
			require.NoError(t, json.Unmarshal(ev.Result, &result))
			succeeded = true
		}
	}
	require.True(t, succeeded, "fetch step must have a step_succeeded event")
	require.Equal(t, sha, result.SHA256)
	require.Equal(t, dest, result.Dest)
	require.Equal(t, int64(len(content)), result.Size)

	// 8. A second fetch of the same artifact to a different dest takes
	// the cache-hit path (the entry committed above) and succeeds.
	dest2 := filepath.Join(workDir, "sub", "app-again.bin")
	second := taskCreate(t, e, "pkg-fetch", []e2eTaskStep{
		pkgFetchStep("f2", "fetch-2", sha, int64(len(content)), dest2),
	})
	taskWaitStatus(t, e, second.ID, "succeeded", 5*time.Second)
	blob, err = os.ReadFile(dest2)
	require.NoError(t, err)
	require.Equal(t, content, blob, "cache-hit fetch must deliver the same bytes")
}

// TestImportRejectsTamperedBundleE2E verifies the CLI rejects a bundle
// whose artifact bytes were altered after SHA256SUMS was signed: the
// import errors with a checksum mismatch and neither the package nor
// any artifact residue lands in the store.
func TestImportRejectsTamperedBundleE2E(t *testing.T) {
	e, serverDir := startPackageEnv(t)
	_ = e // the control plane stays live; the CLI imports against its store

	_, priv := addPkgTrustedKey(t, serverDir)
	files, sha, content := buildPkgBundleFiles(t, priv)

	// Compute and sign the sums over the pristine content...
	sums := pkgBuildSums(files)
	sumsSig, err := pkgsign.Sign(sums, priv)
	require.NoError(t, err)
	files["SHA256SUMS"] = sums
	files["SHA256SUMS.sig"] = sumsSig
	// ...then tamper with one artifact byte without re-signing.
	tampered := append([]byte(nil), content...)
	tampered[0] ^= 0xff
	files["artifacts/"+sha] = tampered
	bundlePath := writePkgBundleFile(t, pkgMakeTar(t, files))

	err = runServerCLI(t, io.Discard, "pkg", "import-bundle", bundlePath, "--data-dir", serverDir)
	require.Error(t, err, "tampered bundle must be rejected")
	require.ErrorContains(t, err, "checksum mismatch")

	require.Empty(t, nonBuiltinPkgs(listPkgs(t, serverDir)), "rejected bundle must not register packages")
	require.Empty(t, listPkgArtifacts(t, serverDir), "verification precedes storage: no artifact residue")
}
