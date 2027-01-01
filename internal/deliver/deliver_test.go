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

package deliver

import (
	"archive/tar"
	"bufio"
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
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/suaniao-tech/opsx/internal/deploy"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sshdeploy"
	"golang.org/x/crypto/ssh"
)

const testComposeManifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: redis-app, version: 7.2.5, revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
params:
  type: object
  properties:
    port:  { type: integer, default: 6379 }
    label: { type: string, default: cache }
runtimes:
  compose:
    images:
      - ref: registry.example.com/team/redis:{{ .Version }}
        artifact: images/redis-{{ .Version }}-{{ .Arch }}.tar
      - ref: registry.example.com/team/exporter:0.58.0
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
      - template: templates/redis.conf.tmpl
        dest: shared/redis.conf
resources:
  memory: { request: 256Mi, limit: 512Mi }
  cpu:    { request: "0.25", limit: "1" }
health:
  readiness: { tcp: { addr: "127.0.0.1:{{ .Params.port }}" }, period: 5s, failures: 12 }
`

var testComposeTemplates = map[string]string{
	"templates/docker-compose.yml.tmpl": `services:
  redis:
    image: registry.example.com/team/redis:{{ .Version }}
    volumes:
      - {{ .Instance.Shared }}/redis.conf:/etc/redis/redis.conf:ro
      - {{ .Instance.Shared }}/data:/data
    ports:
      - "{{ .Params.port }}:6379"
  exporter:
    image: registry.example.com/team/exporter:0.58.0
`,
	"templates/redis.conf.tmpl": "port {{ .Params.port }}\nlabel {{ .Params.label }}\n",
}

type fakePuller struct {
	mu      sync.Mutex
	payload map[string][]byte
	calls   []pullCall
}

type pullCall struct {
	imageRef   string
	targetArch string
	creds      []deploy.RegistryCredential
}

func (f *fakePuller) PullToDockerTar(
	_ context.Context,
	imageRef string,
	targetArch string,
	creds []deploy.RegistryCredential,
	destPath string,
) (string, int64, error) {
	f.mu.Lock()
	f.calls = append(f.calls, pullCall{
		imageRef:   imageRef,
		targetArch: targetArch,
		creds:      append([]deploy.RegistryCredential(nil), creds...),
	})
	data, ok := f.payload[imageRef]
	f.mu.Unlock()
	if !ok {
		data = []byte("fake-oci-tarball:" + imageRef + ":" + targetArch)
	}
	if err := os.WriteFile(destPath, data, 0o644); err != nil {
		return "", 0, err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), int64(len(data)), nil
}

func parseTestPkg(t *testing.T, raw string) *pkgformat.Package {
	t.Helper()
	pkg, err := pkgformat.ParsePackage([]byte(raw))
	require.NoError(t, err)
	return pkg
}

type extractedEntry struct {
	mode os.FileMode
	data []byte
}

func unpackTarGz(t *testing.T, raw []byte) map[string]extractedEntry {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	require.NoError(t, err)
	defer gz.Close()

	tr := tar.NewReader(gz)
	out := make(map[string]extractedEntry)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		data, err := io.ReadAll(tr)
		require.NoError(t, err)
		out[hdr.Name] = extractedEntry{
			mode: os.FileMode(hdr.Mode).Perm(),
			data: data,
		}
	}
	return out
}

func TestBuildDeliveryBundleContainsScriptsComposeAndChecksums(t *testing.T) {
	const (
		regUser = "swr-secret-user"
		regPass = "SuperSecretRegistryPass!99"
	)

	pkg := parseTestPkg(t, testComposeManifest)
	offlineRedisTar := []byte("offline-locked-redis-7.2.5-amd64-image-tar-bytes")
	offlineRedisSum := sha256.Sum256(offlineRedisTar)
	offlineRedisHex := hex.EncodeToString(offlineRedisSum[:])

	pulledExporterTar := []byte("pulled-oci-exporter-0.58.0-amd64-image-tar-bytes")
	puller := &fakePuller{
		payload: map[string][]byte{
			"registry.example.com/team/exporter:0.58.0": pulledExporterTar,
		},
	}

	lock := &pkgformat.Lock{
		Artifacts: map[string]pkgformat.LockEntry{
			"images/redis-7.2.5-amd64.tar": {
				SHA256: offlineRedisHex,
				Size:   int64(len(offlineRedisTar)),
				Arch:   "amd64",
			},
		},
	}

	var buf bytes.Buffer
	summary, err := BuildDeliveryBundle(context.Background(), BundleOptions{
		Package:       pkg,
		Lock:          lock,
		Templates:     testComposeTemplates,
		Instance:      "cache-prod",
		Arch:          "amd64",
		Params:        map[string]any{"port": 6380, "label": "prod"},
		IncludeImages: true,
		Registries: []deploy.RegistryCredential{
			{
				Server:   "registry.example.com",
				Prefix:   "registry.example.com/team",
				Username: regUser,
				Password: regPass,
			},
		},
		Puller: puller,
		ArtifactOpener: func(wantSHA string) (io.ReadCloser, error) {
			if wantSHA == offlineRedisHex {
				return io.NopCloser(bytes.NewReader(offlineRedisTar)), nil
			}
			return nil, os.ErrNotExist
		},
	}, &buf)
	require.NoError(t, err)

	require.Equal(t, "cache-prod", summary.Instance)
	require.Equal(t, pkg.ID(), summary.PackageID)
	require.Equal(t, "amd64", summary.Arch)
	require.Equal(t, []string{
		"registry.example.com/team/redis:7.2.5",
		"registry.example.com/team/exporter:0.58.0",
	}, summary.Images)

	// Fake puller should only be invoked for the non-locked exporter image and receive creds.
	require.Len(t, puller.calls, 1)
	require.Equal(t, "registry.example.com/team/exporter:0.58.0", puller.calls[0].imageRef)
	require.Equal(t, "amd64", puller.calls[0].targetArch)
	require.Len(t, puller.calls[0].creds, 1)
	require.Equal(t, regPass, puller.calls[0].creds[0].Password)

	entries := unpackTarGz(t, buf.Bytes())

	// 1. docker-compose.yml & shared/redis.conf exist with portable relative paths.
	composeEntry, ok := entries["docker-compose.yml"]
	require.True(t, ok, "docker-compose.yml must be present")
	require.Equal(t, os.FileMode(0o600), composeEntry.mode)
	composeText := string(composeEntry.data)
	require.Contains(t, composeText, "./shared/redis.conf:/etc/redis/redis.conf:ro")
	require.Contains(t, composeText, "./shared/data:/data")
	require.Contains(t, composeText, "6380:6379")
	require.Contains(t, composeText, "512Mi")
	require.NotContains(t, composeText, "/opt/opsx/apps/", "compose paths must be portable relative paths")

	confEntry, ok := entries["shared/redis.conf"]
	require.True(t, ok, "shared/redis.conf must be present")
	require.Equal(t, os.FileMode(0o644), confEntry.mode)
	require.Equal(t, "port 6380\nlabel prod\n", string(confEntry.data))

	// 2. Executable shell scripts with mode 0755, bash strict mode, LF line endings.
	for _, script := range []string{"install.sh", "upgrade.sh", "rollback.sh", "status.sh"} {
		e, exists := entries[script]
		require.True(t, exists, "missing script %s", script)
		require.Equal(t, os.FileMode(0o755), e.mode, "%s must have mode 0755", script)
		text := string(e.data)
		require.True(t, strings.HasPrefix(text, "#!/usr/bin/env bash\n"), "%s must start with bash shebang", script)
		require.Contains(t, text, "set -euo pipefail", "%s must enable strict mode", script)
		require.NotContains(t, text, "\r\n", "%s must use LF line endings", script)
		require.Contains(t, text, "'cache-prod'", "%s must safely quote instance name", script)
	}

	// Verify key behaviors inside each script.
	installText := string(entries["install.sh"].data)
	require.Contains(t, installText, "SHA256SUMS")
	require.Contains(t, installText, "docker load")
	require.Less(t, strings.Index(installText, "verify_checksums"), strings.Index(installText, "load_images"),
		"install.sh must verify SHA256SUMS before loading images")
	require.Contains(t, installText, "up -d")

	upgradeText := string(entries["upgrade.sh"].data)
	require.Contains(t, upgradeText, "SHA256SUMS")
	require.Contains(t, upgradeText, "releases")
	require.Contains(t, upgradeText, ".opsx/active.json")
	require.Contains(t, upgradeText, "docker load")
	require.Contains(t, upgradeText, "up -d")

	rollbackText := string(entries["rollback.sh"].data)
	require.Contains(t, rollbackText, "releases")
	require.Contains(t, rollbackText, "SHA256SUMS")
	require.Contains(t, rollbackText, "up -d")

	statusText := string(entries["status.sh"].data)
	require.Contains(t, statusText, "ps")
	require.Contains(t, statusText, "logs")

	// 3. Offline & pulled images/*.tar are present with exact bytes.
	redisImg, ok := entries["images/redis-7.2.5-amd64.tar"]
	require.True(t, ok, "locked image tar must be present")
	require.Equal(t, os.FileMode(0o644), redisImg.mode)
	require.Equal(t, offlineRedisTar, redisImg.data)

	var foundPulledImage bool
	for name, e := range entries {
		if strings.HasPrefix(name, "images/") && name != "images/redis-7.2.5-amd64.tar" && strings.HasSuffix(name, ".tar") {
			foundPulledImage = true
			require.Equal(t, os.FileMode(0o644), e.mode)
			require.Equal(t, pulledExporterTar, e.data)
		}
	}
	require.True(t, foundPulledImage, "pulled exporter image tar must be present under images/")

	// 4. README.txt present.
	readmeEntry, ok := entries["README.txt"]
	require.True(t, ok, "README.txt must be present")
	require.Equal(t, os.FileMode(0o644), readmeEntry.mode)
	require.Contains(t, string(readmeEntry.data), "install.sh")

	// 5. SHA256SUMS present, sorted, covers every other file, and every hash matches extracted bytes.
	sumsEntry, ok := entries["SHA256SUMS"]
	require.True(t, ok, "SHA256SUMS must be present")
	require.Equal(t, os.FileMode(0o644), sumsEntry.mode)

	var listedOrder []string
	listed := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(sumsEntry.data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		require.Len(t, parts, 2, "invalid SHA256SUMS line: %q", line)
		listedOrder = append(listedOrder, parts[1])
		listed[parts[1]] = parts[0]
	}
	require.NoError(t, sc.Err())
	require.True(t, sort.StringsAreSorted(listedOrder), "SHA256SUMS entries must be sorted")

	// Every file except SHA256SUMS must be listed and match its actual bytes.
	require.Len(t, listed, len(entries)-1)
	for name, e := range entries {
		// 6. Registry credentials MUST NEVER leak into any file inside the archive.
		require.NotContains(t, string(e.data), regPass, "registry password leaked into %s", name)
		require.NotContains(t, string(e.data), regUser, "registry username leaked into %s", name)

		if name == "SHA256SUMS" {
			continue
		}
		wantHex, present := listed[name]
		require.True(t, present, "file %s missing from SHA256SUMS", name)
		gotSum := sha256.Sum256(e.data)
		require.Equal(t, wantHex, hex.EncodeToString(gotSum[:]), "checksum mismatch for %s", name)
	}
}

func TestBuildDeliveryBundleWithoutImages(t *testing.T) {
	pkg := parseTestPkg(t, testComposeManifest)
	puller := &fakePuller{}

	var buf bytes.Buffer
	summary, err := BuildDeliveryBundle(context.Background(), BundleOptions{
		Package:       pkg,
		Templates:     testComposeTemplates,
		Instance:      "no-img",
		Arch:          "arm64",
		IncludeImages: false,
		Puller:        puller,
	}, &buf)
	require.NoError(t, err)
	require.Empty(t, puller.calls, "Puller must not be called when IncludeImages is false")
	require.Empty(t, summary.Images)

	entries := unpackTarGz(t, buf.Bytes())
	for name := range entries {
		require.False(t, strings.HasPrefix(name, "images/"), "no image tarballs expected when IncludeImages is false")
	}
	require.Contains(t, entries, "docker-compose.yml")
	require.Contains(t, entries, "install.sh")
	require.Contains(t, entries, "SHA256SUMS")
}

// --- In-process mock SSH server for push-only distribution tests ---

type recordedExec struct {
	Cmd   string
	Stdin []byte
}

type mockRemoteFS struct {
	mu               sync.Mutex
	files            map[string][]byte
	modes            map[string]string
	parts            map[string][]byte
	calls            []recordedExec
	uploads          map[string]int
	failAfterUploads int
	finalizedUploads int
}

func newMockRemoteFS() *mockRemoteFS {
	return &mockRemoteFS{
		files:   map[string][]byte{},
		modes:   map[string]string{},
		parts:   map[string][]byte{},
		uploads: map[string]int{},
	}
}

func (m *mockRemoteFS) handle(cmd string, stdin []byte) (string, uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, recordedExec{Cmd: cmd, Stdin: append([]byte(nil), stdin...)})

	switch {
	case strings.Contains(cmd, "cat >"):
		// Extract part path from `cat > '<partPath>' && ...`
		partPath := extractQuotedAfter(cmd, "cat > ")
		m.parts[partPath] = append([]byte(nil), stdin...)
		m.uploads[partPath]++
		h := sha256.Sum256(stdin)
		return hex.EncodeToString(h[:]) + "  " + partPath + "\n", 0

	case strings.Contains(cmd, "sha256sum") && strings.HasPrefix(cmd, "if [ -f "):
		target := extractQuotedAfter(cmd, "if [ -f ")
		if data, ok := m.files[target]; ok {
			h := sha256.Sum256(data)
			return hex.EncodeToString(h[:]) + "  " + target + "\n", 0
		}
		return "", 0

	case strings.HasPrefix(cmd, "chmod ") && strings.Contains(cmd, "mv -f "):
		// `chmod 0755 '<part>' && mv -f '<part>' '<dest>'`
		fields := strings.Fields(cmd)
		mode := ""
		if len(fields) >= 2 {
			mode = fields[1]
		}
		mvIdx := strings.Index(cmd, "mv -f ")
		if mvIdx >= 0 {
			rest := cmd[mvIdx+len("mv -f "):]
			partPath, after := consumeSingleQuoted(rest)
			destPath, _ := consumeSingleQuoted(strings.TrimSpace(after))
			if data, ok := m.parts[partPath]; ok {
				m.files[destPath] = data
				m.modes[destPath] = mode
				delete(m.parts, partPath)
				m.finalizedUploads++
				if m.failAfterUploads > 0 && m.finalizedUploads >= m.failAfterUploads {
					return "simulated transfer interrupt", 1
				}
			}
		}
		return "", 0

	case strings.HasPrefix(cmd, "rm -f "):
		p := extractQuotedAfter(cmd, "rm -f ")
		delete(m.parts, p)
		delete(m.files, p)
		return "", 0

	case strings.Contains(cmd, "rm -rf ") && strings.Contains(cmd, " mv "):
		rmPath := extractQuotedAfter(cmd, "rm -rf ")
		mvIdx := strings.Index(cmd, " mv ")
		rest := strings.TrimSpace(cmd[mvIdx+len(" mv "):])
		src, after := consumeSingleQuoted(rest)
		dst, _ := consumeSingleQuoted(strings.TrimSpace(after))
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
		return "", 0

	case strings.Contains(cmd, "cp -p "):
		src := extractQuotedAfter(cmd, "cp -p ")
		rest := cmd[strings.Index(cmd, "cp -p ")+len("cp -p "):]
		_, after := consumeSingleQuoted(strings.TrimSpace(rest))
		dst, _ := consumeSingleQuoted(strings.TrimSpace(after))
		if data, ok := m.files[src]; ok {
			m.files[dst] = append([]byte(nil), data...)
		}
		return "", 0

	case strings.HasPrefix(cmd, "mkdir -p "):
		return "", 0

	case strings.Contains(cmd, "sha256sum") && strings.Contains(cmd, "if [ -f "):
		target := extractQuotedAfter(cmd, "if [ -f ")
		if data, ok := m.files[target]; ok {
			h := sha256.Sum256(data)
			return hex.EncodeToString(h[:]) + "  " + target + "\n", 0
		}
		return "", 0

	default:
		return "", 0
	}
}

func extractQuotedAfter(s, marker string) string {
	idx := strings.Index(s, marker)
	if idx < 0 {
		return ""
	}
	q, _ := consumeSingleQuoted(strings.TrimSpace(s[idx+len(marker):]))
	return q
}

func consumeSingleQuoted(s string) (string, string) {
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

func startMockSSH(t *testing.T, user, pass string, fs *mockRemoteFS) (host string, port int) {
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

	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	p, err := strconv.Atoi(pStr)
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

	return h, p
}

func TestPushBundleToHostNeverExecutesInstallScript(t *testing.T) {
	const (
		remoteDir = "/opt/deliver/cache-prod"
		regPass   = "TopSecretPullPass!42"
	)

	pkg := parseTestPkg(t, testComposeManifest)
	offlineRedisTar := []byte("large-cached-redis-image-tarball-content")
	offlineRedisSum := sha256.Sum256(offlineRedisTar)
	offlineRedisHex := hex.EncodeToString(offlineRedisSum[:])
	pulledExporterTar := []byte("freshly-pulled-exporter-image-tarball")

	puller := &fakePuller{
		payload: map[string][]byte{
			"registry.example.com/team/exporter:0.58.0": pulledExporterTar,
		},
	}

	lock := &pkgformat.Lock{
		Artifacts: map[string]pkgformat.LockEntry{
			"images/redis-7.2.5-amd64.tar": {
				SHA256: offlineRedisHex,
				Size:   int64(len(offlineRedisTar)),
				Arch:   "amd64",
			},
		},
	}

	// Pre-seed the published candidate with the matching offline redis image
	// tarball so hash-skip triggers without touching the live instance dir.
	fs := newMockRemoteFS()
	candidateDir := remoteDir + "/.opsx/candidates/redis-app-7.2.5-1"
	fs.files[candidateDir+"/images/redis-7.2.5-amd64.tar"] = offlineRedisTar

	host, port := startMockSSH(t, "root", "sshpass", fs)
	client, _, err := sshdeploy.Dial(context.Background(), sshdeploy.ConnParams{
		Host:     host,
		Port:     port,
		User:     "root",
		AuthType: "password",
		Password: "sshpass",
	})
	require.NoError(t, err)
	defer client.Close()

	opts := BundleOptions{
		Package:       pkg,
		Lock:          lock,
		Templates:     testComposeTemplates,
		Instance:      "cache-prod",
		Arch:          "amd64",
		Params:        map[string]any{"port": 6380},
		IncludeImages: true,
		Registries: []deploy.RegistryCredential{
			{
				Server:   "registry.example.com",
				Username: "ci-user",
				Password: regPass,
			},
		},
		Puller: puller,
		ArtifactOpener: func(wantSHA string) (io.ReadCloser, error) {
			if wantSHA == offlineRedisHex {
				return io.NopCloser(bytes.NewReader(offlineRedisTar)), nil
			}
			return nil, os.ErrNotExist
		},
	}

	res, err := PushBundleToHost(context.Background(), client, remoteDir, opts)
	require.NoError(t, err)

	require.Equal(t, remoteDir, res.RemoteDir)
	require.Equal(t, candidateDir, res.CandidateDir)
	require.Equal(t, "cd '/opt/deliver/cache-prod/.opsx/candidates/redis-app-7.2.5-1' && sudo OPSX_INSTANCE_DIR='/opt/deliver/cache-prod' ./install.sh", res.RunCommand)

	// Matching remote image must be skipped without re-uploading.
	require.Contains(t, res.SkippedFiles, "images/redis-7.2.5-amd64.tar")
	require.NotContains(t, res.UploadedFiles, "images/redis-7.2.5-amd64.tar")
	require.Equal(t, 1, res.SkippedImages)

	// All other files must be uploaded.
	for _, mustUpload := range []string{
		"docker-compose.yml",
		"shared/redis.conf",
		"install.sh",
		"upgrade.sh",
		"rollback.sh",
		"status.sh",
		"README.txt",
		"SHA256SUMS",
	} {
		require.Contains(t, res.UploadedFiles, mustUpload)
	}

	// Verify executable modes on uploaded scripts.
	for _, script := range []string{"install.sh", "upgrade.sh", "rollback.sh", "status.sh"} {
		require.Equal(t, "0755", fs.modes[candidateDir+"/"+script], "%s must be uploaded with 0755", script)
	}

	// Verify ZERO commands invoked install.sh, upgrade.sh, rollback.sh, status.sh, or docker.
	// Note: upload commands mention the filename as a path argument to sha256sum/cat/chmod/mv,
	// so assert no command actually executes them or mentions docker.
	fs.mu.Lock()
	calls := append([]recordedExec(nil), fs.calls...)
	fs.mu.Unlock()
	for _, c := range calls {
		require.NotContains(t, c.Cmd, regPass, "registry password must never appear in SSH commands")
		require.NotContains(t, c.Cmd, "docker ", "push-only must NEVER invoke docker on target host: %s", c.Cmd)
		require.NotContains(t, c.Cmd, "./install.sh", "push-only must NEVER execute install.sh: %s", c.Cmd)
		require.NotContains(t, c.Cmd, "./upgrade.sh", "push-only must NEVER execute upgrade.sh: %s", c.Cmd)
		require.NotContains(t, c.Cmd, "./rollback.sh", "push-only must NEVER execute rollback.sh: %s", c.Cmd)
		require.NotContains(t, c.Cmd, "./status.sh", "push-only must NEVER execute status.sh: %s", c.Cmd)
		require.NotContains(t, c.Cmd, "bash ", "push-only must NEVER run bash scripts: %s", c.Cmd)
		require.NotContains(t, c.Cmd, "sh ", "push-only must NEVER run sh scripts: %s", c.Cmd)
		// Skipped image must never have been written via `cat >`.
		if strings.Contains(c.Cmd, "cat >") {
			require.NotContains(t, c.Cmd, "redis-7.2.5-amd64.tar", "skipped image must not be streamed")
		}
	}

	// Verify registry password never appears in any uploaded file on remote host.
	for p, data := range fs.files {
		require.NotContains(t, string(data), regPass, "registry password leaked into remote file %s", p)
	}

	// Second identical push must skip every single file (including both images).
	res2, err := PushBundleToHost(context.Background(), client, remoteDir, opts)
	require.NoError(t, err)
	require.Empty(t, res2.UploadedFiles, "repeated identical push should skip all files")
	require.Equal(t, len(res.UploadedFiles)+len(res.SkippedFiles), len(res2.SkippedFiles))
	require.Equal(t, 2, res2.SkippedImages)
}

func TestPushBundleToHostRejectsUnsafeRemoteDir(t *testing.T) {
	pkg := parseTestPkg(t, testComposeManifest)
	fs := newMockRemoteFS()
	host, port := startMockSSH(t, "root", "sshpass", fs)
	client, _, err := sshdeploy.Dial(context.Background(), sshdeploy.ConnParams{
		Host:     host,
		Port:     port,
		User:     "root",
		AuthType: "password",
		Password: "sshpass",
	})
	require.NoError(t, err)
	defer client.Close()

	for _, bad := range []string{"", "   ", "/opt/../etc", "/opt/foo\nrm -rf /", "/opt/a\x00b"} {
		_, err := PushBundleToHost(context.Background(), client, bad, BundleOptions{
			Package:   pkg,
			Templates: testComposeTemplates,
			Instance:  "demo",
			Arch:      "amd64",
		})
		require.Error(t, err, "remoteDir %q must be rejected", bad)
	}
	require.Empty(t, fs.calls, "invalid remoteDir must not send any SSH command")
}

func snapshotRemotePrefix(fs *mockRemoteFS, prefix string) map[string]string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	out := make(map[string]string)
	for p, data := range fs.files {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			if strings.Contains(p, "/.opsx/incoming/") || strings.Contains(p, "/.opsx/candidates/") {
				continue
			}
			out[p] = string(data)
		}
	}
	return out
}

func TestPushBundleInterruptedUpdate(t *testing.T) {
	const remoteDir = "/opt/deliver/cache-prod"
	pkg := parseTestPkg(t, testComposeManifest)
	fs := newMockRemoteFS()
	fs.files[remoteDir+"/docker-compose.yml"] = []byte("v1-compose-live")
	fs.files[remoteDir+"/install.sh"] = []byte("v1-install-live")
	fs.files[remoteDir+"/shared/redis.conf"] = []byte("v1-redis-conf")
	fs.files[remoteDir+"/.opsx/active.json"] = []byte(`{"instance":"cache-prod","package_id":"redis-app-7.2.5-1","version":"7.2.5","manifest_sha256":"abc","images":{"redis":"sha256:v1redis","exporter":"sha256:v1exp"}}`)
	fs.failAfterUploads = 1

	host, port := startMockSSH(t, "root", "sshpass", fs)
	client, _, err := sshdeploy.Dial(context.Background(), sshdeploy.ConnParams{
		Host:     host,
		Port:     port,
		User:     "root",
		AuthType: "password",
		Password: "sshpass",
	})
	require.NoError(t, err)
	defer client.Close()

	before := snapshotRemotePrefix(fs, remoteDir)
	_, err = PushBundleToHost(context.Background(), client, remoteDir, BundleOptions{
		Package:       pkg,
		Templates:     testComposeTemplates,
		Instance:      "cache-prod",
		Arch:          "amd64",
		Params:        map[string]any{"port": 6380},
		IncludeImages: false,
	})
	require.Error(t, err, "interrupted push must fail")

	after := snapshotRemotePrefix(fs, remoteDir)
	require.Equal(t, before, after, "interrupted transfer must leave the live instance directory unchanged")

	fs.mu.Lock()
	calls := append([]recordedExec(nil), fs.calls...)
	fs.mu.Unlock()
	dockerCalls := 0
	for _, c := range calls {
		if strings.Contains(c.Cmd, "docker") {
			dockerCalls++
		}
		require.NotContains(t, c.Cmd, "./install.sh")
		require.NotContains(t, c.Cmd, "./upgrade.sh")
	}
	require.Equal(t, 0, dockerCalls)
}

type failingPuller struct {
	err error
}

func (f failingPuller) PullToDockerTar(context.Context, string, string, []deploy.RegistryCredential, string) (string, int64, error) {
	return "", 0, f.err
}

func TestBuildDeliveryBundleRedactsRegistryPasswordOnPullError(t *testing.T) {
	const secretPass = "UltraSecretPass#2026"
	pkg := parseTestPkg(t, testComposeManifest)

	var buf bytes.Buffer
	_, err := BuildDeliveryBundle(context.Background(), BundleOptions{
		Package:       pkg,
		Templates:     testComposeTemplates,
		Instance:      "redacted-test",
		Arch:          "amd64",
		IncludeImages: true,
		Registries: []deploy.RegistryCredential{
			{Server: "registry.example.com", Username: "bot", Password: secretPass},
		},
		Puller: failingPuller{
			err: errors.New("401 unauthorized for password=" + secretPass),
		},
	}, &buf)
	require.Error(t, err)
	require.NotContains(t, err.Error(), secretPass, "registry password must be redacted from pull errors")
	require.Contains(t, err.Error(), "***")
}

func TestGeneratedScriptsPassBashSyntaxCheck(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found in PATH")
	}
	if err := exec.Command(bashPath, "-c", "true").Run(); err != nil {
		t.Skipf("bash %q not runnable in this environment: %v", bashPath, err)
	}
	pkg := parseTestPkg(t, testComposeManifest)
	dir := t.TempDir()
	_, err = BuildDeliveryDir(context.Background(), BundleOptions{
		Package:       pkg,
		Templates:     testComposeTemplates,
		Instance:      "syntax-check",
		Arch:          "amd64",
		IncludeImages: false,
	}, dir)
	require.NoError(t, err)

	for _, script := range []string{"install.sh", "upgrade.sh", "rollback.sh", "status.sh"} {
		raw, err := os.ReadFile(filepath.Join(dir, script))
		require.NoError(t, err)
		cmd := exec.Command(bashPath, "-n", "-s")
		cmd.Stdin = bytes.NewReader(raw)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "bash -n failed for %s: %s", script, string(out))
	}
}

const offlineLifecycleManifest = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: Package
metadata: { name: redis-app, version: %s, revision: 1 }
platforms: [linux/amd64, linux/arm64]
scope: instance
params:
  type: object
  properties:
    port:  { type: integer, default: 6379 }
    label: { type: string, default: cache }
runtimes:
  compose:
    images:
      - ref: registry.example.com/team/redis:%s
        artifact: images/redis-%s-{{ .Arch }}.tar
      - ref: registry.example.com/team/exporter:0.58.0
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
      - template: templates/redis.conf.tmpl
        dest: shared/redis.conf
health:
  readiness: { http: { url: "http://127.0.0.1:%d/health" }, period: 1s, failures: 1 }
upgrade:
  rollback: %s
`

type activeReleaseRecord struct {
	Instance       string            `json:"instance"`
	PackageID      string            `json:"package_id"`
	Version        string            `json:"version"`
	ManifestSHA256 string            `json:"manifest_sha256"`
	Images         map[string]string `json:"images"`
}

type fakeDockerLog struct {
	PullCalls int
	LoadCalls int
	UpCalls   int
	Loads     []string
}

func TestGeneratedScriptsOfflineLifecycle(t *testing.T) {
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found in PATH")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	healthPort := ln.Addr().(*net.TCPAddr).Port
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	stubDir := t.TempDir()
	logPath := filepath.Join(stubDir, "docker.log")
	writeFakeDocker(t, stubDir)

	instance := "cache-offline"
	arch := "arm64"
	v1Dir := t.TempDir()
	buildOfflineBundle(t, v1Dir, "1.0.0", "switch", healthPort, instance, arch)

	run := func(dir, script string, extraEnv ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(bashPath, filepath.Join(dir, script))
		cmd.Dir = dir
		env := append(os.Environ(),
			"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"FAKE_DOCKER_LOG="+logPath,
			"OPSX_INSTANCE_DIR="+v1Dir,
		)
		for _, kv := range extraEnv {
			key, _, _ := strings.Cut(kv, "=")
			filtered := env[:0]
			for _, existing := range env {
				existKey, _, _ := strings.Cut(existing, "=")
				if existKey == key {
					continue
				}
				filtered = append(filtered, existing)
			}
			env = append(filtered, kv)
		}
		cmd.Env = env
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	assertRejected := func(name, dir string, extraEnv ...string) {
		t.Helper()
		resetFakeDockerLog(t, logPath)
		out, runErr := run(dir, "install.sh", extraEnv...)
		require.Error(t, runErr, "%s must fail before switch: %s", name, out)
		got := readFakeDockerLog(t, logPath)
		require.Equal(t, 0, got.LoadCalls, "%s must not load images: %s", name, out)
		require.Equal(t, 0, got.UpCalls, "%s must not start compose: %s", name, out)
		require.Equal(t, 0, got.PullCalls, "%s must not pull images: %s", name, out)
	}

	t.Run("rejects bad packages before load", func(t *testing.T) {
		badDir := copyBundleDir(t, v1Dir)
		require.NoError(t, os.WriteFile(filepath.Join(badDir, "docker-compose.yml"), []byte("tampered: true\n"), 0o600))
		assertRejected("bad package", badDir)

		missingDir := copyBundleDir(t, v1Dir)
		require.NoError(t, os.Remove(filepath.Join(missingDir, "shared", "redis.conf")))
		assertRejected("missing file", missingDir)

		extraDir := copyBundleDir(t, v1Dir)
		require.NoError(t, os.WriteFile(filepath.Join(extraDir, "images", "extra.tar"), []byte("extra-image"), 0o644))
		assertRejected("extra tar", extraDir)

		archDir := copyBundleDir(t, v1Dir)
		fakeUname := filepath.Join(archDir, "uname")
		require.NoError(t, os.WriteFile(fakeUname, []byte("#!/bin/sh\necho x86_64\n"), 0o755))
		assertRejected("wrong architecture", archDir, "PATH="+archDir+string(os.PathListSeparator)+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	})

	resetFakeDockerLog(t, logPath)
	out, err := run(v1Dir, "install.sh")
	require.NoError(t, err, "v1 install failed: %s", out)
	out, err = run(v1Dir, "install.sh")
	require.NoError(t, err, "v1 reinstall failed: %s", out)

	got := readFakeDockerLog(t, logPath)
	require.Equal(t, 0, got.PullCalls, "offline install must not pull images")
	require.Greater(t, got.LoadCalls, 0, "offline install must load listed images")
	require.Greater(t, got.UpCalls, 0, "offline install must start compose")
	for _, loaded := range got.Loads {
		require.NotContains(t, loaded, "extra.tar")
	}

	activePath := filepath.Join(v1Dir, ".opsx", "active.json")
	_, err = os.Stat(filepath.Join(v1Dir, "releases"))
	require.NoError(t, err, "candidate and previous releases must live in separate directories")
	active := readActiveRelease(t, activePath)
	require.Equal(t, instance, active.Instance)
	require.Equal(t, "1.0.0", active.Version)
	require.Equal(t, "redis-app-1.0.0-1", active.PackageID)
	require.NotEmpty(t, active.ManifestSHA256)
	require.Contains(t, active.Images, "redis")
	require.Contains(t, active.Images, "exporter")
	_, err = os.Stat(filepath.Join(v1Dir, "releases", "1.0.0-1", "SHA256SUMS"))
	require.NoError(t, err, "verified v1 release must be stored outside the live candidate extract")

	v1Compose, err := os.ReadFile(filepath.Join(v1Dir, "releases", "1.0.0-1", "docker-compose.yml"))
	require.NoError(t, err)
	v1Conf, err := os.ReadFile(filepath.Join(v1Dir, "shared", "redis.conf"))
	require.NoError(t, err)
	v1Sums, err := os.ReadFile(filepath.Join(v1Dir, "releases", "1.0.0-1", "SHA256SUMS"))
	require.NoError(t, err)
	v1Manifest := sha256Hex(v1Sums)
	require.Equal(t, v1Manifest, active.ManifestSHA256)
	v1Images := copyStringMap(active.Images)

	require.NoError(t, os.MkdirAll(filepath.Join(v1Dir, "shared", "data"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(v1Dir, "shared", "data", "volume-marker"), []byte("keep-me"), 0o644))

	failPort := healthPort + 1
	if failPort == healthPort {
		failPort++
	}
	failDir := t.TempDir()
	buildOfflineBundle(t, failDir, "2.0.0", "switch", failPort, instance, arch)
	resetFakeDockerLog(t, logPath)
	out, err = run(failDir, "upgrade.sh")
	require.Error(t, err, "v2 health failure must fail the upgrade: %s", out)
	require.Equal(t, 0, readFakeDockerLog(t, logPath).PullCalls)
	active = readActiveRelease(t, activePath)
	require.Equal(t, "1.0.0", active.Version, "failed v2 must leave active.version at v1")
	require.Equal(t, v1Manifest, active.ManifestSHA256)
	require.Equal(t, v1Images, active.Images)

	v2Dir := t.TempDir()
	buildOfflineBundle(t, v2Dir, "2.0.0", "switch", healthPort, instance, arch)
	resetFakeDockerLog(t, logPath)
	out, err = run(v2Dir, "upgrade.sh")
	require.NoError(t, err, "v2 upgrade failed: %s", out)
	require.Equal(t, 0, readFakeDockerLog(t, logPath).PullCalls)
	active = readActiveRelease(t, activePath)
	require.Equal(t, "2.0.0", active.Version)
	_, err = os.Stat(filepath.Join(v1Dir, "releases", "1.0.0-1", "SHA256SUMS"))
	require.NoError(t, err, "previous healthy release must remain after upgrade")
	_, err = os.Stat(filepath.Join(v1Dir, "releases", "2.0.0-1", "SHA256SUMS"))
	require.NoError(t, err, "candidate release must be stored separately")

	resetFakeDockerLog(t, logPath)
	out, err = run(v1Dir, "rollback.sh")
	require.NoError(t, err, "rollback failed: %s", out)
	require.Equal(t, 0, readFakeDockerLog(t, logPath).PullCalls)

	gotCompose, err := os.ReadFile(filepath.Join(v1Dir, "releases", "1.0.0-1", "docker-compose.yml"))
	require.NoError(t, err)
	require.Equal(t, v1Compose, gotCompose, "rollback must keep original v1 compose")
	gotConf, err := os.ReadFile(filepath.Join(v1Dir, "shared", "redis.conf"))
	require.NoError(t, err)
	require.Equal(t, v1Conf, gotConf, "rollback must restore v1 managed config")
	gotSums, err := os.ReadFile(filepath.Join(v1Dir, "releases", "1.0.0-1", "SHA256SUMS"))
	require.NoError(t, err)
	require.Equal(t, v1Sums, gotSums, "rollback must keep the original v1 manifest")
	gotMarker, err := os.ReadFile(filepath.Join(v1Dir, "shared", "data", "volume-marker"))
	require.NoError(t, err)
	require.Equal(t, []byte("keep-me"), gotMarker, "rollback must not rewrite volume data")

	active = readActiveRelease(t, activePath)
	require.Equal(t, "1.0.0", active.Version)
	require.Equal(t, v1Manifest, active.ManifestSHA256)
	require.Equal(t, v1Images, active.Images)

	liveSums, err := os.ReadFile(filepath.Join(v1Dir, "releases", "1.0.0-1", "SHA256SUMS"))
	require.NoError(t, err)
	require.Equal(t, v1Manifest, sha256Hex(liveSums), "rollback must not recompute the manifest from live files")
}

func buildOfflineBundle(t *testing.T, dir, version, rollback string, healthPort int, instance, arch string) {
	t.Helper()
	manifest := fmtOfflineManifest(version, rollback, healthPort)
	pkg := parseTestPkg(t, manifest)
	templates := map[string]string{
		"templates/docker-compose.yml.tmpl": `services:
  redis:
    image: registry.example.com/team/redis:{{ .Version }}
    volumes:
      - {{ .Instance.Shared }}/redis.conf:/etc/redis/redis.conf:ro
      - {{ .Instance.Shared }}/data:/data
    ports:
      - "{{ .Params.port }}:6379"
  exporter:
    image: registry.example.com/team/exporter:0.58.0
`,
		"templates/redis.conf.tmpl": "port {{ .Params.port }}\nlabel {{ .Params.label }}\nversion " + version + "\n",
	}
	puller := &fakePuller{
		payload: map[string][]byte{
			"registry.example.com/team/redis:" + version: []byte("offline-redis-" + version),
			"registry.example.com/team/exporter:0.58.0":  []byte("offline-exporter"),
		},
	}
	_, err := BuildDeliveryDir(context.Background(), BundleOptions{
		Package:       pkg,
		Templates:     templates,
		Instance:      instance,
		Arch:          arch,
		Params:        map[string]any{"port": 6380, "label": "offline"},
		IncludeImages: true,
		Puller:        puller,
	}, dir)
	require.NoError(t, err)
}

func fmtOfflineManifest(version, rollback string, healthPort int) string {
	return fmt.Sprintf(offlineLifecycleManifest, version, version, version, healthPort, rollback)
}

func writeFakeDocker(t *testing.T, stubDir string) {
	t.Helper()
	script := `#!/usr/bin/env bash
set -euo pipefail
log="${FAKE_DOCKER_LOG:?}"
cmd="${1:-}"
shift || true
record() { printf '%s\n' "$*" >> "${log}"; }
case "${cmd}" in
  info) exit 0 ;;
  pull) record "pull $*"; exit 0 ;;
  load)
    record "load $*"
    if [ "${FAKE_DOCKER_FAIL_LOAD:-0}" = "1" ]; then
      echo "fake docker: load failed" >&2
      exit 1
    fi
    if [ "${FAKE_DOCKER_FAIL_LOAD_ONCE:-0}" = "1" ]; then
      once="${log}.loadfail"
      if [ ! -f "${once}" ]; then
        : > "${once}"
        echo "fake docker: load failed" >&2
        exit 1
      fi
    fi
    exit 0
    ;;
  image)
    if [ "${1:-}" = "inspect" ]; then
      shift
      ref=""
      while [ "$#" -gt 0 ]; do
        case "$1" in
          -f|--format) shift 2 || true ;;
          *) ref="$1"; shift ;;
        esac
      done
      printf 'sha256:img-%s\n' "${ref}"
      exit 0
    fi
    ;;
  inspect)
    ref=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -f|--format) shift 2 || true ;;
        *) ref="$1"; shift ;;
      esac
    done
    printf 'sha256:img-%s\n' "${ref}"
    exit 0
    ;;
  compose)
    if [ "${1:-}" = "version" ]; then
      echo "Docker Compose version v2.0.0"
      exit 0
    fi
    sub=""
    args=("$@")
    i=0
    while [ "$i" -lt "${#args[@]}" ]; do
      case "${args[$i]}" in
        -p|-f|--project-directory|--project-name) i=$((i+2)); continue ;;
        --pull) i=$((i+2)); continue ;;
        -d|--remove-orphans|--no-color) i=$((i+1)); continue ;;
        *) sub="${args[$i]}"; break ;;
      esac
    done
    case "${sub}" in
      pull) record "pull compose $*"; exit 0 ;;
      up)
        record "up $*"
        if [ "${FAKE_DOCKER_FAIL_UP:-0}" = "1" ]; then
          echo "fake docker: up failed" >&2
          exit 1
        fi
        if [ "${FAKE_DOCKER_FAIL_UP_ONCE:-0}" = "1" ]; then
          once="${log}.upfail"
          if [ ! -f "${once}" ]; then
            : > "${once}"
            echo "fake docker: up failed" >&2
            exit 1
          fi
        fi
        exit 0
        ;;
      ps) exit 0 ;;
      images) exit 0 ;;
      logs) exit 0 ;;
      *) exit 0 ;;
    esac
    ;;
esac
echo "fake docker: unsupported command ${cmd} $*" >&2
exit 1
`
	require.NoError(t, os.WriteFile(filepath.Join(stubDir, "docker"), []byte(script), 0o755))
}

func resetFakeDockerLog(t *testing.T, logPath string) {
	t.Helper()
	require.NoError(t, os.WriteFile(logPath, nil, 0o644))
	_ = os.Remove(logPath + ".loadfail")
	_ = os.Remove(logPath + ".upfail")
}

func readFakeDockerLog(t *testing.T, logPath string) fakeDockerLog {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return fakeDockerLog{}
	}
	require.NoError(t, err)
	var got fakeDockerLog
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "pull"):
			got.PullCalls++
		case strings.HasPrefix(line, "load"):
			got.LoadCalls++
			got.Loads = append(got.Loads, line)
		case strings.HasPrefix(line, "up"):
			got.UpCalls++
		}
	}
	return got
}

func readActiveRelease(t *testing.T, path string) activeReleaseRecord {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err, "active release record %s must exist", path)
	var rec activeReleaseRecord
	require.NoError(t, json.Unmarshal(raw, &rec))
	return rec
}

func copyBundleDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(src, path)
		if relErr != nil {
			return relErr
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		return os.WriteFile(target, data, info.Mode())
	})
	require.NoError(t, err)
	return dst
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func copyStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

type offlineScriptEnv struct {
	bashPath   string
	stubDir    string
	logPath    string
	healthPort int
	instance   string
	arch       string
}

func startOfflineScriptEnv(t *testing.T) offlineScriptEnv {
	t.Helper()
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found in PATH")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	healthPort := ln.Addr().(*net.TCPAddr).Port
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	stubDir := t.TempDir()
	writeFakeDocker(t, stubDir)
	return offlineScriptEnv{
		bashPath:   bashPath,
		stubDir:    stubDir,
		logPath:    filepath.Join(stubDir, "docker.log"),
		healthPort: healthPort,
		instance:   "cache-offline",
		arch:       "arm64",
	}
}

func (e offlineScriptEnv) run(t *testing.T, dir, script, instanceDir string, extraEnv ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(e.bashPath, filepath.Join(dir, script))
	cmd.Dir = dir
	env := append(os.Environ(),
		"PATH="+e.stubDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_DOCKER_LOG="+e.logPath,
	)
	if instanceDir != "" {
		env = append(env, "OPSX_INSTANCE_DIR="+instanceDir)
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	out, runErr := cmd.CombinedOutput()
	return string(out), runErr
}

func overlayBundleFiles(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, relErr := filepath.Rel(src, path)
		if relErr != nil {
			return relErr
		}
		if rel == "." {
			return nil
		}
		switch rel {
		case ".opsx", "releases":
			if d.IsDir() {
				return filepath.SkipDir
			}
		}
		if strings.HasPrefix(rel, ".opsx"+string(os.PathSeparator)) ||
			strings.HasPrefix(rel, "releases"+string(os.PathSeparator)) ||
			rel == filepath.Join("shared", "data") ||
			strings.HasPrefix(rel, filepath.Join("shared", "data")+string(os.PathSeparator)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		return os.WriteFile(target, data, info.Mode())
	})
	require.NoError(t, err)
}

func installAndUpgradeV2(t *testing.T, env offlineScriptEnv, instanceDir string) {
	t.Helper()
	buildOfflineBundle(t, instanceDir, "1.0.0", "switch", env.healthPort, env.instance, env.arch)
	out, err := env.run(t, instanceDir, "install.sh", instanceDir)
	require.NoError(t, err, "v1 install failed: %s", out)

	v2Dir := t.TempDir()
	buildOfflineBundle(t, v2Dir, "2.0.0", "switch", env.healthPort, env.instance, env.arch)
	out, err = env.run(t, v2Dir, "upgrade.sh", instanceDir)
	require.NoError(t, err, "v2 upgrade failed: %s", out)
}

func TestGeneratedScriptsRestoreFailClosed(t *testing.T) {
	env := startOfflineScriptEnv(t)

	t.Run("checksum failure", func(t *testing.T) {
		instanceDir := t.TempDir()
		installAndUpgradeV2(t, env, instanceDir)
		activePath := filepath.Join(instanceDir, ".opsx", "active.json")
		before := readActiveRelease(t, activePath)
		require.Equal(t, "2.0.0", before.Version)

		require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "releases", "1.0.0-1", "docker-compose.yml"), []byte("tampered: true\n"), 0o600))
		resetFakeDockerLog(t, env.logPath)
		out, err := env.run(t, instanceDir, "rollback.sh", instanceDir)
		require.Error(t, err, "corrupt previous manifest must fail restore: %s", out)
		require.NotContains(t, out, "Rollback complete")
		after := readActiveRelease(t, activePath)
		require.Equal(t, "2.0.0", after.Version, "failed restore must not rewrite active.json")
		require.Equal(t, before.ManifestSHA256, after.ManifestSHA256)
		require.Equal(t, 0, readFakeDockerLog(t, env.logPath).LoadCalls, "checksum failure must not load previous images: %s", out)
	})

	t.Run("docker load failure", func(t *testing.T) {
		instanceDir := t.TempDir()
		installAndUpgradeV2(t, env, instanceDir)
		activePath := filepath.Join(instanceDir, ".opsx", "active.json")
		before := readActiveRelease(t, activePath)

		resetFakeDockerLog(t, env.logPath)
		out, err := env.run(t, instanceDir, "rollback.sh", instanceDir, "FAKE_DOCKER_FAIL_LOAD=1")
		require.Error(t, err, "docker load failure must fail restore: %s", out)
		require.NotContains(t, out, "Rollback complete")
		after := readActiveRelease(t, activePath)
		require.Equal(t, "2.0.0", after.Version, "failed docker load must not rewrite active.json")
		require.Equal(t, before.ManifestSHA256, after.ManifestSHA256)
		require.Greater(t, readFakeDockerLog(t, env.logPath).LoadCalls, 0)
		require.Equal(t, 0, readFakeDockerLog(t, env.logPath).UpCalls, "failed docker load must not start compose: %s", out)
	})

	t.Run("compose start failure", func(t *testing.T) {
		instanceDir := t.TempDir()
		installAndUpgradeV2(t, env, instanceDir)
		activePath := filepath.Join(instanceDir, ".opsx", "active.json")
		before := readActiveRelease(t, activePath)

		resetFakeDockerLog(t, env.logPath)
		out, err := env.run(t, instanceDir, "rollback.sh", instanceDir, "FAKE_DOCKER_FAIL_UP=1")
		require.Error(t, err, "compose start failure must fail restore: %s", out)
		require.NotContains(t, out, "Rollback complete")
		after := readActiveRelease(t, activePath)
		require.Equal(t, "2.0.0", after.Version, "failed compose start must not rewrite active.json")
		require.Equal(t, before.ManifestSHA256, after.ManifestSHA256)
		require.Greater(t, readFakeDockerLog(t, env.logPath).UpCalls, 0)
	})
}

func TestGeneratedScriptsUpgradeInPlaceAndCleanCandidate(t *testing.T) {
	env := startOfflineScriptEnv(t)

	t.Run("in-place overlay upgrade", func(t *testing.T) {
		instanceDir := t.TempDir()
		buildOfflineBundle(t, instanceDir, "1.0.0", "switch", env.healthPort, env.instance, env.arch)
		out, err := env.run(t, instanceDir, "install.sh", "")
		require.NoError(t, err, "v1 install failed: %s", out)

		v1Tar := filepath.Join(instanceDir, "images", "redis-1.0.0-arm64.tar")
		_, err = os.Stat(v1Tar)
		require.NoError(t, err, "v1 leftover tar must exist before overlay")

		v2Dir := t.TempDir()
		buildOfflineBundle(t, v2Dir, "2.0.0", "switch", env.healthPort, env.instance, env.arch)
		overlayBundleFiles(t, v2Dir, instanceDir)
		_, err = os.Stat(v1Tar)
		require.NoError(t, err, "overlay must leave the previous image tar in place")
		_, err = os.Stat(filepath.Join(instanceDir, "images", "redis-2.0.0-arm64.tar"))
		require.NoError(t, err)

		resetFakeDockerLog(t, env.logPath)
		out, err = env.run(t, instanceDir, "upgrade.sh", "")
		require.NoError(t, err, "in-place overlay upgrade must succeed without leftover-tar false positive: %s", out)
		require.Equal(t, 0, readFakeDockerLog(t, env.logPath).PullCalls)
		active := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
		require.Equal(t, "2.0.0", active.Version)
		_, err = os.Stat(filepath.Join(instanceDir, "releases", "1.0.0-1", "SHA256SUMS"))
		require.NoError(t, err, "previous healthy release must remain after in-place upgrade")

		v3Dir := t.TempDir()
		buildOfflineBundle(t, v3Dir, "3.0.0", "switch", env.healthPort, env.instance, env.arch)
		overlayBundleFiles(t, v3Dir, instanceDir)
		resetFakeDockerLog(t, env.logPath)
		out, err = env.run(t, instanceDir, "upgrade.sh", "")
		require.NoError(t, err, "second in-place overlay upgrade must ignore older leftover tars: %s", out)
		require.Equal(t, 0, readFakeDockerLog(t, env.logPath).PullCalls)
		active = readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
		require.Equal(t, "3.0.0", active.Version)
	})

	t.Run("clean candidate upgrade", func(t *testing.T) {
		instanceDir := t.TempDir()
		buildOfflineBundle(t, instanceDir, "1.0.0", "switch", env.healthPort, env.instance, env.arch)
		out, err := env.run(t, instanceDir, "install.sh", instanceDir)
		require.NoError(t, err, "v1 install failed: %s", out)

		v2Dir := t.TempDir()
		buildOfflineBundle(t, v2Dir, "2.0.0", "switch", env.healthPort, env.instance, env.arch)
		readme, err := os.ReadFile(filepath.Join(v2Dir, "README.txt"))
		require.NoError(t, err)
		require.Contains(t, string(readme), "OPSX_INSTANCE_DIR")
		require.Contains(t, strings.ToLower(string(readme)), "instance")

		resetFakeDockerLog(t, env.logPath)
		out, err = env.run(t, v2Dir, "upgrade.sh", instanceDir)
		require.NoError(t, err, "clean-candidate upgrade must succeed: %s", out)
		require.Equal(t, 0, readFakeDockerLog(t, env.logPath).PullCalls)
		active := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
		require.Equal(t, "2.0.0", active.Version)
	})
}

func TestGeneratedScriptsSameReleaseUpgradeKeepsHealthy(t *testing.T) {
	env := startOfflineScriptEnv(t)
	instanceDir := t.TempDir()
	buildOfflineBundle(t, instanceDir, "1.0.0", "switch", env.healthPort, env.instance, env.arch)
	out, err := env.run(t, instanceDir, "install.sh", instanceDir)
	require.NoError(t, err, "v1 install failed: %s", out)

	releaseDir := filepath.Join(instanceDir, "releases", "1.0.0-1")
	marker := filepath.Join(releaseDir, "healthy-marker")
	require.NoError(t, os.WriteFile(marker, []byte("keep-healthy"), 0o644))
	beforeSums, err := os.ReadFile(filepath.Join(releaseDir, "SHA256SUMS"))
	require.NoError(t, err)
	beforeActive := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))

	out, err = env.run(t, instanceDir, "upgrade.sh", instanceDir)
	require.Error(t, err, "re-running upgrade for the active release id must not replace the healthy release: %s", out)
	gotMarker, markerErr := os.ReadFile(marker)
	require.NoError(t, markerErr, "healthy release directory must not be deleted before readiness: %s", out)
	require.Equal(t, []byte("keep-healthy"), gotMarker)
	gotSums, err := os.ReadFile(filepath.Join(releaseDir, "SHA256SUMS"))
	require.NoError(t, err)
	require.Equal(t, beforeSums, gotSums)
	afterActive := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
	require.Equal(t, beforeActive.Version, afterActive.Version)
	require.Equal(t, beforeActive.ManifestSHA256, afterActive.ManifestSHA256)
}

func TestGeneratedScriptsDeclaredRollbackBoundaryStillRestores(t *testing.T) {
	env := startOfflineScriptEnv(t)
	instanceDir := t.TempDir()
	buildOfflineBundle(t, instanceDir, "1.0.0", "switch", env.healthPort, env.instance, env.arch)
	out, err := env.run(t, instanceDir, "install.sh", instanceDir)
	require.NoError(t, err, "v1 install failed: %s", out)
	v1Conf, err := os.ReadFile(filepath.Join(instanceDir, "shared", "redis.conf"))
	require.NoError(t, err)

	failPort := env.healthPort + 1
	failDir := t.TempDir()
	buildOfflineBundleWithJobs(t, failDir, "2.0.0", "switch", failPort, env.instance, env.arch)
	upgradeText, err := os.ReadFile(filepath.Join(failDir, "upgrade.sh"))
	require.NoError(t, err)
	require.Contains(t, string(upgradeText), "ROLLBACK_BOUNDARY=0", "declaring rollback_boundary must not bake the boundary in before the job runs")

	out, err = env.run(t, failDir, "upgrade.sh", instanceDir)
	require.Error(t, err, "failed health check must fail the upgrade: %s", out)
	require.Contains(t, out, "restoring previous healthy release")
	active := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
	require.Equal(t, "1.0.0", active.Version)
	gotConf, err := os.ReadFile(filepath.Join(instanceDir, "shared", "redis.conf"))
	require.NoError(t, err)
	require.Equal(t, v1Conf, gotConf, "switch upgrade must restore v1 config when the declared boundary job never ran")
}

func TestGeneratedScriptsUpgradeActivationFailureRestores(t *testing.T) {
	env := startOfflineScriptEnv(t)

	assertSwitchRestored := func(t *testing.T, instanceDir, v1Conf, out string) {
		t.Helper()
		require.Contains(t, out, "restoring previous healthy release")
		require.Contains(t, out, "Readiness check passed")
		active := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
		require.Equal(t, "1.0.0", active.Version, "failed activation must leave active.version at v1")
		gotConf, err := os.ReadFile(filepath.Join(instanceDir, "shared", "redis.conf"))
		require.NoError(t, err)
		require.Equal(t, []byte(v1Conf), gotConf, "switch activation failure must restore v1 managed config")
		_, err = os.Stat(filepath.Join(instanceDir, "releases", "1.0.0-1", "SHA256SUMS"))
		require.NoError(t, err, "previous healthy release must remain after activation failure")
	}

	installV1 := func(t *testing.T, instanceDir string) string {
		t.Helper()
		buildOfflineBundle(t, instanceDir, "1.0.0", "switch", env.healthPort, env.instance, env.arch)
		out, err := env.run(t, instanceDir, "install.sh", instanceDir)
		require.NoError(t, err, "v1 install failed: %s", out)
		v1Conf, err := os.ReadFile(filepath.Join(instanceDir, "shared", "redis.conf"))
		require.NoError(t, err)
		return string(v1Conf)
	}

	t.Run("docker load failure restores switch", func(t *testing.T) {
		instanceDir := t.TempDir()
		v1Conf := installV1(t, instanceDir)
		v2Dir := t.TempDir()
		buildOfflineBundle(t, v2Dir, "2.0.0", "switch", env.healthPort, env.instance, env.arch)
		resetFakeDockerLog(t, env.logPath)
		out, err := env.run(t, v2Dir, "upgrade.sh", instanceDir, "FAKE_DOCKER_FAIL_LOAD_ONCE=1")
		require.Error(t, err, "candidate docker load failure must fail the upgrade: %s", out)
		require.NotContains(t, out, "Upgrade complete")
		assertSwitchRestored(t, instanceDir, v1Conf, out)
		got := readFakeDockerLog(t, env.logPath)
		require.Greater(t, got.LoadCalls, 1, "restore must load previous images after candidate load failure: %s", out)
		require.Greater(t, got.UpCalls, 0, "restore must start the previous compose after candidate load failure: %s", out)
	})

	t.Run("compose start failure restores switch", func(t *testing.T) {
		instanceDir := t.TempDir()
		v1Conf := installV1(t, instanceDir)
		v2Dir := t.TempDir()
		buildOfflineBundle(t, v2Dir, "2.0.0", "switch", env.healthPort, env.instance, env.arch)
		resetFakeDockerLog(t, env.logPath)
		out, err := env.run(t, v2Dir, "upgrade.sh", instanceDir, "FAKE_DOCKER_FAIL_UP_ONCE=1")
		require.Error(t, err, "candidate compose start failure must fail the upgrade: %s", out)
		require.NotContains(t, out, "Upgrade complete")
		assertSwitchRestored(t, instanceDir, v1Conf, out)
		got := readFakeDockerLog(t, env.logPath)
		require.Greater(t, got.UpCalls, 1, "restore must start previous compose after candidate up failure: %s", out)
	})

	t.Run("restore_required load failure stops without restore", func(t *testing.T) {
		instanceDir := t.TempDir()
		_ = installV1(t, instanceDir)
		v2Dir := t.TempDir()
		buildOfflineBundle(t, v2Dir, "2.0.0", "restore_required", env.healthPort, env.instance, env.arch)
		resetFakeDockerLog(t, env.logPath)
		out, err := env.run(t, v2Dir, "upgrade.sh", instanceDir, "FAKE_DOCKER_FAIL_LOAD_ONCE=1")
		require.Error(t, err, "restore_required activation failure must fail the upgrade: %s", out)
		require.NotContains(t, out, "restoring previous healthy release")
		require.Contains(t, out, "manual restore")
		active := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
		require.Equal(t, "1.0.0", active.Version)
		got := readFakeDockerLog(t, env.logPath)
		require.Equal(t, 1, got.LoadCalls, "restore_required must not reload previous images: %s", out)
		require.Equal(t, 0, got.UpCalls, "restore_required must not start compose after load failure: %s", out)
	})

	t.Run("none up failure stops without restore", func(t *testing.T) {
		instanceDir := t.TempDir()
		_ = installV1(t, instanceDir)
		v2Dir := t.TempDir()
		buildOfflineBundle(t, v2Dir, "2.0.0", "none", env.healthPort, env.instance, env.arch)
		resetFakeDockerLog(t, env.logPath)
		out, err := env.run(t, v2Dir, "upgrade.sh", instanceDir, "FAKE_DOCKER_FAIL_UP_ONCE=1")
		require.Error(t, err, "none activation failure must fail the upgrade: %s", out)
		require.NotContains(t, out, "restoring previous healthy release")
		require.Contains(t, out, "rollback policy is none")
		active := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
		require.Equal(t, "1.0.0", active.Version)
		got := readFakeDockerLog(t, env.logPath)
		require.Equal(t, 1, got.UpCalls, "none must not restart previous compose after up failure: %s", out)
	})
}

func buildOfflineBundleWithJobs(t *testing.T, dir, version, rollback string, healthPort int, instance, arch string) {
	t.Helper()
	manifest := fmtOfflineManifest(version, rollback, healthPort) + `
jobs:
  - name: db-migrate
    when: [upgrade]
    rollback_boundary: true
    run:
      command: ["true"]
`
	pkg := parseTestPkg(t, manifest)
	templates := map[string]string{
		"templates/docker-compose.yml.tmpl": `services:
  redis:
    image: registry.example.com/team/redis:{{ .Version }}
    volumes:
      - {{ .Instance.Shared }}/redis.conf:/etc/redis/redis.conf:ro
      - {{ .Instance.Shared }}/data:/data
    ports:
      - "{{ .Params.port }}:6379"
  exporter:
    image: registry.example.com/team/exporter:0.58.0
`,
		"templates/redis.conf.tmpl": "port {{ .Params.port }}\nlabel {{ .Params.label }}\nversion " + version + "\n",
	}
	puller := &fakePuller{
		payload: map[string][]byte{
			"registry.example.com/team/redis:" + version: []byte("offline-redis-" + version),
			"registry.example.com/team/exporter:0.58.0":  []byte("offline-exporter"),
		},
	}
	_, err := BuildDeliveryDir(context.Background(), BundleOptions{
		Package:       pkg,
		Templates:     templates,
		Instance:      instance,
		Arch:          arch,
		Params:        map[string]any{"port": 6380, "label": "offline"},
		IncludeImages: true,
		Puller:        puller,
	}, dir)
	require.NoError(t, err)
}

func pathWithoutCurl(t *testing.T, extraDirs ...string) string {
	t.Helper()
	bin := t.TempDir()
	seen := map[string]bool{}
	dirs := append(append([]string{}, extraDirs...), filepath.SplitList(os.Getenv("PATH"))...)
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if name == "curl" || seen[name] {
				continue
			}
			src := filepath.Join(dir, name)
			info, statErr := os.Lstat(src)
			if statErr != nil || info.IsDir() {
				continue
			}
			if err := os.Symlink(src, filepath.Join(bin, name)); err == nil {
				seen[name] = true
			}
		}
	}
	_, err := exec.LookPath("curl")
	require.NoError(t, err, "host curl is required to prove the probe fails closed when curl is hidden")
	cmd := exec.Command("bash", "-c", "command -v curl")
	cmd.Env = []string{"PATH=" + bin}
	require.Error(t, cmd.Run(), "PATH without curl must hide curl")
	return bin
}

func TestGeneratedScriptsMissingCurlFailsClosed(t *testing.T) {
	env := startOfflineScriptEnv(t)
	instanceDir := t.TempDir()
	buildOfflineBundle(t, instanceDir, "1.0.0", "switch", env.healthPort, env.instance, env.arch)
	resetFakeDockerLog(t, env.logPath)

	noCurl := pathWithoutCurl(t, env.stubDir)
	out, err := env.run(t, instanceDir, "install.sh", instanceDir, "PATH="+noCurl)
	require.Error(t, err, "missing curl must fail HTTP readiness: %s", out)
	require.Contains(t, out, "curl not available")
	require.NotContains(t, out, "skipping HTTP readiness")
	_, statErr := os.Stat(filepath.Join(instanceDir, ".opsx", "active.json"))
	require.Error(t, statErr, "failed HTTP readiness must not record an active release")
}

func TestGeneratedScriptsRollbackRemovesCandidateOnlyFiles(t *testing.T) {
	env := startOfflineScriptEnv(t)
	instanceDir := t.TempDir()
	installAndUpgradeV2(t, env, instanceDir)
	require.NoError(t, os.MkdirAll(filepath.Join(instanceDir, "shared", "data"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "shared", "data", "volume-marker"), []byte("keep-me"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(instanceDir, "shared", "v2-only.conf"), []byte("candidate\n"), 0o644))

	out, err := env.run(t, instanceDir, "rollback.sh", instanceDir)
	require.NoError(t, err, "rollback failed: %s", out)
	_, statErr := os.Stat(filepath.Join(instanceDir, "shared", "v2-only.conf"))
	require.Error(t, statErr, "rollback must remove candidate-only shared files")
	gotMarker, err := os.ReadFile(filepath.Join(instanceDir, "shared", "data", "volume-marker"))
	require.NoError(t, err)
	require.Equal(t, []byte("keep-me"), gotMarker, "rollback must keep volume data")
	active := readActiveRelease(t, filepath.Join(instanceDir, ".opsx", "active.json"))
	require.Equal(t, "1.0.0", active.Version)
}
