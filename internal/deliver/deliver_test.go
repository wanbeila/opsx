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
	"errors"
	"io"
	"net"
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
	require.Contains(t, upgradeText, ".opsx-backup")
	require.Contains(t, upgradeText, "docker load")
	require.Contains(t, upgradeText, "up -d")

	rollbackText := string(entries["rollback.sh"].data)
	require.Contains(t, rollbackText, ".opsx-backup")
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
	mu      sync.Mutex
	files   map[string][]byte
	modes   map[string]string
	parts   map[string][]byte
	calls   []recordedExec
	uploads map[string]int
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
			}
		}
		return "", 0

	case strings.HasPrefix(cmd, "rm -f "):
		p := extractQuotedAfter(cmd, "rm -f ")
		delete(m.parts, p)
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

	// Pre-seed remote host with the matching offline redis image tarball so hash-skip triggers.
	fs := newMockRemoteFS()
	fs.files[remoteDir+"/images/redis-7.2.5-amd64.tar"] = offlineRedisTar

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
	require.Equal(t, "cd '/opt/deliver/cache-prod' && sudo ./install.sh", res.RunCommand)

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
		require.Equal(t, "0755", fs.modes[remoteDir+"/"+script], "%s must be uploaded with 0755", script)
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

