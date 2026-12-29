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

// Package storebundle implements cross-architecture OCI image export and
// self-contained offline App Store bundle export/import for air-gapped
// private deployments.
package storebundle

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/deploy"
)

// OCIImageRef is a parsed OCI/Docker image reference.
type OCIImageRef struct {
	Original  string
	Host      string
	Repo      string
	Reference string // tag or sha256:... digest
}

// ParseImageRef parses an OCI/Docker image reference into host, repository,
// and tag/digest (following Docker Hub library/ normalization).
func ParseImageRef(ref string) (OCIImageRef, error) {
	orig := strings.TrimSpace(ref)
	if orig == "" {
		return OCIImageRef{}, errors.New("empty image reference")
	}
	if strings.ContainsAny(orig, " \t\r\n") {
		return OCIImageRef{}, fmt.Errorf("invalid image reference %q", orig)
	}
	work := orig
	reference := "latest"
	if at := strings.IndexByte(work, '@'); at >= 0 {
		reference = work[at+1:]
		work = work[:at]
	} else {
		lastSlash := strings.LastIndexByte(work, '/')
		if colon := strings.LastIndexByte(work, ':'); colon > lastSlash {
			reference = work[colon+1:]
			work = work[:colon]
		}
	}
	host := "registry-1.docker.io"
	repo := work
	if slash := strings.IndexByte(work, '/'); slash > 0 {
		first := work[:slash]
		if strings.ContainsAny(first, ".:") || first == "localhost" {
			host = first
			repo = work[slash+1:]
		}
	}
	if host == "docker.io" || host == "index.docker.io" {
		host = "registry-1.docker.io"
	}
	if host == "registry-1.docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	if repo == "" || reference == "" {
		return OCIImageRef{}, fmt.Errorf("invalid image reference %q", orig)
	}
	return OCIImageRef{
		Original:  orig,
		Host:      host,
		Repo:      repo,
		Reference: reference,
	}, nil
}

// OCIPuller downloads platform-specific OCI images from external registries
// (Huawei Cloud SWR, Harbor, Docker Hub) and writes standard `docker load`
// compatible tarballs without requiring a local Docker daemon.
type OCIPuller struct {
	Client *http.Client
	Scheme string // defaults to "https"
}

func (p *OCIPuller) client() *http.Client {
	if p != nil && p.Client != nil {
		return p.Client
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (p *OCIPuller) scheme() string {
	if p != nil && p.Scheme != "" {
		return p.Scheme
	}
	return "https"
}

type ociManifestList struct {
	Manifests []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Platform  struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
			Variant      string `json:"variant"`
		} `json:"platform"`
	} `json:"manifests"`
}

type ociImageManifest struct {
	MediaType string `json:"mediaType"`
	Config    struct {
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	} `json:"config"`
	Layers []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"layers"`
}

// PullToDockerTar fetches imageRef for linux/<targetArch> and writes a
// `docker load`-compatible tarball into destPath, returning its SHA-256 hex
// and byte size.
func (p *OCIPuller) PullToDockerTar(
	ctx context.Context,
	imageRef string,
	targetArch string,
	creds []deploy.RegistryCredential,
	destPath string,
) (shaHex string, size int64, err error) {
	parsed, err := ParseImageRef(imageRef)
	if err != nil {
		return "", 0, err
	}
	if targetArch == "" {
		targetArch = "amd64"
	}
	username, password := matchCredential(imageRef, parsed.Host, creds)

	acceptAll := strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", ")

	manifestURL := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", p.scheme(), parsed.Host, parsed.Repo, parsed.Reference)
	mBody, token, err := p.doRegistryGet(ctx, manifestURL, acceptAll, username, password, "")
	if err != nil {
		return "", 0, fmt.Errorf("拉取镜像 %s 清单失败: %w", imageRef, err)
	}

	// Resolve multi-arch manifest list / OCI index for linux/<targetArch>.
	var idx ociManifestList
	if err := json.Unmarshal(mBody, &idx); err == nil && len(idx.Manifests) > 0 {
		chosenDigest := ""
		for _, m := range idx.Manifests {
			if strings.EqualFold(m.Platform.OS, "linux") && strings.EqualFold(m.Platform.Architecture, targetArch) {
				chosenDigest = m.Digest
				break
			}
		}
		if chosenDigest == "" {
			return "", 0, fmt.Errorf("镜像 %s 不支持平台 linux/%s", imageRef, targetArch)
		}
		subURL := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", p.scheme(), parsed.Host, parsed.Repo, chosenDigest)
		acceptSingle := "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
		mBody, token, err = p.doRegistryGet(ctx, subURL, acceptSingle, username, password, token)
		if err != nil {
			return "", 0, fmt.Errorf("拉取镜像 %s (linux/%s) 子清单失败: %w", imageRef, targetArch, err)
		}
	}

	var manifest ociImageManifest
	if err := json.Unmarshal(mBody, &manifest); err != nil {
		return "", 0, fmt.Errorf("解析镜像 %s 清单失败: %w", imageRef, err)
	}
	if manifest.Config.Digest == "" || len(manifest.Layers) == 0 {
		return "", 0, fmt.Errorf("镜像 %s 清单缺少 config 或 layers", imageRef)
	}

	// Fetch and verify config blob (digest + architecture check).
	cfgURL := fmt.Sprintf("%s://%s/v2/%s/blobs/%s", p.scheme(), parsed.Host, parsed.Repo, manifest.Config.Digest)
	cfgBytes, token, err := p.doRegistryGet(ctx, cfgURL, "*/*", username, password, token)
	if err != nil {
		return "", 0, fmt.Errorf("拉取镜像 %s config 失败: %w", imageRef, err)
	}
	if err := verifyDigest(manifest.Config.Digest, cfgBytes); err != nil {
		return "", 0, fmt.Errorf("镜像 %s config 校验失败: %w", imageRef, err)
	}
	if targetArch != "" {
		var imgCfg struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		}
		if err := json.Unmarshal(cfgBytes, &imgCfg); err == nil {
			if imgCfg.OS != "" && !strings.EqualFold(imgCfg.OS, "linux") {
				return "", 0, fmt.Errorf("镜像 %s 操作系统不匹配: got %s, want linux", imageRef, imgCfg.OS)
			}
			if imgCfg.Architecture != "" && !strings.EqualFold(imgCfg.Architecture, targetArch) {
				return "", 0, fmt.Errorf("镜像 %s 架构不匹配: got %s, want %s", imageRef, imgCfg.Architecture, targetArch)
			}
		}
	}
	cfgHex := trimDigestPrefix(manifest.Config.Digest)
	cfgFilename := cfgHex + ".json"

	outFile, err := os.Create(destPath)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		_ = outFile.Close()
		if err != nil {
			_ = os.Remove(destPath)
		}
	}()

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(outFile, hasher)}
	tw := tar.NewWriter(cw)

	// Use a deterministic tar ModTime so identical OCI layers produce identical
	// tarball SHA-256 hashes across repeated offline exports and SSH pushes.
	now := time.Unix(0, 0).UTC()
	if err = writeTarBytes(tw, cfgFilename, cfgBytes, now); err != nil {
		return "", 0, err
	}

	layerNames := make([]string, 0, len(manifest.Layers))
	writtenLayers := make(map[string]bool, len(manifest.Layers))
	for i, layer := range manifest.Layers {
		layerHex := trimDigestPrefix(layer.Digest)
		layerName := fmt.Sprintf("%s/layer.tar", layerHex)
		layerNames = append(layerNames, layerName)
		if writtenLayers[layerName] {
			continue
		}
		writtenLayers[layerName] = true

		blobURL := fmt.Sprintf("%s://%s/v2/%s/blobs/%s", p.scheme(), parsed.Host, parsed.Repo, layer.Digest)
		resp, nextTok, berr := p.openRegistryStream(ctx, blobURL, "*/*", username, password, token)
		if berr != nil {
			return "", 0, fmt.Errorf("拉取镜像 %s 第 %d 层失败: %w", imageRef, i+1, berr)
		}
		token = nextTok

		blobHasher := sha256.New()
		blobSize := layer.Size
		if resp.ContentLength > 0 {
			blobSize = resp.ContentLength
		}
		if blobSize > 0 {
			hdr := &tar.Header{
				Name:    layerName,
				Mode:    0o644,
				Size:    blobSize,
				ModTime: now,
			}
			if err = tw.WriteHeader(hdr); err != nil {
				resp.Body.Close()
				return "", 0, err
			}
			if _, err = io.Copy(tw, io.TeeReader(resp.Body, blobHasher)); err != nil {
				resp.Body.Close()
				return "", 0, err
			}
			resp.Body.Close()
		} else {
			// Fallback when server omits Content-Length: buffer to temp file.
			tmpBlob, terr := os.CreateTemp("", "opsx-oci-layer-*")
			if terr != nil {
				resp.Body.Close()
				return "", 0, terr
			}
			n, cerr := io.Copy(tmpBlob, io.TeeReader(resp.Body, blobHasher))
			resp.Body.Close()
			if cerr != nil {
				tmpBlob.Close()
				_ = os.Remove(tmpBlob.Name())
				return "", 0, cerr
			}
			_, _ = tmpBlob.Seek(0, io.SeekStart)
			hdr := &tar.Header{Name: layerName, Mode: 0o644, Size: n, ModTime: now}
			if err = tw.WriteHeader(hdr); err != nil {
				tmpBlob.Close()
				_ = os.Remove(tmpBlob.Name())
				return "", 0, err
			}
			_, err = io.Copy(tw, tmpBlob)
			tmpBlob.Close()
			_ = os.Remove(tmpBlob.Name())
			if err != nil {
				return "", 0, err
			}
		}
		if err = verifyDigestHash(layer.Digest, blobHasher.Sum(nil)); err != nil {
			return "", 0, fmt.Errorf("镜像 %s 第 %d 层校验失败: %w", imageRef, i+1, err)
		}
	}

	entry := map[string]any{
		"Config": cfgFilename,
		"Layers": layerNames,
	}
	if repoTag := dockerLoadRepoTag(parsed.Original); repoTag != "" {
		entry["RepoTags"] = []string{repoTag}
	}
	dockerManifest := []map[string]any{entry}
	dmBytes, err := json.Marshal(dockerManifest)
	if err != nil {
		return "", 0, err
	}
	if err = writeTarBytes(tw, "manifest.json", dmBytes, now); err != nil {
		return "", 0, err
	}
	if err = tw.Close(); err != nil {
		return "", 0, err
	}
	if err = outFile.Sync(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), cw.n, nil
}

func (p *OCIPuller) doRegistryGet(ctx context.Context, rawURL, accept, username, password, bearer string) ([]byte, string, error) {
	resp, tok, err := p.openRegistryStream(ctx, rawURL, accept, username, password, bearer)
	if err != nil {
		return nil, tok, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, tok, err
	}
	return data, tok, nil
}

func (p *OCIPuller) openRegistryStream(ctx context.Context, rawURL, accept, username, password, bearer string) (*http.Response, string, error) {
	doOnce := func(tok string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		} else if username != "" || password != "" {
			req.SetBasicAuth(username, password)
		}
		return p.client().Do(req)
	}

	resp, err := doOnce(bearer)
	if err != nil {
		return nil, bearer, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if strings.HasPrefix(strings.ToLower(challenge), "bearer ") {
			tok, terr := p.fetchToken(ctx, challenge, username, password)
			if terr != nil {
				return nil, bearer, terr
			}
			resp2, err2 := doOnce(tok)
			if err2 != nil {
				return nil, tok, err2
			}
			if resp2.StatusCode < 200 || resp2.StatusCode >= 300 {
				msg, _ := io.ReadAll(io.LimitReader(resp2.Body, 4096))
				resp2.Body.Close()
				return nil, tok, fmt.Errorf("HTTP %d: %s", resp2.StatusCode, strings.TrimSpace(string(msg)))
			}
			return resp2, tok, nil
		}
		return nil, bearer, errors.New("HTTP 401 Unauthorized（请检查镜像仓库认证凭证）")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, bearer, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return resp, bearer, nil
}

func (p *OCIPuller) fetchToken(ctx context.Context, challenge, username, password string) (string, error) {
	params := parseOCIAuthChallenge(challenge)
	realm := params["realm"]
	if realm == "" {
		return "", errors.New("registry auth challenge missing realm")
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", err
	}
	if p.scheme() != "http" && !strings.EqualFold(u.Scheme, "https") && (username != "" || password != "") {
		return "", fmt.Errorf("registry auth realm %q must use https when sending credentials", realm)
	}
	q := u.Query()
	if svc := params["service"]; svc != "" {
		q.Set("service", svc)
	}
	if scope := params["scope"]; scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	resp, err := p.client().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", err
	}
	if tok.Token != "" {
		return tok.Token, nil
	}
	if tok.AccessToken != "" {
		return tok.AccessToken, nil
	}
	return "", errors.New("token endpoint returned empty token")
}

func matchCredential(ref, host string, creds []deploy.RegistryCredential) (string, string) {
	ref = strings.TrimSpace(ref)
	var best deploy.RegistryCredential
	bestLen := 0
	found := false
	for _, c := range creds {
		p := cleanRegistryPrefix(c.Prefix)
		if p == "" {
			p = cleanRegistryPrefix(c.Server)
		}
		if p == "" {
			continue
		}
		if ref == p || strings.HasPrefix(ref, p+"/") || strings.EqualFold(host, cleanRegistryPrefix(c.Server)) {
			if len(p) > bestLen {
				best = c
				bestLen = len(p)
				found = true
			}
		}
	}
	if !found {
		return "", ""
	}
	return best.Username, best.Password
}

func cleanRegistryPrefix(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	return strings.TrimRight(s, "/")
}

func trimDigestPrefix(d string) string {
	if _, hexPart, ok := strings.Cut(d, ":"); ok {
		return hexPart
	}
	return d
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func writeTarBytes(tw *tar.Writer, name string, data []byte, mod time.Time) error {
	hdr := &tar.Header{
		Name:    name,
		Mode:    0o644,
		Size:    int64(len(data)),
		ModTime: mod,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func verifyDigest(expected string, data []byte) error {
	sum := sha256.Sum256(data)
	return verifyDigestHash(expected, sum[:])
}

func verifyDigestHash(expected string, gotSum []byte) error {
	alg, hexWant, ok := strings.Cut(strings.TrimSpace(expected), ":")
	if !ok {
		return fmt.Errorf("invalid digest format %q", expected)
	}
	if !strings.EqualFold(alg, "sha256") {
		return nil // non-sha256 digest algorithms are not verified here
	}
	gotHex := hex.EncodeToString(gotSum)
	if !strings.EqualFold(gotHex, hexWant) {
		return fmt.Errorf("digest mismatch: want %s, got sha256:%s", expected, gotHex)
	}
	return nil
}

// dockerLoadRepoTag converts an image reference into a valid docker-load
// RepoTags entry. Pure digest references (repo@sha256:...) are omitted because
// `docker load` rejects digests inside RepoTags; tag+digest refs drop the digest.
func dockerLoadRepoTag(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if at := strings.IndexByte(ref, '@'); at >= 0 {
		before := ref[:at]
		// Only keep when a tag (colon after the last slash) is present before '@'.
		lastSlash := strings.LastIndexByte(before, '/')
		if strings.IndexByte(before[lastSlash+1:], ':') < 0 {
			return ""
		}
		return before
	}
	return ref
}

func parseOCIAuthChallenge(header string) map[string]string {
	out := map[string]string{}
	rest := strings.TrimSpace(header)
	if idx := strings.IndexByte(rest, ' '); idx > 0 {
		rest = strings.TrimSpace(rest[idx+1:])
	}
	for i := 0; i < len(rest); {
		for i < len(rest) && (rest[i] == ' ' || rest[i] == ',') {
			i++
		}
		start := i
		for i < len(rest) && rest[i] != '=' && rest[i] != ',' {
			i++
		}
		if i >= len(rest) || rest[i] != '=' {
			break
		}
		key := strings.ToLower(strings.TrimSpace(rest[start:i]))
		i++
		var val string
		if i < len(rest) && rest[i] == '"' {
			i++
			var sb strings.Builder
			for i < len(rest) && rest[i] != '"' {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				sb.WriteByte(rest[i])
				i++
			}
			if i < len(rest) && rest[i] == '"' {
				i++
			}
			val = sb.String()
		} else {
			vStart := i
			for i < len(rest) && rest[i] != ',' {
				i++
			}
			val = strings.TrimSpace(rest[vStart:i])
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}
