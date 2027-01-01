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

package sshdeploy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/deploy"
)

// ArtifactUpload describes one offline artifact (typically a Docker image tar)
// to upload and optionally load before starting the compose stack.
type ArtifactUpload struct {
	Name   string
	SHA256 string
	Open   func() (io.ReadCloser, error)
}

// HealthCheck configures an optional post-deploy readiness check executed on
// the remote host after `docker compose up -d`.
type HealthCheck struct {
	Type     string // "http" | "tcp" | "exec"
	Addr     string
	URL      string
	Command  []string
	Period   time.Duration
	Failures int
}

// DeployInput configures a single agentless SSH Docker Compose deployment.
type DeployInput struct {
	Instance         string
	DeployRoot       string
	Files            []deploy.RenderedFile
	OfflineArtifacts []ArtifactUpload
	Registries       []deploy.RegistryCredential
	Health           *HealthCheck
	Emit             func(stepID, msg string)
	// BeforeUp rechecks deployment preconditions after uploads and pulls.
	BeforeUp func(context.Context) error
}

// ContainerStatus is one container entry returned by ComposeStatus.
type ContainerStatus struct {
	Name    string `json:"name"`
	Service string `json:"service"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Ports   string `json:"ports"`
}

// ActiveRelease is the verified running release recorded in
// {instanceDir}/.opsx/active.json after an offline install or upgrade.
type ActiveRelease struct {
	Instance       string            `json:"instance"`
	PackageID      string            `json:"package_id"`
	Version        string            `json:"version"`
	ManifestSHA256 string            `json:"manifest_sha256"`
	Images         map[string]string `json:"images"`
}

// ErrActiveReleaseMissing is returned when the instance has no active.json.
var ErrActiveReleaseMissing = errors.New("sshdeploy: active release marker is missing")

var composeProjectRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

var composeFileNames = map[string]bool{
	"docker-compose.yml":  true,
	"docker-compose.yaml": true,
	"compose.yml":         true,
	"compose.yaml":        true,
}

var dockerMirrorURLs = map[string]string{
	"huaweicloud": "https://mirrors.huaweicloud.com/docker-ce",
	"aliyun":      "https://mirrors.aliyun.com/docker-ce",
	"tencent":     "https://mirrors.cloud.tencent.com/docker-ce",
	"official":    "https://download.docker.com",
}

type dockerConfigJSON struct {
	Auths map[string]dockerAuthEntry `json:"auths"`
}

type dockerAuthEntry struct {
	Auth string `json:"auth"`
}

// DeployCompose deploys a Docker Compose application to the remote host over SSH:
//  1. Creates <DeployRoot>/<Instance>. Updates snapshot the last healthy
//     release into .opsx-prev before any overwrite.
//  2. Uploads rendered files atomically with SHA-256 verification. Updates
//     stage Compose, env, managed config, and probes under .opsx-next.
//  3. Uploads offline artifacts (skipping matching SHA-256) and runs `docker load` for tar archives.
//  4. Pulls candidate images before recording IDs. Registry credentials use an
//     ephemeral 0700 DOCKER_CONFIG directory cleaned up via shell `trap`.
//     The no-credential online path still pulls missing images. Updates pull
//     from the staged Compose file.
//  5. Records image IDs, then activates a staged update onto the instance
//     directory. Activation failure restores .opsx-prev and fails the deploy.
//  6. Runs `docker compose up -d`.
//  7. Runs optional readiness HealthCheck and marks the release healthy.
//     .opsx-prev stays the healthy release from before this update.
func (c *Client) DeployCompose(ctx context.Context, in DeployInput) error {
	if c == nil || c.ssh == nil {
		return errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	instance := strings.TrimSpace(in.Instance)
	if !composeProjectRe.MatchString(instance) {
		return fmt.Errorf("sshdeploy: invalid instance name %q", in.Instance)
	}
	deployRoot := strings.TrimSpace(in.DeployRoot)
	if deployRoot == "" {
		deployRoot = deploy.AppsRoot
	}
	if err := validateRemotePath(deployRoot); err != nil {
		return err
	}
	instanceDir := path.Join(deployRoot, instance)
	if err := validateRemotePath(instanceDir); err != nil {
		return err
	}

	// Collect all secrets so neither emitted logs nor errors can ever leak them.
	secrets := make([]string, 0, 1+len(in.Registries)*2)
	if c.password != "" {
		secrets = append(secrets, c.password)
	}
	for _, reg := range in.Registries {
		if reg.Password != "" {
			secrets = append(secrets, reg.Password)
		}
		if reg.Username != "" || reg.Password != "" {
			secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(reg.Username+":"+reg.Password)))
		}
	}

	emit := func(stepID, msg string) {
		if in.Emit != nil {
			in.Emit(stepID, redactText(msg, secrets...))
		}
	}
	wrapErr := func(err error) error {
		return redactError(err, secrets...)
	}

	if err := validateOfflineArtifacts(in.OfflineArtifacts); err != nil {
		return wrapErr(err)
	}

	// 1. Prepare instance directory. Updates snapshot the last healthy
	// release before any overwrite; first installs skip that restore point.
	emit("prepare", fmt.Sprintf("准备实例目录 %s", instanceDir))
	if out, err := c.RunPriv(ctx, "mkdir -p "+shellQuote(instanceDir)); err != nil {
		return wrapErr(fmt.Errorf("sshdeploy: prepare %s: %w (%s)", instanceDir, err, strings.TrimSpace(out)))
	}
	update, err := c.composeShouldUpdate(ctx, instanceDir)
	if err != nil {
		return wrapErr(err)
	}
	writeRoot := instanceDir
	if update {
		emit("prepare", "保存最近健康版本恢复点")
		if err := c.SnapshotHealthy(ctx, instanceDir); err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: snapshot healthy release %s: %w", instanceDir, err))
		}
		if err := c.clearHealthyMarker(ctx, instanceDir); err != nil {
			return wrapErr(err)
		}
		writeRoot = path.Join(instanceDir, ".opsx-next")
		if out, err := c.RunPriv(ctx, "rm -rf "+shellQuote(writeRoot)+" && mkdir -p "+shellQuote(writeRoot)); err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: stage %s: %w (%s)", writeRoot, err, strings.TrimSpace(out)))
		}
		if err := c.markUpdatingRelease(ctx, instanceDir); err != nil {
			return wrapErr(err)
		}
	} else if err := c.markCandidateRelease(ctx, instanceDir); err != nil {
		return wrapErr(err)
	}

	// 2. Upload rendered files. Updates land in the staging directory first.
	composeFile := ""
	stagedCompose := ""
	for _, f := range in.Files {
		relOrAbs := strings.TrimSpace(f.Path)
		if err := validateRemotePath(relOrAbs); err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: file %q: %w", f.Path, err))
		}
		targetPath := relOrAbs
		if !strings.HasPrefix(targetPath, "/") {
			targetPath = path.Join(writeRoot, targetPath)
		} else if update {
			if rest, ok := strings.CutPrefix(targetPath, instanceDir+"/"); ok {
				targetPath = path.Join(writeRoot, rest)
			}
		}
		if err := validateRemotePath(targetPath); err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: target %q: %w", targetPath, err))
		}
		defaultMode := os.FileMode(0o644)
		if composeFileNames[path.Base(targetPath)] {
			defaultMode = 0o600
		}
		mode := parseOctalMode(f.Mode, defaultMode)
		emit("file.write:"+path.Base(targetPath), fmt.Sprintf("写入配置文件 %s", targetPath))
		if _, err := c.UploadFile(ctx, targetPath, strings.NewReader(f.Content), "", mode); err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: write %s: %w", targetPath, err))
		}
		if composeFile == "" && composeFileNames[path.Base(targetPath)] {
			stagedCompose = targetPath
			composeFile = targetPath
			if update {
				composeFile = path.Join(instanceDir, path.Base(targetPath))
			}
		}
	}
	if composeFile == "" {
		composeFile = path.Join(instanceDir, "docker-compose.yml")
		stagedCompose = composeFile
		if update {
			stagedCompose = path.Join(writeRoot, "docker-compose.yml")
		}
	}

	// Record compose project & file metadata so status/logs/lifecycle/rollback
	// always target the exact same project even when instanceDir basename differs.
	relCompose := strings.TrimPrefix(strings.TrimPrefix(composeFile, instanceDir), "/")
	if relCompose == "" {
		relCompose = "docker-compose.yml"
	}
	metaContent := fmt.Sprintf("OPSX_COMPOSE_PROJECT=%s\nOPSX_COMPOSE_FILE=%s\n", instance, relCompose)
	metaPath := path.Join(writeRoot, ".opsx-compose.env")
	if _, err := c.UploadFile(ctx, metaPath, strings.NewReader(metaContent), "", 0o600); err != nil {
		return wrapErr(fmt.Errorf("sshdeploy: write compose metadata: %w", err))
	}
	if in.Health != nil {
		probeBytes, merr := json.Marshal(in.Health)
		if merr != nil {
			return wrapErr(fmt.Errorf("sshdeploy: marshal health probe: %w", merr))
		}
		if _, err := c.UploadFile(ctx, path.Join(writeRoot, ".opsx-health.json"), strings.NewReader(string(probeBytes)+"\n"), "", 0o600); err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: write health probe: %w", err))
		}
	}

	// 3. Upload offline artifacts & load Docker image tarballs.
	for _, art := range in.OfflineArtifacts {
		name := strings.TrimSpace(art.Name)
		if err := validateRemotePath(name); err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: artifact %q: %w", art.Name, err))
		}
		baseName := path.Base(name)
		if baseName == "." || baseName == "/" || baseName == "" {
			return wrapErr(fmt.Errorf("sshdeploy: invalid artifact name %q", art.Name))
		}
		if art.Open == nil {
			return wrapErr(fmt.Errorf("sshdeploy: artifact %q has nil Open callback", art.Name))
		}
		dest := path.Join(instanceDir, "images", baseName)
		emit("artifact.upload:"+baseName, fmt.Sprintf("检查/上传离线制品 %s", baseName))
		rc, err := art.Open()
		if err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: open artifact %s: %w", baseName, err))
		}
		skipped, upErr := c.UploadFile(ctx, dest, rc, art.SHA256, 0o644)
		_ = rc.Close()
		if upErr != nil {
			return wrapErr(fmt.Errorf("sshdeploy: upload artifact %s: %w", baseName, upErr))
		}
		if skipped {
			emit("artifact.upload:"+baseName, fmt.Sprintf("远端已存在一致制品，跳过传输 (%s)", baseName))
		} else {
			emit("artifact.upload:"+baseName, fmt.Sprintf("离线制品上传完成 (%s)", dest))
		}

		if isImageTarball(baseName) {
			emit("docker.load:"+baseName, fmt.Sprintf("导入离线镜像 %s", dest))
			out, err := c.RunPriv(ctx, "docker load -i "+shellQuote(dest))
			if err != nil {
				return wrapErr(fmt.Errorf("sshdeploy: docker load %s: %w (%s)", dest, err, strings.TrimSpace(out)))
			}
			if trimmed := strings.TrimSpace(out); trimmed != "" {
				emit("docker.load:"+baseName, trimmed)
			}
		}
	}

	// 4. Pull candidate images before recording IDs. Registry credentials use an
	//    ephemeral DOCKER_CONFIG directory; the no-credential online path still
	//    pulls missing images. Updates pull from the staged Compose file.
	pullFile := composeFile
	if update {
		pullFile = stagedCompose
	}
	if len(in.Registries) > 0 {
		cfg := dockerConfigJSON{Auths: make(map[string]dockerAuthEntry, len(in.Registries))}
		servers := make([]string, 0, len(in.Registries))
		for _, reg := range in.Registries {
			server := strings.TrimSpace(reg.Server)
			if server == "" {
				continue
			}
			if strings.ContainsAny(server, "\r\n\x00") {
				return wrapErr(fmt.Errorf("sshdeploy: invalid registry server %q", server))
			}
			auth := base64.StdEncoding.EncodeToString([]byte(reg.Username + ":" + reg.Password))
			cfg.Auths[server] = dockerAuthEntry{Auth: auth}
			servers = append(servers, server)
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: marshal ephemeral docker config: %w", err))
		}

		emit("docker.pull", fmt.Sprintf("使用临时 DOCKER_CONFIG 拉取镜像 (registries: %s)", strings.Join(servers, ", ")))
		pullScript := fmt.Sprintf(
			`set -e; D=$(mktemp -d); trap 'rm -rf "$D"' EXIT INT TERM; chmod 700 "$D"; cat > "$D/config.json"; chmod 600 "$D/config.json"; DOCKER_CONFIG="$D" docker compose -p %s -f %s pull`,
			shellQuote(instance), shellQuote(pullFile),
		)
		out, err := c.runPrivWithStdin(ctx, pullScript, cfgBytes, secrets...)
		if err != nil {
			return wrapErr(fmt.Errorf("sshdeploy: docker compose pull: %w (%s)", err, strings.TrimSpace(out)))
		}
		if trimmed := strings.TrimSpace(out); trimmed != "" {
			emit("docker.pull", trimmed)
		}
	} else if err := c.pullMissingComposeImages(ctx, instance, pullFile, emit); err != nil {
		return wrapErr(err)
	}

	// 5. Bring the compose project up.
	if in.BeforeUp != nil {
		if err := in.BeforeUp(ctx); err != nil {
			return err
		}
	}
	imageCompose := composeFile
	imageDest := instanceDir
	if update {
		imageCompose = stagedCompose
		imageDest = writeRoot
	}
	if err := c.recordComposeImageIDs(ctx, imageCompose, imageDest); err != nil {
		return wrapErr(err)
	}
	if update {
		emit("compose.activate", "候选配置已就绪，切换到实例目录")
		if err := c.activateStagedRelease(ctx, instanceDir, writeRoot); err != nil {
			if restoreErr := c.restorePrevRelease(ctx, instanceDir); restoreErr != nil {
				return wrapErr(fmt.Errorf("sshdeploy: activate staged release %s: %v; restore previous release: %w", instanceDir, err, restoreErr))
			}
			emit("prepare", "激活失败，已恢复上一健康版本")
			return wrapErr(err)
		}
	}
	emit("compose.up", fmt.Sprintf("启动 Compose 实例 %s", instance))
	upCmd := fmt.Sprintf("docker compose -p %s -f %s up -d", shellQuote(instance), shellQuote(composeFile))
	out, err := c.RunPriv(ctx, upCmd)
	if err != nil {
		return wrapErr(fmt.Errorf("sshdeploy: docker compose up: %w (%s)", err, strings.TrimSpace(out)))
	}
	if trimmed := strings.TrimSpace(out); trimmed != "" {
		emit("compose.up", trimmed)
	}

	// 6. Optional readiness health check.
	if in.Health != nil {
		if err := c.waitHealth(ctx, in.Health, emit); err != nil {
			return wrapErr(err)
		}
	}
	if err := c.markHealthyRelease(ctx, instanceDir); err != nil {
		return wrapErr(err)
	}
	return nil
}

func validateOfflineArtifacts(arts []ArtifactUpload) error {
	for _, art := range arts {
		name := strings.TrimSpace(art.Name)
		if err := validateRemotePath(name); err != nil {
			return fmt.Errorf("sshdeploy: artifact %q: %w", art.Name, err)
		}
		baseName := path.Base(name)
		if baseName == "." || baseName == "/" || baseName == "" {
			return fmt.Errorf("sshdeploy: invalid artifact name %q", art.Name)
		}
		if art.Open == nil {
			return fmt.Errorf("sshdeploy: artifact %q has nil Open callback", art.Name)
		}
		want := strings.ToLower(strings.TrimSpace(art.SHA256))
		if want == "" {
			continue
		}
		rc, err := art.Open()
		if err != nil {
			return fmt.Errorf("sshdeploy: open artifact %s: %w", baseName, err)
		}
		sum := sha256.New()
		_, copyErr := io.Copy(sum, rc)
		_ = rc.Close()
		if copyErr != nil {
			return fmt.Errorf("sshdeploy: read artifact %s: %w", baseName, copyErr)
		}
		got := hex.EncodeToString(sum.Sum(nil))
		if !strings.EqualFold(got, want) {
			return fmt.Errorf("sshdeploy: artifact %s sha256 mismatch: expected %s, got %s", baseName, want, got)
		}
	}
	return nil
}

func (c *Client) composeShouldUpdate(ctx context.Context, instanceDir string) (bool, error) {
	cmd := fmt.Sprintf(
		`DIR=%s; has=0; if [ -f "$DIR/docker-compose.yml" ] || [ -f "$DIR/docker-compose.yaml" ] || [ -f "$DIR/compose.yml" ] || [ -f "$DIR/compose.yaml" ]; then has=1; fi; if [ "$has" = 1 ]; then if [ -f "$DIR/%s" ] || [ -f "$DIR/%s" ]; then echo OPSX_EXISTING; elif [ -f "$DIR/%s" ]; then :; else echo OPSX_EXISTING; fi; fi`,
		shellQuote(instanceDir), healthyMarkerName, updatingMarkerName, candidateMarkerName,
	)
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return false, fmt.Errorf("sshdeploy: inspect %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return strings.Contains(out, "OPSX_EXISTING"), nil
}

const (
	healthyMarkerName   = ".opsx-healthy"
	candidateMarkerName = ".opsx-candidate"
	updatingMarkerName  = ".opsx-updating"
)

const snapshotSkipNames = "images|.opsx|.opsx-prev|.opsx-prev.tmp|.opsx-prev.bak|.opsx-next|.opsx-healthy|.opsx-candidate|.opsx-updating|releases"

// liveTreeSkipNames are instance-root names that activate and restore must
// leave in place. Staging and snapshots never own .opsx control state or
// offline releases/ history.
const liveTreeSkipNames = "images|shared|.opsx|.opsx-prev|.opsx-prev.tmp|.opsx-prev.bak|.opsx-next|.opsx-healthy|.opsx-candidate|.opsx-updating|releases"

func snapshotCopyScript() string {
	return `rm -rf "$DIR/.opsx-prev.tmp" && mkdir -p "$DIR/.opsx-prev.tmp" && for f in "$DIR"/* "$DIR"/.[!.]*; do [ -e "$f" ] || continue; b=$(basename "$f"); case "$b" in ` + snapshotSkipNames + `) continue;; esac; if [ -f "$f" ]; then cp -p "$f" "$DIR/.opsx-prev.tmp/$b"; elif [ -d "$f" ]; then cp -a "$f" "$DIR/.opsx-prev.tmp/$b"; fi; done; [ -f "$DIR/.env" ] && cp -p "$DIR/.env" "$DIR/.opsx-prev.tmp/.env"`
}

func replaceRestorePointScript() string {
	return `if [ -d "$DIR/.opsx-prev" ]; then rm -rf "$DIR/.opsx-prev.bak" && mv "$DIR/.opsx-prev" "$DIR/.opsx-prev.bak"; fi; if mv "$DIR/.opsx-prev.tmp" "$DIR/.opsx-prev"; then rm -rf "$DIR/.opsx-prev.bak"; else if [ -d "$DIR/.opsx-prev.bak" ]; then mv "$DIR/.opsx-prev.bak" "$DIR/.opsx-prev"; fi; exit 1; fi`
}

func composePresentTest(dirExpr string) string {
	return `[ -f "` + dirExpr + `/docker-compose.yml" ] || [ -f "` + dirExpr + `/docker-compose.yaml" ] || [ -f "` + dirExpr + `/compose.yml" ] || [ -f "` + dirExpr + `/compose.yaml" ]`
}

// SnapshotHealthy copies the current healthy compose release into
// <instanceDir>/.opsx-prev. A tree may replace the restore point only when
// .opsx-healthy is present, or when an old-style successful install has no
// candidate marker. A never-healthy first install or leftover failed candidate
// keeps the existing restore point. The copy is staged beside the restore
// point and swapped in only after it is complete.
func (c *Client) SnapshotHealthy(ctx context.Context, instanceDir string) error {
	if c == nil || c.ssh == nil {
		return errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateRemotePath(instanceDir); err != nil {
		return err
	}
	cmd := fmt.Sprintf(
		`set -e; DIR=%s; if [ -f "$DIR/%s" ]; then if %s; then %s; %s; fi; exit 0; fi; if [ -f "$DIR/%s" ]; then exit 0; fi; if %s; then %s; %s; fi`,
		shellQuote(instanceDir),
		healthyMarkerName,
		composePresentTest("$DIR"),
		snapshotCopyScript(),
		replaceRestorePointScript(),
		candidateMarkerName,
		composePresentTest("$DIR"),
		snapshotCopyScript(),
		replaceRestorePointScript(),
	)
	if out, err := c.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("sshdeploy: snapshot healthy %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return nil
}

func (c *Client) activateStagedRelease(ctx context.Context, instanceDir, stageDir string) error {
	cmd := fmt.Sprintf(
		`set -e; DIR=%s; STAGE=%s; [ -d "$STAGE" ] || exit 1; : > "$DIR/%s"; for f in "$STAGE"/* "$STAGE"/.[!.]*; do [ -e "$f" ] || continue; b=$(basename "$f"); case "$b" in images|shared|.opsx|releases) continue;; esac; if [ -f "$f" ]; then cp -p "$f" "$DIR/$b" || exit 1; elif [ -d "$f" ]; then if [ -e "$DIR/$b" ] && [ ! -d "$DIR/$b" ]; then exit 1; fi; mkdir -p "$DIR/$b" || exit 1; cp -a "$f"/. "$DIR/$b"/ || exit 1; find "$DIR/$b" -mindepth 1 | while IFS= read -r live; do rel=${live#"$DIR/$b/"}; if [ ! -e "$STAGE/$b/$rel" ]; then rm -rf "$live" || exit 1; fi; done; fi; done; if [ -d "$STAGE/shared" ]; then if [ -e "$DIR/shared" ] && [ ! -d "$DIR/shared" ]; then exit 1; fi; mkdir -p "$DIR/shared" || exit 1; cp -a "$STAGE/shared"/. "$DIR/shared"/ || exit 1; fi; for f in "$DIR"/* "$DIR"/.[!.]*; do [ -e "$f" ] || continue; b=$(basename "$f"); case "$b" in `+liveTreeSkipNames+`) continue;; esac; if [ ! -e "$STAGE/$b" ]; then rm -rf "$f" || exit 1; fi; done; if [ -d "$DIR/shared" ]; then find "$DIR/shared" -mindepth 1 | while IFS= read -r f; do rel=${f#"$DIR/shared/"}; case "$rel" in data|data/*) continue;; esac; if [ ! -d "$STAGE/shared" ] || [ ! -e "$STAGE/shared/$rel" ]; then rm -rf "$f" || exit 1; fi; done; fi; rm -rf "$STAGE"`,
		shellQuote(instanceDir), shellQuote(stageDir), candidateMarkerName,
	)
	if out, err := c.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("sshdeploy: activate staged release %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return nil
}

// restorePrevReleaseScript copies .opsx-prev onto the live tree, then
// deletes managed files and directories that the healthy snapshot does
// not contain. Volume data under shared/data is left in place. Live
// .opsx control state and offline releases/ history are not restored
// from the snapshot and are not pruned.
func restorePrevReleaseScript() string {
	return `if [ ! -d "$DIR/.opsx-prev" ]; then echo "no previous snapshot found at $DIR/.opsx-prev" >&2; exit 1; fi; PREV="$DIR/.opsx-prev"; for f in "$PREV"/* "$PREV"/.[!.]*; do [ -e "$f" ] || continue; b=$(basename "$f"); case "$b" in .opsx|releases) continue;; esac; if [ "$b" = shared ]; then if [ -e "$DIR/shared" ] && [ ! -d "$DIR/shared" ]; then rm -f "$DIR/shared" || exit 1; fi; mkdir -p "$DIR/shared" "$DIR/shared/data" || exit 1; if [ -d "$f" ]; then find "$f" -type f | while IFS= read -r src; do rel=${src#"$f/"}; case "$rel" in data|data/*) continue;; esac; mkdir -p "$DIR/shared/$(dirname "$rel")" || exit 1; cp -p "$src" "$DIR/shared/$rel" || exit 1; done; fi; elif [ -f "$f" ]; then if [ -e "$DIR/$b" ]; then rm -rf "$DIR/$b" || chmod -R u+w "$DIR/$b" || true; fi; cp -p "$f" "$DIR/$b" || exit 1; elif [ -d "$f" ]; then if [ -e "$DIR/$b" ] && [ ! -d "$DIR/$b" ]; then rm -f "$DIR/$b" || exit 1; fi; mkdir -p "$DIR/$b" || exit 1; cp -a "$f"/. "$DIR/$b"/ || exit 1; find "$DIR/$b" -mindepth 1 | while IFS= read -r live; do rel=${live#"$DIR/$b/"}; if [ ! -e "$f/$rel" ]; then rm -rf "$live" || exit 1; fi; done; fi; done; for f in "$DIR"/* "$DIR"/.[!.]*; do [ -e "$f" ] || continue; b=$(basename "$f"); case "$b" in ` + liveTreeSkipNames + `) continue;; esac; if [ ! -e "$PREV/$b" ]; then rm -rf "$f" || exit 1; fi; done; if [ -d "$DIR/shared" ]; then find "$DIR/shared" -mindepth 1 | while IFS= read -r live; do rel=${live#"$DIR/shared/"}; case "$rel" in data|data/*) continue;; esac; if [ ! -e "$PREV/shared/$rel" ]; then rm -rf "$live" || exit 1; fi; done; fi`
}

func (c *Client) restorePrevRelease(ctx context.Context, instanceDir string) error {
	cmd := fmt.Sprintf(`set -e; DIR=%s; %s`, shellQuote(instanceDir), restorePrevReleaseScript())
	if out, err := c.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("sshdeploy: restore previous release %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return nil
}

type composeImageRecord struct {
	ID    string `json:"ID"`
	Image string `json:"Image"`
}

func (c *Client) pullMissingComposeImages(ctx context.Context, instance, composeFile string, emit func(stepID, msg string)) error {
	cmd := fmt.Sprintf(
		`set -e; missing=0; IMGS=$(mktemp); trap 'rm -f "$IMGS"' EXIT INT TERM; docker compose -f %s config --images > "$IMGS"; while IFS= read -r img; do [ -n "$img" ] || continue; docker image inspect "$img" >/dev/null 2>&1 || missing=1; done < "$IMGS"; if [ "$missing" = 1 ]; then docker compose -p %s -f %s pull; fi`,
		shellQuote(composeFile), shellQuote(instance), shellQuote(composeFile),
	)
	emit("docker.pull", fmt.Sprintf("拉取缺失的 Compose 镜像 (%s)", composeFile))
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return fmt.Errorf("sshdeploy: docker compose pull: %w (%s)", err, strings.TrimSpace(out))
	}
	if trimmed := strings.TrimSpace(out); trimmed != "" {
		emit("docker.pull", trimmed)
	}
	return nil
}

func (c *Client) recordComposeImageIDs(ctx context.Context, composeFile, destDir string) error {
	cmd := fmt.Sprintf(
		`set -e; IMGS=$(mktemp); trap 'rm -f "$IMGS"' EXIT INT TERM; docker compose -f %s config --images > "$IMGS"; while IFS= read -r img; do [ -n "$img" ] || continue; id=$(docker image inspect --format '{{.Id}}' "$img"); printf '%%s\n%%s\n' "$id" "$img"; done < "$IMGS"`,
		shellQuote(composeFile),
	)
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return fmt.Errorf("sshdeploy: record image ids: %w (%s)", err, strings.TrimSpace(out))
	}
	records, err := parseComposeImageRecords(out)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(records)
	if err != nil {
		return fmt.Errorf("sshdeploy: marshal image ids: %w", err)
	}
	payload = append(payload, '\n')
	if _, err := c.UploadFile(ctx, path.Join(destDir, ".opsx-images.json"), strings.NewReader(string(payload)), "", 0o600); err != nil {
		return fmt.Errorf("sshdeploy: write image ids: %w", err)
	}
	return nil
}

func parseComposeImageRecords(out string) ([]composeImageRecord, error) {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return []composeImageRecord{}, nil
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines)%2 != 0 {
		return nil, fmt.Errorf("sshdeploy: record image ids: unexpected inspect output")
	}
	records := make([]composeImageRecord, 0, len(lines)/2)
	for i := 0; i < len(lines); i += 2 {
		records = append(records, composeImageRecord{
			ID:    strings.TrimSpace(lines[i]),
			Image: strings.TrimSpace(lines[i+1]),
		})
	}
	return records, nil
}

func (c *Client) clearHealthyMarker(ctx context.Context, instanceDir string) error {
	cmd := "rm -f " + shellQuote(path.Join(instanceDir, healthyMarkerName))
	if out, err := c.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("sshdeploy: clear healthy marker %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return nil
}

func (c *Client) markCandidateRelease(ctx context.Context, instanceDir string) error {
	cmd := ": > " + shellQuote(path.Join(instanceDir, candidateMarkerName))
	if out, err := c.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("sshdeploy: mark candidate release %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return nil
}

func (c *Client) markUpdatingRelease(ctx context.Context, instanceDir string) error {
	cmd := ": > " + shellQuote(path.Join(instanceDir, updatingMarkerName))
	if out, err := c.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("sshdeploy: mark updating release %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return nil
}

func (c *Client) markHealthyRelease(ctx context.Context, instanceDir string) error {
	cmd := fmt.Sprintf(
		`printf 'ok\n' > %s && rm -f %s %s`,
		shellQuote(path.Join(instanceDir, healthyMarkerName)),
		shellQuote(path.Join(instanceDir, candidateMarkerName)),
		shellQuote(path.Join(instanceDir, updatingMarkerName)),
	)
	if out, err := c.RunPriv(ctx, cmd); err != nil {
		return fmt.Errorf("sshdeploy: mark healthy release %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	return nil
}

func (c *Client) waitHealth(ctx context.Context, hc *HealthCheck, emit func(stepID, msg string)) error {
	period := hc.Period
	if period <= 0 {
		period = 5 * time.Second
	}
	failures := hc.Failures
	if failures <= 0 {
		failures = 3
	}

	probeCmd, err := buildHealthProbeCmd(hc)
	if err != nil {
		return err
	}

	for attempt := 1; attempt <= failures; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		out, err := c.RunPriv(ctx, probeCmd)
		if err == nil {
			emit("health.wait", fmt.Sprintf("健康检查就绪 (%s, 第 %d 次尝试)", hc.Type, attempt))
			return nil
		}
		emit("health.wait", fmt.Sprintf("健康检查未就绪 (%s, 第 %d/%d 次): %s", hc.Type, attempt, failures, strings.TrimSpace(out)))
		if attempt >= failures {
			return fmt.Errorf("sshdeploy: health check (%s) failed after %d attempts: %w", hc.Type, failures, err)
		}
		timer := time.NewTimer(period)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

func buildHealthProbeCmd(hc *HealthCheck) (string, error) {
	switch strings.ToLower(strings.TrimSpace(hc.Type)) {
	case "http":
		u := strings.TrimSpace(hc.URL)
		if u == "" || strings.ContainsAny(u, "\r\n\x00") {
			return "", errors.New("sshdeploy: health check http url is invalid")
		}
		return fmt.Sprintf("curl -fsS -o /dev/null --max-time 5 %s", shellQuote(u)), nil
	case "tcp":
		addr := strings.TrimSpace(hc.Addr)
		if addr == "" || strings.ContainsAny(addr, "\r\n\x00") {
			return "", errors.New("sshdeploy: health check tcp addr is invalid")
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" {
			return "", fmt.Errorf("sshdeploy: health check tcp addr %q: %w", addr, err)
		}
		return fmt.Sprintf(
			`if command -v nc >/dev/null 2>&1; then nc -z -w 3 %s %s; elif command -v timeout >/dev/null 2>&1; then timeout 3 bash -c 'exec 3<>/dev/tcp/$1/$2' _ %s %s; else bash -c 'exec 3<>/dev/tcp/$1/$2' _ %s %s; fi`,
			shellQuote(host), shellQuote(port), shellQuote(host), shellQuote(port), shellQuote(host), shellQuote(port),
		), nil
	case "exec":
		if len(hc.Command) == 0 {
			return "", errors.New("sshdeploy: health check exec command is empty")
		}
		quoted := make([]string, 0, len(hc.Command))
		for _, arg := range hc.Command {
			if strings.ContainsAny(arg, "\r\n\x00") {
				return "", errors.New("sshdeploy: health check exec argument contains control characters")
			}
			quoted = append(quoted, shellQuote(arg))
		}
		return strings.Join(quoted, " "), nil
	default:
		return "", fmt.Errorf("sshdeploy: unsupported health check type %q", hc.Type)
	}
}

type rawComposePS struct {
	Name       string `json:"Name"`
	Service    string `json:"Service"`
	State      string `json:"State"`
	Status     string `json:"Status"`
	Ports      string `json:"Ports"`
	Publishers []struct {
		URL           string `json:"URL"`
		TargetPort    int    `json:"TargetPort"`
		PublishedPort int    `json:"PublishedPort"`
		Protocol      string `json:"Protocol"`
	} `json:"Publishers"`
}

func (r rawComposePS) toContainerStatus() ContainerStatus {
	ports := strings.TrimSpace(r.Ports)
	if ports == "" && len(r.Publishers) > 0 {
		parts := make([]string, 0, len(r.Publishers))
		for _, p := range r.Publishers {
			proto := p.Protocol
			if proto == "" {
				proto = "tcp"
			}
			if p.PublishedPort > 0 {
				host := p.URL
				if host == "" {
					host = "0.0.0.0"
				}
				parts = append(parts, fmt.Sprintf("%s:%d->%d/%s", host, p.PublishedPort, p.TargetPort, proto))
			} else if p.TargetPort > 0 {
				parts = append(parts, fmt.Sprintf("%d/%s", p.TargetPort, proto))
			}
		}
		ports = strings.Join(parts, ", ")
	}
	return ContainerStatus{
		Name:    r.Name,
		Service: r.Service,
		State:   r.State,
		Status:  r.Status,
		Ports:   ports,
	}
}

// composeMetaCommand builds a POSIX shell command that reads optional
// .opsx-compose.env metadata (without sourcing/eval) and invokes
// `docker compose [-p <project>] [-f <file>] <subcmd>`.
func composeMetaCommand(instanceDir, subcmd string) string {
	return fmt.Sprintf(
		`cd %s || exit 1; OPSX_P=""; OPSX_F=""; if [ -f .opsx-compose.env ]; then OPSX_P=$(sed -n 's/^OPSX_COMPOSE_PROJECT=//p' .opsx-compose.env | head -n 1); OPSX_F=$(sed -n 's/^OPSX_COMPOSE_FILE=//p' .opsx-compose.env | head -n 1); fi; if [ -n "$OPSX_P" ] || [ -n "$OPSX_F" ]; then set --; [ -n "$OPSX_P" ] && set -- "$@" -p "$OPSX_P"; [ -n "$OPSX_F" ] && set -- "$@" -f "$OPSX_F"; docker compose "$@" %s; else docker compose %s; fi`,
		shellQuote(instanceDir), subcmd, subcmd,
	)
}

var protectedSystemDirs = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
	"/home": true, "/lib": true, "/lib64": true, "/opt": true, "/proc": true,
	"/root": true, "/run": true, "/sbin": true, "/srv": true, "/sys": true,
	"/tmp": true, "/usr": true, "/var": true,
}

// validateRemovableInstanceDir guards destructive `rm -rf` operations during
// uninstall so root or top-level system directories can never be deleted.
func validateRemovableInstanceDir(dir string) error {
	if err := validateRemotePath(dir); err != nil {
		return err
	}
	cleaned := path.Clean(strings.TrimSpace(dir))
	if !path.IsAbs(cleaned) || protectedSystemDirs[cleaned] {
		return fmt.Errorf("sshdeploy: refusing destructive action on protected path %q", dir)
	}
	parts := strings.Split(strings.Trim(cleaned, "/"), "/")
	if len(parts) < 2 {
		return fmt.Errorf("sshdeploy: refusing destructive action on top-level directory %q", dir)
	}
	return nil
}

// ReadActiveRelease reads the verified running release marker written by the
// offline delivery scripts. A missing marker is reported as
// ErrActiveReleaseMissing so callers can keep old packages as 待核实.
func (c *Client) ReadActiveRelease(ctx context.Context, instanceDir string) (ActiveRelease, error) {
	if c == nil || c.ssh == nil {
		return ActiveRelease{}, errors.New("sshdeploy: client is not connected")
	}
	if err := validateRemotePath(instanceDir); err != nil {
		return ActiveRelease{}, err
	}
	marker := path.Join(instanceDir, ".opsx", "active.json")
	cmd := fmt.Sprintf("if [ -f %s ]; then cat %s; else echo '__OPSX_NO_ACTIVE__'; fi", shellQuote(marker), shellQuote(marker))
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return ActiveRelease{}, fmt.Errorf("sshdeploy: read active release %s: %w (%s)", instanceDir, err, strings.TrimSpace(out))
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" || trimmed == "__OPSX_NO_ACTIVE__" {
		return ActiveRelease{}, ErrActiveReleaseMissing
	}
	var active ActiveRelease
	if err := json.Unmarshal([]byte(trimmed), &active); err != nil {
		return ActiveRelease{}, fmt.Errorf("sshdeploy: parse active release %s: %w", instanceDir, err)
	}
	if active.Images == nil {
		active.Images = map[string]string{}
	}
	return active, nil
}

// ContainerImageID returns the image ID currently used by a container.
func (c *Client) ContainerImageID(ctx context.Context, containerName string) (string, error) {
	if c == nil || c.ssh == nil {
		return "", errors.New("sshdeploy: client is not connected")
	}
	name := strings.TrimSpace(containerName)
	if name == "" {
		return "", errors.New("sshdeploy: container name is required")
	}
	out, err := c.RunPriv(ctx, "docker inspect --format '{{.Image}}' "+shellQuote(name))
	if err != nil {
		return "", fmt.Errorf("sshdeploy: inspect container %s: %w (%s)", name, err, strings.TrimSpace(out))
	}
	id := strings.TrimSpace(out)
	if id == "" {
		return "", fmt.Errorf("sshdeploy: inspect container %s: empty image id", name)
	}
	return id, nil
}

// ComposeStatus inspects container status under instanceDir via
// `docker compose ps -a --format json`, parsing both JSON-lines (Compose v2.21+)
// and JSON-array output formats.
func (c *Client) ComposeStatus(ctx context.Context, instanceDir string) ([]ContainerStatus, error) {
	if c == nil || c.ssh == nil {
		return nil, errors.New("sshdeploy: client is not connected")
	}
	if err := validateRemotePath(instanceDir); err != nil {
		return nil, err
	}
	cmd := composeMetaCommand(instanceDir, "ps -a --format json")
	stdout, stderr, err := c.runPrivSplit(ctx, cmd)
	if err != nil {
		detail := strings.TrimSpace(stderr)
		if detail == "" {
			detail = strings.TrimSpace(stdout)
		}
		return nil, fmt.Errorf("sshdeploy: compose ps %s: %w (%s)", instanceDir, err, detail)
	}
	return parseComposePSJSON(stdout)
}

func parseComposePSJSON(out string) ([]ContainerStatus, error) {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return []ContainerStatus{}, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var rows []rawComposePS
		if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
			return nil, fmt.Errorf("sshdeploy: parse compose ps json array: %w", err)
		}
		res := make([]ContainerStatus, 0, len(rows))
		for _, r := range rows {
			res = append(res, r.toContainerStatus())
		}
		return res, nil
	}

	var res []ContainerStatus
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r rawComposePS
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("sshdeploy: parse compose ps json line %q: %w", line, err)
		}
		res = append(res, r.toContainerStatus())
	}
	return res, nil
}

// ComposeLogs returns recent logs from the compose stack in instanceDir.
func (c *Client) ComposeLogs(ctx context.Context, instanceDir string, tail int) (string, error) {
	if c == nil || c.ssh == nil {
		return "", errors.New("sshdeploy: client is not connected")
	}
	if err := validateRemotePath(instanceDir); err != nil {
		return "", err
	}
	if tail <= 0 {
		tail = 200
	}
	cmd := composeMetaCommand(instanceDir, fmt.Sprintf("logs --no-color --tail %d", tail))
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return out, fmt.Errorf("sshdeploy: compose logs %s: %w", instanceDir, err)
	}
	return out, nil
}

// ComposeAction executes a lifecycle action (start|stop|restart|uninstall) on
// an existing Docker Compose stack under instanceDir. For uninstall, containers
// are torn down via `docker compose down --remove-orphans` (with `-v` and full
// directory removal when removeVolumes is true).
func (c *Client) ComposeAction(ctx context.Context, instanceDir, action string, removeVolumes bool) (string, error) {
	if c == nil || c.ssh == nil {
		return "", errors.New("sshdeploy: client is not connected")
	}
	cmd, err := composeActionCommand(instanceDir, action, removeVolumes)
	if err != nil {
		return "", err
	}
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return redactText(out, c.password), fmt.Errorf("sshdeploy: compose %s %s: %w (%s)", action, instanceDir, err, strings.TrimSpace(redactText(out, c.password)))
	}
	return redactText(out, c.password), nil
}

func composeActionCommand(instanceDir, action string, removeVolumes bool) (string, error) {
	if err := validateRemotePath(instanceDir); err != nil {
		return "", err
	}
	qDir := shellQuote(instanceDir)
	var cmd string
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "start":
		cmd = composeMetaCommand(instanceDir, "up -d")
	case "stop":
		cmd = composeMetaCommand(instanceDir, "stop")
	case "restart":
		cmd = composeMetaCommand(instanceDir, "restart")
	case "uninstall":
		if removeVolumes {
			if err := validateRemovableInstanceDir(instanceDir); err != nil {
				return "", err
			}
			downCmd := composeMetaCommand(instanceDir, "down -v --remove-orphans")
			cmd = fmt.Sprintf("(%s) && rm -rf %s", downCmd, qDir)
		} else {
			downCmd := composeMetaCommand(instanceDir, "down --remove-orphans")
			cmd = fmt.Sprintf("(%s) && rm -rf %s/.opsx-prev %s/.opsx-compose.env %s/docker-compose.yml %s/docker-compose.yaml %s/compose.yml %s/compose.yaml", downCmd, qDir, qDir, qDir, qDir, qDir, qDir)
		}
	default:
		return "", fmt.Errorf("sshdeploy: unsupported compose action %q", action)
	}
	return cmd, nil
}

// RollbackCompose restores the previous compose snapshot from <instanceDir>/.opsx-prev
// and runs `docker compose up -d` to roll back an SSH-managed compose instance.
func (c *Client) RollbackCompose(ctx context.Context, instanceDir string) (string, error) {
	if c == nil || c.ssh == nil {
		return "", errors.New("sshdeploy: client is not connected")
	}
	if err := validateRemotePath(instanceDir); err != nil {
		return "", err
	}
	qDir := shellQuote(instanceDir)
	upCmd := composeMetaCommand(instanceDir, "up -d")
	cmd := fmt.Sprintf(`set -e; DIR=%s; %s; %s`, qDir, restorePrevReleaseScript(), upCmd)
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return redactText(out, c.password), fmt.Errorf("sshdeploy: rollback %s: %w (%s)", instanceDir, err, strings.TrimSpace(redactText(out, c.password)))
	}
	return redactText(out, c.password), nil
}

// RollbackAndVerify restores the last healthy compose snapshot, brings the
// previous release up, then re-checks the old readiness probe and runtime
// identity. A missing probe falls back to Compose runtime state and any
// declared container health. Success marks the restored release healthy.
func (c *Client) RollbackAndVerify(ctx context.Context, instanceDir string, health *HealthCheck) error {
	if c == nil || c.ssh == nil {
		return errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := c.RollbackCompose(ctx, instanceDir); err != nil {
		return err
	}
	if health == nil {
		loaded, err := c.readRestoredHealth(ctx, instanceDir)
		if err != nil {
			return err
		}
		health = loaded
	}
	if health != nil {
		if err := c.waitHealth(ctx, health, func(string, string) {}); err != nil {
			return fmt.Errorf("sshdeploy: rollback health: %w", err)
		}
	} else if err := c.verifyRollbackRuntime(ctx, instanceDir); err != nil {
		return err
	}
	if err := c.verifyRollbackIdentity(ctx, instanceDir); err != nil {
		return err
	}
	if health != nil {
		if err := c.verifyRollbackRuntime(ctx, instanceDir); err != nil {
			return err
		}
	}
	return c.markHealthyRelease(ctx, instanceDir)
}

func (c *Client) readRestoredHealth(ctx context.Context, instanceDir string) (*HealthCheck, error) {
	cmd := fmt.Sprintf(`if [ -f %s ]; then cat %s; fi`,
		shellQuote(path.Join(instanceDir, ".opsx-health.json")),
		shellQuote(path.Join(instanceDir, ".opsx-health.json")),
	)
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("sshdeploy: read restored health probe: %w (%s)", err, strings.TrimSpace(out))
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil, nil
	}
	var hc HealthCheck
	if err := json.Unmarshal([]byte(trimmed), &hc); err != nil {
		return nil, fmt.Errorf("sshdeploy: parse restored health probe: %w", err)
	}
	if strings.TrimSpace(hc.Type) == "" {
		return nil, nil
	}
	return &hc, nil
}

func (c *Client) verifyRollbackRuntime(ctx context.Context, instanceDir string) error {
	statuses, err := c.ComposeStatus(ctx, instanceDir)
	if err != nil {
		return fmt.Errorf("sshdeploy: rollback runtime: %w", err)
	}
	if len(statuses) == 0 {
		return errors.New("sshdeploy: rollback runtime: no compose containers")
	}
	for _, st := range statuses {
		if !strings.EqualFold(strings.TrimSpace(st.State), "running") {
			return fmt.Errorf("sshdeploy: rollback runtime: container %s state %s", st.Name, st.State)
		}
		if strings.Contains(strings.ToLower(st.Status), "unhealthy") {
			return fmt.Errorf("sshdeploy: rollback runtime: container %s is unhealthy", st.Name)
		}
	}
	return nil
}

func (c *Client) verifyRollbackIdentity(ctx context.Context, instanceDir string) error {
	cmd := fmt.Sprintf(
		`set -e; DIR=%s; if [ ! -f "$DIR/.opsx-images.json" ]; then exit 0; fi; cat "$DIR/.opsx-images.json"`,
		shellQuote(instanceDir),
	)
	out, err := c.RunPriv(ctx, cmd)
	if err != nil {
		return fmt.Errorf("sshdeploy: rollback identity: %w (%s)", err, strings.TrimSpace(out))
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil
	}
	var records []composeImageRecord
	if err := json.Unmarshal([]byte(trimmed), &records); err != nil {
		return fmt.Errorf("sshdeploy: rollback identity: parse image ids: %w", err)
	}
	for _, rec := range records {
		if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Image) == "" {
			continue
		}
		inspect := fmt.Sprintf("docker image inspect --format '{{.Id}}' %s", shellQuote(rec.Image))
		got, ierr := c.RunPriv(ctx, inspect)
		if ierr != nil {
			return fmt.Errorf("sshdeploy: rollback identity: inspect %s: %w (%s)", rec.Image, ierr, strings.TrimSpace(got))
		}
		if strings.TrimSpace(got) != rec.ID {
			return fmt.Errorf("sshdeploy: rollback identity: image %s id %s, want %s", rec.Image, strings.TrimSpace(got), rec.ID)
		}
	}
	return nil
}

// DockerInstallOptions configures online or offline Docker Engine installation
// over SSH.
type DockerInstallOptions struct {
	Mirror          string
	DataRoot        string
	RegistryMirrors []string
	LogMaxSize      string
	LogMaxFile      string
}

// InstallDockerOnline installs Docker Engine and the Docker Compose v2 plugin
// on the remote Linux host from a curated mirror, configures /etc/docker/daemon.json
// with dataRoot, and enables/starts docker.service.
func (c *Client) InstallDockerOnline(ctx context.Context, mirror, dataRoot string, emit func(string)) error {
	return c.InstallDockerOnlineWithOptions(ctx, DockerInstallOptions{
		Mirror:   mirror,
		DataRoot: dataRoot,
	}, emit)
}

// InstallDockerOnlineWithOptions installs Docker Engine + Compose v2 using a
// curated mirror and applies full daemon.json options (data-root, registry
// mirrors, log rotation). It adapts RPM repo baseurls for openEuler, Kylin V10,
// UOS, and Anolis/Alinux where raw $releasever is non-numeric.
func (c *Client) InstallDockerOnlineWithOptions(ctx context.Context, opts DockerInstallOptions, emit func(string)) error {
	if c == nil || c.ssh == nil {
		return errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m := strings.ToLower(strings.TrimSpace(opts.Mirror))
	if m == "" {
		m = "huaweicloud"
	}
	mirrorURL, ok := dockerMirrorURLs[m]
	if !ok {
		return fmt.Errorf("sshdeploy: unsupported docker mirror %q (want huaweicloud|aliyun|tencent|official)", opts.Mirror)
	}

	dr, err := normalizeDockerDataRoot(opts.DataRoot)
	if err != nil {
		return err
	}

	log := func(msg string) {
		if emit != nil {
			emit(redactText(msg, c.password))
		}
	}

	log(fmt.Sprintf("准备使用 %s 镜像源安装 Docker CE + Compose v2 (%s)", m, mirrorURL))

	installScript := fmt.Sprintf(`set -eu
ARCH_UNAME=$(uname -m)
if [ "$ARCH_UNAME" = "loongarch64" ] || [ "$ARCH_UNAME" = "loong64" ]; then
  if command -v apt-get >/dev/null 2>&1 && apt-cache show docker.io >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq docker.io
  elif command -v dnf >/dev/null 2>&1 && dnf info docker >/dev/null 2>&1; then
    dnf install -y docker
  else
    echo "loongarch64/loong64 暂未提供官方 Docker CE 在线源，请切换为 install_mode=offline 并导入离线静态包" >&2
    exit 1
  fi
elif command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  DISTRO=ubuntu
  if grep -qi '^ID=debian' /etc/os-release 2>/dev/null || grep -qi '^ID="debian"' /etc/os-release 2>/dev/null; then DISTRO=debian; fi
  curl -fsSL %s"/linux/${DISTRO}/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  CODENAME=$(. /etc/os-release && echo "${VERSION_CODENAME:-$UBUNTU_CODENAME}")
  ARCH=$(dpkg --print-architecture)
  echo "deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.asc] %s/linux/${DISTRO} ${CODENAME} stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM=yum
  if command -v dnf >/dev/null 2>&1; then PM=dnf; fi
  "$PM" install -y -q curl ca-certificates
  OS_ID=$(. /etc/os-release 2>/dev/null && echo "${ID:-}" | tr '[:upper:]' '[:lower:]')
  OS_VER=$(. /etc/os-release 2>/dev/null && echo "${VERSION_ID:-}")
  CENTOS_VER='$releasever'
  case "$OS_ID" in
    openeuler|kylin|uos|uniontechos)
      case "$OS_VER" in
        24.*|23.*|V11*) CENTOS_VER=9 ;;
        *) CENTOS_VER=8 ;;
      esac
      ;;
    anolis|alinux)
      case "$OS_VER" in
        23*|3*) CENTOS_VER=9 ;;
        *) CENTOS_VER=8 ;;
      esac
      ;;
  esac
  cat > /etc/yum.repos.d/docker-ce.repo <<EOF
[docker-ce-stable]
name=Docker CE Stable - \$basearch
baseurl=%s/linux/centos/${CENTOS_VER}/\$basearch/stable
enabled=1
gpgcheck=1
gpgkey=%s/linux/centos/gpg
EOF
  "$PM" install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
else
  echo "unsupported package manager: require apt-get, dnf or yum" >&2
  exit 1
fi`, shellQuote(mirrorURL), mirrorURL, mirrorURL, mirrorURL)

	out, err := c.RunPriv(ctx, installScript)
	emitLines(out, log)
	if err != nil {
		return fmt.Errorf("sshdeploy: install docker-ce: %w", err)
	}

	return c.writeDaemonJSONAndStart(ctx, dr, opts, log)
}

// InstallDockerOffline uploads a verified Docker static binary tarball
// (docker-<ver>-<arch>.tgz) over SSH, installs dockerd/containerd binaries
// under /usr/local/bin, writes systemd units and /etc/docker/daemon.json, and
// starts docker.service without internet access.
func (c *Client) InstallDockerOffline(ctx context.Context, art ArtifactUpload, opts DockerInstallOptions, emit func(string)) error {
	if c == nil || c.ssh == nil {
		return errors.New("sshdeploy: client is not connected")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if art.Open == nil || strings.TrimSpace(art.Name) == "" {
		return errors.New("sshdeploy: offline docker artifact is required")
	}
	dr, err := normalizeDockerDataRoot(opts.DataRoot)
	if err != nil {
		return err
	}
	log := func(msg string) {
		if emit != nil {
			emit(redactText(msg, c.password))
		}
	}

	remoteTar := path.Join("/tmp", "opsx-docker-offline-"+path.Base(strings.TrimSpace(art.Name)))
	log(fmt.Sprintf("上传离线 Docker 静态二进制包 %s -> %s", art.Name, remoteTar))
	rc, err := art.Open()
	if err != nil {
		return fmt.Errorf("sshdeploy: open offline docker artifact: %w", err)
	}
	_, upErr := c.UploadFile(ctx, remoteTar, rc, art.SHA256, 0o644)
	_ = rc.Close()
	if upErr != nil {
		return fmt.Errorf("sshdeploy: upload offline docker artifact: %w", upErr)
	}

	extractCmd := fmt.Sprintf(`set -eu
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD" %s' EXIT INT TERM
tar -xzf %s -C "$TMPD"
if [ -d "$TMPD/docker" ]; then
  install -m 0755 "$TMPD/docker"/* /usr/local/bin/
elif [ -d "$TMPD/bin" ]; then
  install -m 0755 "$TMPD/bin"/* /usr/local/bin/
else
  find "$TMPD" -maxdepth 2 -type f -perm -u+x -exec install -m 0755 {} /usr/local/bin/ \;
fi
if [ -x /usr/local/bin/containerd ] && [ ! -f /etc/systemd/system/containerd.service ]; then
  cat > /etc/systemd/system/containerd.service <<'EOF'
[Unit]
Description=containerd container runtime
After=network.target

[Service]
ExecStart=/usr/local/bin/containerd
Restart=always
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
fi
if [ ! -f /etc/systemd/system/docker.service ]; then
  cat > /etc/systemd/system/docker.service <<'EOF'
[Unit]
Description=Docker Application Container Engine
After=network-online.target containerd.service
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/local/bin/dockerd
ExecReload=/bin/kill -s HUP $MAINPID
TimeoutStartSec=0
RestartSec=2
Restart=always
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=infinity

[Install]
WantedBy=multi-user.target
EOF
fi
systemctl daemon-reload
if [ -f /etc/systemd/system/containerd.service ]; then systemctl enable --now containerd; fi
`, shellQuote(remoteTar), shellQuote(remoteTar))

	out, err := c.RunPriv(ctx, extractCmd)
	emitLines(out, log)
	if err != nil {
		return fmt.Errorf("sshdeploy: extract offline docker binaries: %w", err)
	}
	return c.writeDaemonJSONAndStart(ctx, dr, opts, log)
}

func normalizeDockerDataRoot(dataRoot string) (string, error) {
	dr := strings.TrimSpace(dataRoot)
	if dr == "" {
		dr = "/data/docker"
	}
	if err := validateRemotePath(dr); err != nil {
		return "", err
	}
	if !strings.HasPrefix(dr, "/") || strings.ContainsAny(dr, " \t;") {
		return "", fmt.Errorf("sshdeploy: invalid docker dataRoot %q", dataRoot)
	}
	return dr, nil
}

func (c *Client) writeDaemonJSONAndStart(ctx context.Context, dr string, opts DockerInstallOptions, log func(string)) error {
	maxSize := strings.TrimSpace(opts.LogMaxSize)
	if maxSize == "" {
		maxSize = "100m"
	}
	maxFile := strings.TrimSpace(opts.LogMaxFile)
	if maxFile == "" {
		maxFile = "3"
	}
	daemonCfg := map[string]any{
		"data-root":  dr,
		"log-driver": "json-file",
		"log-opts": map[string]string{
			"max-size": maxSize,
			"max-file": maxFile,
		},
	}
	if len(opts.RegistryMirrors) > 0 {
		daemonCfg["registry-mirrors"] = opts.RegistryMirrors
	}
	daemonBytes, err := json.MarshalIndent(daemonCfg, "", "  ")
	if err != nil {
		return fmt.Errorf("sshdeploy: marshal daemon.json: %w", err)
	}
	daemonBytes = append(daemonBytes, '\n')

	if _, err := c.RunPriv(ctx, fmt.Sprintf("mkdir -p %s /etc/docker && chmod 711 %s", shellQuote(dr), shellQuote(dr))); err != nil {
		return fmt.Errorf("sshdeploy: create docker dirs: %w", err)
	}
	if _, err := c.UploadFile(ctx, "/etc/docker/daemon.json", strings.NewReader(string(daemonBytes)), "", 0o644); err != nil {
		return fmt.Errorf("sshdeploy: write /etc/docker/daemon.json: %w", err)
	}
	log("已写入 /etc/docker/daemon.json")

	startOut, err := c.RunPriv(ctx, "systemctl daemon-reload && systemctl enable --now docker && systemctl restart docker")
	emitLines(startOut, log)
	if err != nil {
		return fmt.Errorf("sshdeploy: start docker service: %w", err)
	}

	verCmd := `DVER=$(docker info --format '{{.ServerVersion}}' 2>/dev/null) && CVER=$(docker compose version --short 2>/dev/null) && printf '%s\n%s\n' "$DVER" "$CVER"`
	verOut, err := c.RunPriv(ctx, verCmd)
	if err != nil {
		return fmt.Errorf("sshdeploy: verify docker installation: %w (%s)", err, strings.TrimSpace(verOut))
	}
	lines := strings.Split(strings.TrimSpace(verOut), "\n")
	if len(lines) >= 2 {
		log(fmt.Sprintf("Docker %s / Compose %s 安装并启动完成", strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1])))
	} else {
		log("Docker 安装并启动完成")
	}
	return nil
}

func emitLines(out string, emit func(string)) {
	if emit == nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			emit(s)
		}
	}
}

func parseOctalMode(raw string, fallback os.FileMode) os.FileMode {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fallback
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v == 0 {
		return fallback
	}
	return os.FileMode(v).Perm()
}

func isImageTarball(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".tar") ||
		strings.HasSuffix(lower, ".tar.gz") ||
		strings.HasSuffix(lower, ".tgz") ||
		strings.HasSuffix(lower, ".tar.xz") ||
		strings.HasSuffix(lower, ".tar.zst")
}
