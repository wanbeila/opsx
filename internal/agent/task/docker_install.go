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

package task

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DockerInstallArgs configures the docker.install module.
type DockerInstallArgs struct {
	Mirror          string   `json:"mirror"`
	DataRoot        string   `json:"data_root"`
	RegistryMirrors []string `json:"registry_mirrors"`
	LogMaxSize      string   `json:"log_max_size"`
	LogMaxFile      any      `json:"log_max_file"`
}

var dockerMirrorURLs = map[string]string{
	"huaweicloud": "https://mirrors.huaweicloud.com/docker-ce",
	"aliyun":      "https://mirrors.aliyun.com/docker-ce",
	"tencent":     "https://mirrors.cloud.tencent.com/docker-ce",
	"official":    "https://download.docker.com",
}

var logSizeRe = regexp.MustCompile(`^[0-9]+[kmgKMG]?$`)

// dockerInstallFn executes the Linux Docker Engine + Compose v2 installation.
// Overridden in tests.
var dockerInstallFn = linuxInstallDocker

type dockerInstall struct{}

// NewDockerInstall returns the docker.install module that installs Docker CE
// and the docker compose v2 plugin from a curated repository mirror, writes
// /etc/docker/daemon.json, and starts docker.service.
func NewDockerInstall() Module { return dockerInstall{} }

func (dockerInstall) Name() string { return "docker.install" }

func (dockerInstall) DefaultTimeout() time.Duration { return 15 * time.Minute }

func (dockerInstall) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a DockerInstallArgs
	if len(args) > 0 && string(args) != "null" {
		if err := json.Unmarshal(args, &a); err != nil {
			return nil, fmt.Errorf("docker.install: parse args: %w", err)
		}
	}
	mirror := strings.ToLower(strings.TrimSpace(a.Mirror))
	if mirror == "" {
		mirror = "huaweicloud"
	}
	mirrorURL, ok := dockerMirrorURLs[mirror]
	if !ok {
		return nil, fmt.Errorf("docker.install: unsupported mirror %q (want huaweicloud|aliyun|tencent|official)", mirror)
	}
	dataRoot := strings.TrimSpace(a.DataRoot)
	if dataRoot == "" {
		dataRoot = "/data/docker"
	}
	if !strings.HasPrefix(dataRoot, "/") || strings.ContainsAny(dataRoot, " \t\r\n;") {
		return nil, fmt.Errorf("docker.install: invalid data_root %q", dataRoot)
	}
	logMaxSize := strings.TrimSpace(a.LogMaxSize)
	if logMaxSize == "" {
		logMaxSize = "100m"
	}
	if !logSizeRe.MatchString(logMaxSize) {
		return nil, fmt.Errorf("docker.install: invalid log_max_size %q", logMaxSize)
	}
	logMaxFile := "3"
	switch v := a.LogMaxFile.(type) {
	case float64:
		if v >= 1 && v <= 100 {
			logMaxFile = strconv.Itoa(int(v))
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 && n <= 100 {
			logMaxFile = strconv.Itoa(n)
		}
	}
	var mirrors []string
	for _, m := range a.RegistryMirrors {
		m = strings.TrimSpace(m)
		if m != "" {
			mirrors = append(mirrors, m)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	dockerVer, composeVer, err := dockerInstallFn(ctx, mirror, mirrorURL, dataRoot, mirrors, logMaxSize, logMaxFile, emit)
	if err != nil {
		return nil, fmt.Errorf("docker.install: %w", err)
	}
	return json.Marshal(struct {
		Mirror         string `json:"mirror"`
		DataRoot       string `json:"data_root"`
		DockerVersion  string `json:"docker_version"`
		ComposeVersion string `json:"compose_version"`
	}{
		Mirror:         mirror,
		DataRoot:       dataRoot,
		DockerVersion:  dockerVer,
		ComposeVersion: composeVer,
	})
}

func linuxInstallDocker(
	ctx context.Context,
	mirror, mirrorURL, dataRoot string,
	registryMirrors []string,
	logMaxSize, logMaxFile string,
	emit func(line string),
) (string, string, error) {
	log := func(msg string) {
		if emit != nil {
			emit(msg)
		}
	}
	runShell := func(script string) error {
		cmd := exec.CommandContext(ctx, "sh", "-eu", "-c", script)
		out, err := cmd.CombinedOutput()
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if s := strings.TrimSpace(line); s != "" {
				log(s)
			}
		}
		return err
	}

	log(fmt.Sprintf("准备使用 %s 镜像源安装 Docker CE + Compose v2 (%s)", mirror, mirrorURL))

	if _, err := exec.LookPath("apt-get"); err == nil {
		distro := detectDebDistro()
		script := fmt.Sprintf(`
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg
install -m 0755 -d /etc/apt/keyrings
curl -fsSL "%s/linux/%s/gpg" -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
CODENAME=$(. /etc/os-release && echo "${VERSION_CODENAME:-$UBUNTU_CODENAME}")
ARCH=$(dpkg --print-architecture)
echo "deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.asc] %s/linux/%s ${CODENAME} stable" > /etc/apt/sources.list.d/docker.list
apt-get update -qq
apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
`, mirrorURL, distro, mirrorURL, distro)
		if err := runShell(script); err != nil {
			return "", "", fmt.Errorf("apt 安装 docker-ce 失败: %w", err)
		}
	} else if pkgMgr := detectRPMPkgMgr(); pkgMgr != "" {
		script := fmt.Sprintf(`
ARCH_UNAME=$(uname -m)
if [ "$ARCH_UNAME" = "loongarch64" ] || [ "$ARCH_UNAME" = "loong64" ]; then
  if %s info docker >/dev/null 2>&1; then
    %s install -y docker
  else
    echo "loongarch64/loong64 暂未提供官方 Docker CE 在线源，请使用离线静态包方式安装 Docker" >&2
    exit 1
  fi
else
  %s install -y -q curl ca-certificates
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
  %s install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
`, pkgMgr, pkgMgr, pkgMgr, mirrorURL, mirrorURL, pkgMgr)
		if err := runShell(script); err != nil {
			return "", "", fmt.Errorf("%s 安装 docker-ce 失败: %w", pkgMgr, err)
		}
	} else {
		return "", "", fmt.Errorf("未检测到 apt-get / dnf / yum 包管理器，请使用离线静态包方式安装 Docker")
	}

	if err := os.MkdirAll(dataRoot, 0o711); err != nil {
		return "", "", fmt.Errorf("创建 data-root 目录 %s 失败: %w", dataRoot, err)
	}
	if err := writeDockerDaemonJSON("/etc/docker/daemon.json", dataRoot, registryMirrors, logMaxSize, logMaxFile); err != nil {
		return "", "", err
	}
	log("已写入 /etc/docker/daemon.json")

	if err := runShell("systemctl daemon-reload && systemctl enable --now docker && systemctl restart docker"); err != nil {
		return "", "", fmt.Errorf("启动 docker 服务失败: %w", err)
	}

	verOut, err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("验证 docker info 失败: %w (%s)", err, strings.TrimSpace(string(verOut)))
	}
	dockerVer := strings.TrimSpace(string(verOut))
	compOut, err := exec.CommandContext(ctx, "docker", "compose", "version", "--short").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("验证 docker compose 失败: %w (%s)", err, strings.TrimSpace(string(compOut)))
	}
	composeVer := strings.TrimSpace(string(compOut))
	log(fmt.Sprintf("Docker %s / Compose %s 安装并启动完成", dockerVer, composeVer))
	return dockerVer, composeVer, nil
}

func detectDebDistro() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "ubuntu"
	}
	text := strings.ToLower(string(data))
	if strings.Contains(text, "id=debian") || strings.Contains(text, `id="debian"`) {
		return "debian"
	}
	return "ubuntu"
}

func detectRPMPkgMgr() string {
	if _, err := exec.LookPath("dnf"); err == nil {
		return "dnf"
	}
	if _, err := exec.LookPath("yum"); err == nil {
		return "yum"
	}
	return ""
}

func writeDockerDaemonJSON(path, dataRoot string, registryMirrors []string, logMaxSize, logMaxFile string) error {
	cfg := map[string]any{}
	if existing, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(existing, &cfg)
	}
	cfg["data-root"] = dataRoot
	cfg["log-driver"] = "json-file"
	cfg["log-opts"] = map[string]string{
		"max-size": logMaxSize,
		"max-file": logMaxFile,
	}
	if len(registryMirrors) > 0 {
		cfg["registry-mirrors"] = registryMirrors
	}
	blob, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("编码 daemon.json 失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("创建 %s 目录失败: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, append(blob, '\n'), 0o644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return nil
}
