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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// dockerLoginFn authenticates against registry server using an isolated
// DOCKER_CONFIG directory so credentials never touch /root/.docker/config.json.
var dockerLoginFn = func(ctx context.Context, configDir, server, username, password string) error {
	cmd := exec.CommandContext(ctx, "docker", "--config", configDir, "login", server, "-u", username, "--password-stdin")
	cmd.Stdin = strings.NewReader(password)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if password != "" {
			msg = strings.ReplaceAll(msg, password, "***")
		}
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// dockerPullFn pulls an image reference using an optional isolated DOCKER_CONFIG
// directory and returns its combined output.
var dockerPullFn = func(ctx context.Context, configDir, image string) (string, error) {
	args := []string{"pull", image}
	if configDir != "" {
		args = []string{"--config", configDir, "pull", image}
	}
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		if text != "" {
			return text, fmt.Errorf("%w: %s", err, text)
		}
		return text, err
	}
	return text, nil
}

type dockerPull struct{}

// NewDockerPull returns the docker.pull module. Args:
// {"image","registry_server"?,"username"?,"password"?}.
// When username/password are provided, it logs in inside an ephemeral 0700
// directory that is removed immediately after the pull completes.
func NewDockerPull() Module { return dockerPull{} }

func (dockerPull) Name() string { return "docker.pull" }

func (dockerPull) DefaultTimeout() time.Duration { return 10 * time.Minute }

func (dockerPull) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Image          string `json:"image"`
		RegistryServer string `json:"registry_server"`
		Username       string `json:"username"`
		Password       string `json:"password"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("docker.pull: parse args: %w", err)
	}
	a.Image = strings.TrimSpace(a.Image)
	if a.Image == "" {
		return nil, fmt.Errorf("docker.pull: image is required")
	}
	if strings.HasPrefix(a.Image, "-") || strings.ContainsAny(a.Image, " \t\r\n") {
		return nil, fmt.Errorf("docker.pull: invalid image reference %q", a.Image)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	configDir := ""
	if a.Username != "" || a.Password != "" {
		server := strings.TrimSpace(a.RegistryServer)
		if server == "" {
			server = imageRegistryHost(a.Image)
		}
		if server == "" || strings.HasPrefix(server, "-") || strings.ContainsAny(server, " \t\r\n") {
			return nil, fmt.Errorf("docker.pull: invalid registry_server %q", server)
		}
		tmpDir, err := os.MkdirTemp("", "opsx-docker-cfg-*")
		if err != nil {
			return nil, fmt.Errorf("docker.pull: create temp config dir: %w", err)
		}
		_ = os.Chmod(tmpDir, 0o700)
		defer os.RemoveAll(tmpDir)
		configDir = tmpDir

		if emit != nil {
			emit(fmt.Sprintf("docker login %s (user=%s, ephemeral config)", server, a.Username))
		}
		if err := dockerLoginFn(ctx, configDir, server, a.Username, a.Password); err != nil {
			return nil, fmt.Errorf("docker.pull: login %s: %w", server, err)
		}
	}

	if emit != nil {
		emit("docker pull " + a.Image)
	}
	out, err := dockerPullFn(ctx, configDir, a.Image)
	if emit != nil && out != "" {
		for _, line := range bytes.Split([]byte(out), []byte("\n")) {
			s := strings.TrimSpace(string(line))
			if s == "" {
				continue
			}
			if a.Password != "" {
				s = strings.ReplaceAll(s, a.Password, "***")
			}
			emit(s)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("docker.pull: %w", err)
	}
	return json.Marshal(struct {
		Image  string `json:"image"`
		Pulled bool   `json:"pulled"`
	}{Image: a.Image, Pulled: true})
}

// imageRegistryHost extracts the registry host from an OCI image reference
// (e.g. "swr.cn-north-4.myhuaweicloud.com/org/app:1.0" -> "swr.cn-north-4.myhuaweicloud.com").
func imageRegistryHost(ref string) string {
	slash := strings.IndexByte(ref, '/')
	if slash <= 0 {
		return "docker.io"
	}
	first := ref[:slash]
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return first
	}
	return "docker.io"
}
