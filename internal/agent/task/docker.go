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
	"os/exec"
	"strings"
	"time"
)

// dockerLoadFn runs `docker load -i <path>` and reports the command's
// failure (including its combined output). It is a package variable so
// tests can mock the docker invocation.
var dockerLoadFn = func(ctx context.Context, path string) error {
	out, err := exec.CommandContext(ctx, "docker", "load", "-i", path).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

type dockerLoad struct{}

// NewDockerLoad returns the docker.load module. Args: {"path"}: path
// is an image tarball previously fetched under a writable path (the
// writable-prefix policy is enforced by Registry.CheckPolicy, not
// here). It imports the image with `docker load -i <path>`. Result:
// {"path","loaded"}. On non-Linux platforms Execute returns
// ErrUnsupportedPlatform.
func NewDockerLoad() Module { return dockerLoad{} }

func (dockerLoad) Name() string { return "docker.load" }

func (dockerLoad) DefaultTimeout() time.Duration { return 10 * time.Minute }

func (dockerLoad) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("docker.load: parse args: %w", err)
	}
	if a.Path == "" {
		return nil, fmt.Errorf("docker.load: path is required")
	}
	// A leading '-' would let the path be parsed as a docker flag.
	if strings.HasPrefix(a.Path, "-") {
		return nil, fmt.Errorf("docker.load: invalid path %q (must not start with '-')", a.Path)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if emit != nil {
		emit("docker load -i " + a.Path)
	}
	if err := dockerLoadFn(ctx, a.Path); err != nil {
		return nil, fmt.Errorf("docker.load: %w", err)
	}
	return json.Marshal(struct {
		Path   string `json:"path"`
		Loaded bool   `json:"loaded"`
	}{Path: a.Path, Loaded: true})
}
