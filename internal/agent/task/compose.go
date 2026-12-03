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
	"regexp"
	"strings"
	"time"
)

// composeCmdFn runs docker with the given arguments and returns its combined
// output together with any error. It is a package variable so tests can mock
// the docker invocation.
var composeCmdFn = func(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// composeProjectRe allows alphanumerics, '-' and '_', and requires a
// leading alphanumeric so the project name can never be parsed as a
// docker flag; whitespace and shell metacharacters are excluded.
var composeProjectRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

type composeModule struct{ action string }

// NewComposeUp returns the compose.up module. Args: {"project","file"}:
// project is the compose project name (the deployment instance name),
// file is the compose file path (its writable-prefix policy is enforced
// by Registry.CheckPolicy, not here). It runs
// docker compose -p <project> -f <file> up -d.
// Result: {"project","up":true}. On non-Linux platforms Execute returns
// ErrUnsupportedPlatform.
func NewComposeUp() Module { return composeModule{action: "up"} }

// NewComposeDown returns the compose.down module. Args: {"project","file"}
// like compose.up. It runs docker compose -p <project> -f <file> down.
// Result: {"project","down":true}. On non-Linux platforms Execute returns
// ErrUnsupportedPlatform.
func NewComposeDown() Module { return composeModule{action: "down"} }

func (m composeModule) Name() string { return "compose." + m.action }

func (composeModule) DefaultTimeout() time.Duration { return 10 * time.Minute }

func (m composeModule) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	if baselineGOOS != "linux" {
		return nil, ErrUnsupportedPlatform
	}
	var a struct {
		Project string `json:"project"`
		File    string `json:"file"`
		Volumes bool   `json:"volumes,omitempty"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("%s: parse args: %w", m.Name(), err)
	}
	if !composeProjectRe.MatchString(a.Project) {
		return nil, fmt.Errorf("%s: invalid project name %q (want alphanumerics, '-' and '_', starting with an alphanumeric)", m.Name(), a.Project)
	}
	if a.File == "" {
		return nil, fmt.Errorf("%s: file is required", m.Name())
	}
	// A leading '-' would let the path be parsed as a docker flag.
	if strings.HasPrefix(a.File, "-") {
		return nil, fmt.Errorf("%s: invalid file %q (must not start with '-')", m.Name(), a.File)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmdArgs := []string{"compose", "-p", a.Project, "-f", a.File, m.action}
	if m.action == "up" {
		cmdArgs = append(cmdArgs, "-d")
	} else if m.action == "down" && a.Volumes {
		cmdArgs = append(cmdArgs, "-v")
	}
	if emit != nil {
		emit("docker " + strings.Join(cmdArgs, " "))
	}
	if err := composeCmdFn(ctx, cmdArgs...); err != nil {
		return nil, fmt.Errorf("%s %s: %w", m.Name(), a.Project, err)
	}
	if m.action == "up" {
		return json.Marshal(struct {
			Project string `json:"project"`
			Up      bool   `json:"up"`
		}{Project: a.Project, Up: true})
	}
	return json.Marshal(struct {
		Project string `json:"project"`
		Down    bool   `json:"down"`
	}{Project: a.Project, Down: true})
}
