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

//go:build linux

package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ErrUnsupportedPlatform is returned by systemd modules on platforms
// without systemd. It is declared on every platform so tests compile
// everywhere.
var ErrUnsupportedPlatform = errors.New("task: systemd is not supported on this platform")

// systemctlFn runs systemctl with the given arguments and returns its
// combined output. It is a package variable so tests can mock it.
var systemctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
}

type systemdModule struct{ action string }

// NewSystemd returns the systemd.<action> module for action start, stop
// or restart; any other action panics. Args: {"unit"}. The unit prefix
// is enforced by Registry.CheckPolicy, not by the module. Result:
// {"unit","action"}.
func NewSystemd(action string) Module {
	switch action {
	case "start", "stop", "restart":
	default:
		panic(fmt.Sprintf("task: invalid systemd action %q", action))
	}
	return systemdModule{action: action}
}

func (s systemdModule) Name() string { return "systemd." + s.action }

func (systemdModule) DefaultTimeout() time.Duration { return 2 * time.Minute }

func (s systemdModule) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a struct {
		Unit string `json:"unit"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("%s: parse args: %w", s.Name(), err)
	}
	if a.Unit == "" {
		return nil, fmt.Errorf("%s: unit is required", s.Name())
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out, err := systemctlFn(ctx, s.action, a.Unit)
	if emit != nil {
		for _, line := range strings.Split(strings.TrimRight(string(out), "\r\n"), "\n") {
			if line != "" {
				emit(line)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", s.Name(), a.Unit, err)
	}
	return json.Marshal(struct {
		Unit   string `json:"unit"`
		Action string `json:"action"`
	}{Unit: a.Unit, Action: s.action})
}
