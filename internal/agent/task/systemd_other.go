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

//go:build !linux

package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ErrUnsupportedPlatform is returned by systemd modules on platforms
// without systemd.
var ErrUnsupportedPlatform = errors.New("task: systemd is not supported on this platform")

// systemctlFn mirrors the Linux injection point so tests compile on
// every platform; it is never called on non-Linux systems.
var systemctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
	return nil, ErrUnsupportedPlatform
}

type systemdModule struct{ action string }

// NewSystemd returns the systemd.<action> module for action start, stop
// or restart; any other action panics. On non-Linux platforms Execute
// always returns ErrUnsupportedPlatform.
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

func (systemdModule) Execute(context.Context, json.RawMessage, func(line string)) (json.RawMessage, error) {
	return nil, ErrUnsupportedPlatform
}
