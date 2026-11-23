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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// TestLoadFromDiskRefused fails if a path, present or missing, is accepted
// or reported as anything other than a refusal to load code from disk.
func TestLoadFromDiskRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "extra.so")
	if err := os.WriteFile(path, []byte("not a plugin"), 0o644); err != nil {
		t.Fatalf("write plugin file: %v", err)
	}
	for _, p := range []string{path, filepath.Join(t.TempDir(), "missing.so")} {
		err := LoadFromDisk(p)
		if err == nil || err.Error() != "不从磁盘加载代码" {
			t.Fatalf("LoadFromDisk(%q) = %v, want 不从磁盘加载代码", p, err)
		}
	}
}

// TestUnknownModuleDoesNotRun fails if extra.thing resolves, or if the
// executor runs its stand-in module for that name.
func TestUnknownModuleDoesNotRun(t *testing.T) {
	standIn := &testModule{name: "extra.thing", timeout: time.Second}
	reg := NewRegistry("manage", nil, nil, "")
	if _, err := reg.Must("extra.thing"); err == nil || !strings.Contains(err.Error(), "未知模块") {
		t.Fatalf("Must(extra.thing) = %v, want 未知模块", err)
	}

	ex := NewExecutor(reg, t.TempDir(), 1, slog.New(slog.NewTextHandler(io.Discard, nil)))
	err := ex.Run(context.Background(), &agentv1.TaskSpec{
		TaskId: "unknown-mod",
		Steps: []*agentv1.Step{{
			Id:     "s1",
			Module: "extra.thing",
			Args:   json.RawMessage(`{}`),
		}},
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "未知模块") {
		t.Fatalf("Run = %v, want 未知模块", err)
	}
	if standIn.Calls() != 0 {
		t.Fatalf("executor stand-in calls = %d, want 0", standIn.Calls())
	}
}

// TestRegisteredModuleStillRuns fails if Must does not hand back the
// module that was registered under that name, or if the executor skips it.
func TestRegisteredModuleStillRuns(t *testing.T) {
	mod := &testModule{name: "probe.ready", timeout: time.Second}
	reg := NewRegistry("manage", nil, nil, "")
	reg.Register(mod)

	got, err := reg.Must("probe.ready")
	if err != nil {
		t.Fatalf("Must(probe.ready) = %v", err)
	}
	if got != mod {
		t.Fatalf("Must(probe.ready) = %T, want the registered module", got)
	}

	ex := NewExecutor(reg, t.TempDir(), 1, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := ex.Run(context.Background(), &agentv1.TaskSpec{
		TaskId: "known-mod",
		Steps: []*agentv1.Step{{
			Id:     "s1",
			Module: "probe.ready",
			Args:   json.RawMessage(`{}`),
		}},
	}, nil); err != nil {
		t.Fatalf("Run = %v", err)
	}
	if mod.Calls() != 1 {
		t.Fatalf("module calls = %d, want 1", mod.Calls())
	}
}
