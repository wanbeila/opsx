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
	"errors"
	"slices"
	"testing"
	"time"
)

// stubDockerLoad installs a recording mock for dockerLoadFn and
// returns the slice collecting the paths it was called with.
func stubDockerLoad(t *testing.T, fn func(ctx context.Context, path string) error) *[]string {
	t.Helper()
	var paths []string
	orig := dockerLoadFn
	dockerLoadFn = func(ctx context.Context, path string) error {
		paths = append(paths, path)
		if fn != nil {
			return fn(ctx, path)
		}
		return nil
	}
	t.Cleanup(func() { dockerLoadFn = orig })
	return &paths
}

// dockerLoadResult decodes a docker.load result.
func dockerLoadResult(t *testing.T, raw json.RawMessage) (path string, loaded bool) {
	t.Helper()
	var res struct {
		Path   string `json:"path"`
		Loaded bool   `json:"loaded"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("unmarshal docker.load result: %v", err)
	}
	return res.Path, res.Loaded
}

func TestDockerLoad(t *testing.T) {
	m := NewDockerLoad()
	if m.Name() != "docker.load" {
		t.Errorf("Name = %q, want docker.load", m.Name())
	}
	if m.DefaultTimeout() != 10*time.Minute {
		t.Errorf("DefaultTimeout = %v, want 10m", m.DefaultTimeout())
	}

	stubBaselineLinux(t)
	paths := stubDockerLoad(t, nil)

	const image = "/opt/opsx/apps/redis/releases/v1/images/redis.tar"
	args := mustArgs(t, map[string]string{"path": image})
	var lines []string
	raw, err := m.Execute(context.Background(), args, func(line string) {
		lines = append(lines, line)
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	// The mock stands in for `docker load -i <path>`: it must be
	// invoked exactly once with the requested image path.
	if want := []string{image}; !slices.Equal(*paths, want) {
		t.Errorf("docker load calls = %q, want %q", *paths, want)
	}
	if path, loaded := dockerLoadResult(t, raw); path != image || !loaded {
		t.Errorf("result = (%q, %v), want (%q, true)", path, loaded, image)
	}
	if len(lines) == 0 {
		t.Error("emitted no progress lines, want the load command reported")
	}

	t.Run("missing path fails before docker", func(t *testing.T) {
		*paths = nil
		if _, err := m.Execute(context.Background(), mustArgs(t, map[string]string{}), nil); err == nil {
			t.Fatal("missing path should fail")
		}
		if len(*paths) != 0 {
			t.Errorf("docker load calls = %q, want none", *paths)
		}
	})

	t.Run("flag-like path fails before docker", func(t *testing.T) {
		*paths = nil
		if _, err := m.Execute(context.Background(), mustArgs(t, map[string]string{"path": "--evil"}), nil); err == nil {
			t.Fatal("path starting with '-' should fail")
		}
		if len(*paths) != 0 {
			t.Errorf("docker load calls = %q, want none", *paths)
		}
	})

	t.Run("malformed args fail", func(t *testing.T) {
		if _, err := m.Execute(context.Background(), json.RawMessage(`{`), nil); err == nil {
			t.Fatal("malformed args should fail")
		}
	})

	t.Run("cancelled context fails before docker", func(t *testing.T) {
		*paths = nil
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := m.Execute(ctx, args, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("Execute = %v, want context.Canceled", err)
		}
		if len(*paths) != 0 {
			t.Errorf("docker load calls = %q, want none", *paths)
		}
	})
}

func TestDockerLoadFailure(t *testing.T) {
	stubBaselineLinux(t)
	loadErr := errors.New("exit status 1")
	paths := stubDockerLoad(t, func(context.Context, string) error { return loadErr })

	const image = "/opt/opsx/apps/redis/releases/v1/images/redis.tar"
	args := mustArgs(t, map[string]string{"path": image})
	_, err := NewDockerLoad().Execute(context.Background(), args, nil)
	if !errors.Is(err, loadErr) {
		t.Fatalf("Execute = %v, want wrapped %v", err, loadErr)
	}
	if want := []string{image}; !slices.Equal(*paths, want) {
		t.Errorf("docker load calls = %q, want %q", *paths, want)
	}
}

func TestDockerLoadUnsupportedPlatform(t *testing.T) {
	orig := baselineGOOS
	baselineGOOS = "windows"
	t.Cleanup(func() { baselineGOOS = orig })
	paths := stubDockerLoad(t, nil)

	args := mustArgs(t, map[string]string{"path": "/opt/opsx/apps/redis/releases/v1/images/redis.tar"})
	if _, err := NewDockerLoad().Execute(context.Background(), args, nil); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Errorf("Execute = %v, want ErrUnsupportedPlatform", err)
	}
	if len(*paths) != 0 {
		t.Errorf("docker load calls = %q, want none on unsupported platform", *paths)
	}
}
