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
	"runtime"
	"slices"
	"testing"
	"time"
)

// TestSystemdUnitPrefixEnforced verifies the Registry policy gate for
// systemd modules: units without the configured prefix are denied,
// prefixed units pass. The modules themselves do not re-check.
func TestSystemdUnitPrefixEnforced(t *testing.T) {
	r := NewRegistry("manage", nil, nil, "opsx-")
	actions := []string{"start", "stop", "restart"}
	for _, action := range actions {
		r.Register(NewSystemd(action))
	}
	denied := mustArgs(t, map[string]string{"unit": "nginx.service"})
	allowed := mustArgs(t, map[string]string{"unit": "opsx-x.service"})
	for _, action := range actions {
		name := "systemd." + action
		if err := r.CheckPolicy(name, denied); !errors.Is(err, ErrPolicyDenied) {
			t.Errorf("CheckPolicy(%s, nginx.service) = %v, want ErrPolicyDenied", name, err)
		}
		if err := r.CheckPolicy(name, allowed); err != nil {
			t.Errorf("CheckPolicy(%s, opsx-x.service) = %v, want nil", name, err)
		}
		if _, err := r.Get(name); err != nil {
			t.Errorf("Get(%s): %v", name, err)
		}
	}
}

func TestSystemdAction(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd execution is linux-only")
	}
	for _, action := range []string{"start", "stop", "restart"} {
		t.Run(action, func(t *testing.T) {
			orig := systemctlFn
			t.Cleanup(func() { systemctlFn = orig })
			var gotArgs []string
			systemctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
				gotArgs = append([]string(nil), args...)
				return []byte("mock systemctl output\n"), nil
			}

			m := NewSystemd(action)
			if m.Name() != "systemd."+action {
				t.Errorf("Name = %q, want systemd.%s", m.Name(), action)
			}
			if m.DefaultTimeout() != 2*time.Minute {
				t.Errorf("DefaultTimeout = %v, want 2m", m.DefaultTimeout())
			}
			var lines []string
			raw, err := m.Execute(context.Background(), mustArgs(t, map[string]string{"unit": "opsx-x.service"}), func(line string) {
				lines = append(lines, line)
			})
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if want := []string{action, "opsx-x.service"}; !slices.Equal(gotArgs, want) {
				t.Errorf("systemctl args = %q, want %q", gotArgs, want)
			}
			var res struct {
				Unit   string `json:"unit"`
				Action string `json:"action"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				t.Fatalf("unmarshal result: %v", err)
			}
			if res.Unit != "opsx-x.service" || res.Action != action {
				t.Errorf("result = %+v, want unit opsx-x.service action %s", res, action)
			}
			if len(lines) != 1 || lines[0] != "mock systemctl output" {
				t.Errorf("emitted %q, want [mock systemctl output]", lines)
			}
		})
	}

	t.Run("systemctl failure", func(t *testing.T) {
		orig := systemctlFn
		t.Cleanup(func() { systemctlFn = orig })
		systemctlFn = func(ctx context.Context, args ...string) ([]byte, error) {
			return []byte("boom\n"), errors.New("exit status 1")
		}
		if _, err := NewSystemd("start").Execute(context.Background(), mustArgs(t, map[string]string{"unit": "opsx-x.service"}), nil); err == nil {
			t.Fatal("systemctl failure should fail the step")
		}
	})

	t.Run("missing unit", func(t *testing.T) {
		if _, err := NewSystemd("start").Execute(context.Background(), mustArgs(t, map[string]string{}), nil); err == nil {
			t.Fatal("missing unit should fail")
		}
	})
}

func TestSystemdUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("unsupported-platform path only exists on non-linux")
	}
	for _, action := range []string{"start", "stop", "restart"} {
		m := NewSystemd(action)
		_, err := m.Execute(context.Background(), mustArgs(t, map[string]string{"unit": "opsx-x.service"}), nil)
		if !errors.Is(err, ErrUnsupportedPlatform) {
			t.Errorf("%s Execute = %v, want ErrUnsupportedPlatform", m.Name(), err)
		}
	}
}
