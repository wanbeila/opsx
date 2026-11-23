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
	"strings"
	"testing"
)

func TestAdhocDisabledByDefault(t *testing.T) {
	called := false
	m := newCommandModule(CommandPolicy{}, func(context.Context, []string, func(string)) (json.RawMessage, error) {
		called = true
		return json.RawMessage(`{"exit_code":0}`), nil
	})
	_, err := m.Execute(context.Background(), json.RawMessage(`{"argv":["df","-h"],"approved":true}`), nil)
	if err == nil || !strings.Contains(err.Error(), "临时命令已关闭") {
		t.Fatalf("err = %v, want 临时命令已关闭", err)
	}
	if !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("err = %v, want ErrPolicyDenied so ReportPolicyDenial runs", err)
	}
	if called {
		t.Fatal("executor was called")
	}
}

func TestShellNeverRuns(t *testing.T) {
	shells := []string{"bash", "/bin/bash", `C:\Windows\System32\cmd.exe`, "powershell.exe", "SH"}
	for _, argv0 := range shells {
		called := false
		m := newCommandModule(CommandPolicy{
			Enabled:           true,
			ReadonlyAllowlist: []string{"bash", "cmd", "powershell", "sh"},
		}, func(context.Context, []string, func(string)) (json.RawMessage, error) {
			called = true
			return json.RawMessage(`{"exit_code":0}`), nil
		})
		raw, err := json.Marshal(CommandArgs{Argv: []string{argv0, "-c", "id"}, Approved: true})
		if err != nil {
			t.Fatal(err)
		}
		_, err = m.Execute(context.Background(), raw, nil)
		if err == nil || !strings.Contains(err.Error(), "不通过 shell 执行") {
			t.Fatalf("argv0 %q err = %v, want 不通过 shell 执行", argv0, err)
		}
		if !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("argv0 %q err = %v, want ErrPolicyDenied", argv0, err)
		}
		if called {
			t.Fatalf("argv0 %q: executor was called", argv0)
		}
	}
}

func TestAllowlistRunsArgv(t *testing.T) {
	var got []string
	m := newCommandModule(CommandPolicy{
		Enabled:           true,
		ReadonlyAllowlist: []string{"df"},
	}, func(_ context.Context, argv []string, _ func(string)) (json.RawMessage, error) {
		got = append([]string(nil), argv...)
		return json.RawMessage(`{"exit_code":0}`), nil
	})
	raw, err := m.Execute(context.Background(), json.RawMessage(`{"argv":["df","-h"]}`), nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(got) != 2 || got[0] != "df" || got[1] != "-h" {
		t.Fatalf("argv = %#v, want two separate segments [df -h]", got)
	}
	if strings.Contains(strings.Join(got, "\x00"), "df -h") {
		t.Fatal("argv was joined into one string")
	}
	if !json.Valid(raw) {
		t.Fatalf("result = %s, want JSON", raw)
	}

	got = nil
	raw, err = m.Execute(context.Background(), json.RawMessage(`{"argv":["/usr/bin/df","-h"]}`), nil)
	if err != nil {
		t.Fatalf("basename Execute: %v", err)
	}
	if len(got) != 2 || got[0] != "/usr/bin/df" || got[1] != "-h" {
		t.Fatalf("argv = %#v, want the original segments, not a joined string", got)
	}
	if !json.Valid(raw) {
		t.Fatalf("result = %s, want JSON", raw)
	}
}

func TestAllowlistMissRefusesWithoutApproval(t *testing.T) {
	called := false
	m := newCommandModule(CommandPolicy{
		Enabled:           true,
		ReadonlyAllowlist: []string{"df"},
	}, func(context.Context, []string, func(string)) (json.RawMessage, error) {
		called = true
		return json.RawMessage(`{"exit_code":0}`), nil
	})
	_, err := m.Execute(context.Background(), json.RawMessage(`{"argv":["ls"]}`), nil)
	if err == nil || !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("err = %v, want policy denial", err)
	}
	if called {
		t.Fatal("executor was called")
	}
}

func TestApprovedCommandRunsArgv(t *testing.T) {
	var got []string
	m := newCommandModule(CommandPolicy{
		Enabled:           true,
		ReadonlyAllowlist: []string{"df"},
	}, func(_ context.Context, argv []string, _ func(string)) (json.RawMessage, error) {
		got = append([]string(nil), argv...)
		return json.RawMessage(`{"exit_code":0}`), nil
	})
	_, err := m.Execute(context.Background(), json.RawMessage(`{"argv":["ls","-l"],"approved":true}`), nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(got) != 2 || got[0] != "ls" || got[1] != "-l" {
		t.Fatalf("argv = %#v, want [ls -l]", got)
	}
}
