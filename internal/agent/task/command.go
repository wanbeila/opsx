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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// CommandArgs is the JSON argument of the command.exec module.
// Approved is set by the control plane only after a command.exec
// approval has been consumed. The agent still refuses a disabled
// policy and any shell, approved or not.
type CommandArgs struct {
	Argv     []string `json:"argv"`
	Approved bool     `json:"approved,omitempty"`
}

// CommandPolicy is the agent-local adhoc_command policy. The zero value
// is closed: Enabled is false and the allowlist is empty.
type CommandPolicy struct {
	Enabled           bool
	ReadonlyAllowlist []string
}

// commandRunner executes argv without a shell. argv is passed as
// separate arguments; it is never joined into one string.
type commandRunner func(ctx context.Context, argv []string, emit func(string)) (json.RawMessage, error)

type commandModule struct {
	policy CommandPolicy
	run    commandRunner
}

// NewCommandExec returns the command.exec module. It runs argv with
// exec.CommandContext and never invokes sh, bash, cmd, or powershell.
func NewCommandExec(enabled bool, allowlist []string) Module {
	return newCommandModule(CommandPolicy{
		Enabled:           enabled,
		ReadonlyAllowlist: allowlist,
	}, runCommandArgv)
}

func newCommandModule(policy CommandPolicy, run commandRunner) *commandModule {
	return &commandModule{policy: policy, run: run}
}

func (m *commandModule) Name() string { return "command.exec" }

func (m *commandModule) DefaultTimeout() time.Duration { return 5 * time.Minute }

func (m *commandModule) Execute(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
	var a CommandArgs
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("command.exec: parse args: %w", err)
	}
	if len(a.Argv) == 0 || a.Argv[0] == "" {
		return nil, errors.New("command.exec: argv is required")
	}
	if !m.policy.Enabled {
		return nil, commandDenied("临时命令已关闭")
	}
	if isShellArgv0(a.Argv[0]) {
		return nil, commandDenied("不通过 shell 执行")
	}
	if !a.Approved && !m.allowlisted(a.Argv[0]) {
		return nil, commandDenied("临时命令需要批准")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return m.run(ctx, a.Argv, emit)
}

func commandDenied(msg string) error {
	return fmt.Errorf("%w: %s", ErrPolicyDenied, msg)
}

func (m *commandModule) allowlisted(argv0 string) bool {
	base := commandBase(argv0)
	for _, name := range m.policy.ReadonlyAllowlist {
		if commandBase(name) == base {
			return true
		}
	}
	return false
}

// commandBase is the last path segment of argv0. Both separators are
// recognized so a Linux path and a Windows path classify the same way
// on either agent OS.
func commandBase(argv0 string) string {
	base := argv0
	if i := strings.LastIndexAny(argv0, `/\`); i >= 0 {
		base = argv0[i+1:]
	}
	return base
}

// isShellArgv0 reports whether argv0 names sh, bash, cmd, or powershell,
// including a path prefix and a trailing .exe. Comparison is
// case-insensitive. An allowlist entry does not override this.
func isShellArgv0(argv0 string) bool {
	base := strings.ToLower(commandBase(argv0))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "sh", "bash", "cmd", "powershell":
		return true
	default:
		return false
	}
}

// runCommandArgv starts argv[0] with the remaining elements as separate
// arguments. stdout and stderr are streamed line by line through emit.
func runCommandArgv(ctx context.Context, argv []string, emit func(string)) (json.RawMessage, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("command.exec: stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("command.exec: stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("command.exec: start: %w", err)
	}

	var (
		mu      sync.Mutex
		scanErr error
		wg      sync.WaitGroup
	)
	wg.Add(2)
	scan := func(r io.Reader) {
		defer wg.Done()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			if emit == nil {
				continue
			}
			mu.Lock()
			emit(sc.Text())
			mu.Unlock()
		}
		if err := sc.Err(); err != nil {
			mu.Lock()
			scanErr = err
			mu.Unlock()
		}
	}
	go scan(stdout)
	go scan(stderr)
	wg.Wait()
	waitErr := cmd.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return nil, fmt.Errorf("command.exec: exit code %d: %w", exitErr.ExitCode(), waitErr)
		}
		return nil, fmt.Errorf("command.exec: %w", waitErr)
	}
	if scanErr != nil {
		return nil, fmt.Errorf("command.exec: read output: %w", scanErr)
	}
	return json.Marshal(struct {
		ExitCode int `json:"exit_code"`
	}{ExitCode: 0})
}
