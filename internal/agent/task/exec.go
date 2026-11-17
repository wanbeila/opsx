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
	"os"
	"os/exec"
	"sync"
	"time"
)

type execCommand struct{}

// NewExecCommand returns the exec.command module. Args:
// {"command":[]string,"workdir"(optional),"env"(optional
// map[string]string)}. The command runs via exec.CommandContext with
// env entries added to the agent environment; stdout and stderr are
// streamed line by line through emit. Result: {"exit_code":0}. A
// non-zero exit is an error wrapping *exec.ExitError. Cancelling ctx
// kills the process and Execute returns ctx.Err().
func NewExecCommand() Module { return execCommand{} }

func (execCommand) Name() string { return "exec.command" }

func (execCommand) DefaultTimeout() time.Duration { return 5 * time.Minute }

func (execCommand) Execute(ctx context.Context, args json.RawMessage, emit func(line string)) (json.RawMessage, error) {
	var a struct {
		Command []string          `json:"command"`
		Workdir string            `json:"workdir"`
		Env     map[string]string `json:"env"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, fmt.Errorf("exec.command: parse args: %w", err)
	}
	if len(a.Command) == 0 || a.Command[0] == "" {
		return nil, fmt.Errorf("exec.command: command is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, a.Command[0], a.Command[1:]...)
	cmd.Dir = a.Workdir
	if len(a.Env) > 0 {
		env := os.Environ()
		for k, v := range a.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("exec.command: stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("exec.command: stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("exec.command: start: %w", err)
	}

	// Drain both pipes before Wait. emit may not be safe for concurrent
	// use, so calls from the two scanners are serialized.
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

	// CommandContext killed the process; report the cause, not the
	// kill-induced exit error.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return nil, fmt.Errorf("exec.command: exit code %d: %w", exitErr.ExitCode(), waitErr)
		}
		return nil, fmt.Errorf("exec.command: %w", waitErr)
	}
	if scanErr != nil {
		return nil, fmt.Errorf("exec.command: read output: %w", scanErr)
	}
	return json.Marshal(struct {
		ExitCode int `json:"exit_code"`
	}{ExitCode: 0})
}
