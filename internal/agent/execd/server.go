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

package execd

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/task"
)

// LoadedPolicyPath is the policy file Serve should keep checking.
// A file that is absent at startup was not loaded: LoadPolicy already
// fell back to collect-only, and passing the missing path would deny
// every step, including health.wait. A file that was loaded is still
// checked, so deleting it later denies the step.
func LoadedPolicyPath(path string) string {
	if path == "" {
		return ""
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return path
}

// Serve reads TaskSpec frames from ln and runs each step after a fresh
// local policy check. A listener the caller supplied (anything other than
// a Unix socket with a stat-able path) is used as-is. A Unix socket whose
// mode is not 0600 is refused with 执行套接字权限过宽. Windows does not
// enforce that mode: POSIX bits are not meaningful there, and tests inject
// the listener.
func Serve(ctx context.Context, ln net.Listener, reg *task.Registry, policyPath string) error {
	if err := socketPerm(ln); err != nil {
		return err
	}
	if reg == nil {
		return errors.New("execd: nil registry")
	}
	for {
		conn, err := accept(ctx, ln)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		// One connection's policy denial or a cancelled step is returned to
		// that client. The process keeps listening; exiting here would
		// take the execution socket down for every later task.
		_ = handle(ctx, conn, reg, policyPath)
		_ = conn.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func socketPerm(ln net.Listener) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		return nil
	}
	name := ul.Addr().String()
	if name == "" {
		return nil
	}
	fi, err := os.Stat(name)
	if err != nil {
		// Abstract sockets and injected listeners have nothing to chmod.
		return nil
	}
	if fi.Mode().Perm() != 0o600 {
		return errors.New("执行套接字权限过宽")
	}
	return nil
}

type acceptResult struct {
	conn net.Conn
	err  error
}

func accept(ctx context.Context, ln net.Listener) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ch := make(chan acceptResult, 1)
	go func() {
		c, err := ln.Accept()
		ch <- acceptResult{c, err}
	}()
	select {
	case <-ctx.Done():
		_ = ln.Close()
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil && ctx.Err() != nil {
			if r.conn != nil {
				_ = r.conn.Close()
			}
			return nil, ctx.Err()
		}
		return r.conn, r.err
	}
}

func handle(ctx context.Context, conn net.Conn, reg *task.Registry, policyPath string) error {
	payload, err := readFrame(ctx, conn)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	var spec agentv1.TaskSpec
	if err := proto.Unmarshal(payload, &spec); err != nil {
		return err
	}
	if policyPath != "" {
		if _, err := os.Stat(policyPath); err != nil {
			denied := errors.Join(task.ErrPolicyDenied, err)
			_ = writeTyped(ctx, conn, frameError, []byte(denied.Error()))
			return denied
		}
	}

	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A later client close (timeout or CancelTask) aborts Execute.
	// The request frame is already consumed, so this read blocks until
	// the peer goes away.
	go func() {
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
		cancel()
	}()

	var last json.RawMessage
	for _, step := range spec.GetSteps() {
		if step == nil {
			return errors.New("execd: nil step")
		}
		if err := reg.CheckPolicy(step.GetModule(), step.GetArgs()); err != nil {
			_ = writeTyped(ctx, conn, frameError, []byte(err.Error()))
			return err
		}
		mod, err := reg.Get(step.GetModule())
		if err != nil {
			_ = writeTyped(ctx, conn, frameError, []byte(err.Error()))
			return err
		}
		result, err := mod.Execute(execCtx, step.GetArgs(), func(line string) {
			_ = writeTyped(execCtx, conn, frameLog, []byte(line))
		})
		if err != nil {
			_ = writeTyped(ctx, conn, frameError, []byte(err.Error()))
			return err
		}
		last = result
	}
	if err := writeTyped(ctx, conn, frameResult, []byte(last)); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}
