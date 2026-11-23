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

// Package execd is the local socket between the agent network process
// and the root execution process. The network process only writes a
// TaskSpec; it never calls a module Execute.
package execd

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/task"
)

// DefaultSocket is the production execution socket. Tests inject a
// listener or a net.Pipe instead of binding this path.
const DefaultSocket = "/run/opsx/exec.sock"

// ErrExecUnavailable is returned when the execution process is not
// listening or closes the socket. Callers must not run the module locally.
var ErrExecUnavailable = errors.New("执行进程不可用")

const (
	frameLog    byte = 'L'
	frameResult byte = 'R'
	frameError  byte = 'E'
)

// DialFunc opens a connection to the execution process.
type DialFunc func(context.Context) (net.Conn, error)

// Dispatch writes spec to conn as one length-prefixed protobuf frame.
// A closed or broken connection returns ErrExecUnavailable. Dispatch does
// not execute modules.
func Dispatch(ctx context.Context, conn net.Conn, spec *agentv1.TaskSpec) error {
	if conn == nil {
		return ErrExecUnavailable
	}
	payload, err := proto.Marshal(spec)
	if err != nil {
		return err
	}
	if err := writeFrame(ctx, conn, payload); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrExecUnavailable
	}
	return nil
}

// ReadStepResult reads log, result, and error frames written by Serve
// after Dispatch. A closed connection before a result is ErrExecUnavailable.
func ReadStepResult(ctx context.Context, conn net.Conn, emit func(string)) (json.RawMessage, error) {
	for {
		payload, err := readFrame(ctx, conn)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, ErrExecUnavailable
		}
		if len(payload) == 0 {
			return nil, ErrExecUnavailable
		}
		switch payload[0] {
		case frameLog:
			if emit != nil {
				emit(string(payload[1:]))
			}
		case frameResult:
			return json.RawMessage(append([]byte(nil), payload[1:]...)), nil
		case frameError:
			text := string(payload[1:])
			if strings.Contains(text, task.ErrPolicyDenied.Error()) {
				return nil, fmt.Errorf("%w: %s", task.ErrPolicyDenied, text)
			}
			return nil, errors.New(text)
		default:
			return nil, errors.New("execd: unknown result frame")
		}
	}
}

// Forward wraps inner so Execute only dispatches the step to dial.
// inner.Execute is never called. Name and DefaultTimeout are inner's,
// so the network executor can still schedule the step.
func Forward(inner task.Module, dial DialFunc) task.Module {
	return &forwardModule{inner: inner, dial: dial}
}

type forwardModule struct {
	inner task.Module
	dial  DialFunc
}

func (m *forwardModule) Name() string {
	if m.inner == nil {
		return ""
	}
	return m.inner.Name()
}

func (m *forwardModule) DefaultTimeout() time.Duration {
	if m.inner == nil {
		return time.Minute
	}
	return m.inner.DefaultTimeout()
}

func (m *forwardModule) Execute(ctx context.Context, args json.RawMessage, emit func(string)) (json.RawMessage, error) {
	if m.dial == nil {
		return nil, ErrExecUnavailable
	}
	conn, err := m.dial(ctx)
	if err != nil {
		return nil, ErrExecUnavailable
	}
	defer conn.Close()
	spec := &agentv1.TaskSpec{Steps: []*agentv1.Step{{
		Module: m.Name(),
		Args:   args,
	}}}
	if err := Dispatch(ctx, conn, spec); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return ReadStepResult(ctx, conn, emit)
}

func writeFrame(ctx context.Context, conn net.Conn, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(payload) > 16<<20 {
		return errors.New("execd: frame too large")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(payload)))
	copy(buf[4:], payload)
	_, err := conn.Write(buf)
	return err
}

func readFrame(ctx context.Context, conn net.Conn) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > 16<<20 {
		return nil, errors.New("execd: frame too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeTyped(ctx context.Context, conn net.Conn, kind byte, data []byte) error {
	payload := make([]byte, 1+len(data))
	payload[0] = kind
	copy(payload[1:], data)
	return writeFrame(ctx, conn, payload)
}
