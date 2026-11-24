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

package agent

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/terminal"
)

// errTerminalClosed is the refusal returned when policy.yaml has
// terminal off or the field is absent. It is also the policy-denial
// reason reported to the control plane.
var errTerminalClosed = errors.New("终端已关闭")

// terminalStream is the control-plane half of OpenTerminal.
type terminalStream interface {
	Context() context.Context
	Recv() (*agentv1.TerminalInput, error)
	Send(*agentv1.TerminalOutput) error
}

// OpenTerminal attaches a PTY when the local policy allows it and
// copies bytes in both directions. terminal: false, or a missing
// field, allocates nothing and reports a policy denial.
func (s *agentService) OpenTerminal(stream agentv1.AgentService_OpenTerminalServer) error {
	err := serveTerminal(s.policy, s.openPTY, stream, s.deny)
	if errors.Is(err, errTerminalClosed) {
		return status.Error(codes.PermissionDenied, errTerminalClosed.Error())
	}
	return err
}

// serveTerminal is OpenTerminal without the gRPC status mapping, so
// tests can tell a policy refusal from a transport error.
func serveTerminal(policy Policy, open func() (io.ReadWriteCloser, error), stream terminalStream, deny func(*agentv1.PolicyDenial)) error {
	if !policy.Terminal {
		if deny != nil {
			deny(&agentv1.PolicyDenial{Module: "terminal", Reason: errTerminalClosed.Error()})
		}
		return errTerminalClosed
	}
	if open == nil {
		open = openSystemPTY
	}
	pty, err := open()
	if err != nil {
		return err
	}
	// The bidi RPC returns a stream before this handler finishes. One
	// empty output tells the control plane the PTY is actually open.
	if serr := stream.Send(&agentv1.TerminalOutput{}); serr != nil {
		_ = pty.Close()
		return serr
	}

	ctx := stream.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	var sessionMu sync.Mutex
	sessionID := ""
	setSession := func(id string) {
		if id == "" {
			return
		}
		sessionMu.Lock()
		sessionID = id
		sessionMu.Unlock()
	}
	currentSession := func() string {
		sessionMu.Lock()
		defer sessionMu.Unlock()
		return sessionID
	}

	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := pty.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				if serr := stream.Send(&agentv1.TerminalOutput{
					SessionId:   currentSession(),
					Data:        chunk,
					TimestampMs: time.Now().UnixMilli(),
				}); serr != nil {
					select {
					case errCh <- serr:
					default:
					}
					return
				}
			}
			if rerr != nil {
				if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrClosedPipe) {
					select {
					case errCh <- rerr:
					default:
					}
				}
				return
			}
		}
	}()

	var closeOnce sync.Once
	closePTY := func() { closeOnce.Do(func() { _ = pty.Close() }) }
	defer func() {
		closePTY()
		wg.Wait()
	}()

	for {
		in, rerr := stream.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
		setSession(in.GetSessionId())
		if cols, rows, ok := terminal.ParseResize(in.GetData()); ok {
			if resizer, isResizer := pty.(interface {
				Resize(cols, rows uint16) error
			}); isResizer {
				if werr := resizer.Resize(cols, rows); werr != nil {
					return werr
				}
			}
			continue
		}
		if len(in.GetData()) > 0 {
			if _, werr := pty.Write(in.GetData()); werr != nil {
				return werr
			}
		}
		if in.GetClose() {
			closePTY()
			wg.Wait()
			select {
			case pumpErr := <-errCh:
				if pumpErr != nil {
					return pumpErr
				}
			default:
			}
			return stream.Send(&agentv1.TerminalOutput{
				SessionId:   currentSession(),
				TimestampMs: time.Now().UnixMilli(),
				Closed:      true,
			})
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case pumpErr := <-errCh:
			return pumpErr
		default:
		}
	}
}
