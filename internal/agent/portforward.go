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
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// errPortForwardClosed is the refusal returned when policy.yaml has
// port_forward off or absent.
var errPortForwardClosed = errors.New("端口转发已关闭")

const portForwardDialTimeout = 10 * time.Second

type portForwardStream interface {
	Context() context.Context
	Recv() (*agentv1.PortForwardFrame, error)
	Send(*agentv1.PortForwardFrame) error
}

// PortForward dials a local (or policy-allowlisted) TCP endpoint and
// splices raw bytes bidirectionally over the existing mTLS agent tunnel.
func (s *agentService) PortForward(stream agentv1.AgentService_PortForwardServer) error {
	err := servePortForward(s.policy, nil, stream, s.deny)
	if errors.Is(err, errPortForwardClosed) {
		return status.Error(codes.PermissionDenied, errPortForwardClosed.Error())
	}
	return err
}

func servePortForward(
	policy Policy,
	dial func(ctx context.Context, addr string) (net.Conn, error),
	stream portForwardStream,
	deny func(*agentv1.PolicyDenial),
) error {
	ctx := stream.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	first, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	host := strings.TrimSpace(first.GetTargetHost())
	if host == "" {
		host = "127.0.0.1"
	}
	port := int(first.GetTargetPort())
	if perr := policy.AllowsPortForwardTarget(host, port); perr != nil {
		if deny != nil {
			deny(&agentv1.PolicyDenial{Module: "port_forward", Reason: perr.Error()})
		}
		if errors.Is(perr, errPortForwardClosed) {
			return errPortForwardClosed
		}
		return status.Error(codes.PermissionDenied, perr.Error())
	}

	if dial == nil {
		dial = func(dctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: portForwardDialTimeout}
			return d.DialContext(dctx, "tcp", addr)
		}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dial(ctx, addr)
	if err != nil {
		_ = stream.Send(&agentv1.PortForwardFrame{Error: err.Error(), Close: true})
		return status.Errorf(codes.Unavailable, "连接目标 %s 失败: %v", addr, err)
	}

	var closeOnce sync.Once
	closeConn := func() { closeOnce.Do(func() { _ = conn.Close() }) }
	defer closeConn()

	if err := stream.Send(&agentv1.PortForwardFrame{Ready: true}); err != nil {
		return err
	}
	if len(first.GetData()) > 0 {
		if _, err := conn.Write(first.GetData()); err != nil {
			return err
		}
	}

	errCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := conn.Read(buf)
			if n > 0 {
				chunk := append([]byte(nil), buf[:n]...)
				if serr := stream.Send(&agentv1.PortForwardFrame{Data: chunk}); serr != nil {
					select {
					case errCh <- serr:
					default:
					}
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) || errors.Is(rerr, net.ErrClosed) || errors.Is(rerr, io.ErrClosedPipe) {
					_ = stream.Send(&agentv1.PortForwardFrame{Close: true})
					return
				}
				select {
				case errCh <- rerr:
				default:
				}
				return
			}
		}
	}()

	// Close conn if the stream context is cancelled so the reader unblocks.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			closeConn()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		closeConn()
		wg.Wait()
	}()

	for {
		frame, rerr := stream.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				} else {
					closeConn()
				}
				wg.Wait()
				select {
				case pumpErr := <-errCh:
					return pumpErr
				default:
					return nil
				}
			}
			return rerr
		}
		if len(frame.GetData()) > 0 {
			if _, werr := conn.Write(frame.GetData()); werr != nil {
				return werr
			}
		}
		if frame.GetClose() {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			} else {
				closeConn()
			}
			wg.Wait()
			select {
			case pumpErr := <-errCh:
				return pumpErr
			default:
				return nil
			}
		}
		select {
		case pumpErr := <-errCh:
			return pumpErr
		default:
		}
	}
}
