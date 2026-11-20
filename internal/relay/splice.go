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

package relay

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Server accepts TCP connections and copies bytes to an upstream address.
// It does not read or terminate TLS.
type Server struct {
	n atomic.Int64
}

// ForwardBytes is the total copied in both directions.
func (s *Server) ForwardBytes() int64 { return s.n.Load() }

// Serve listens until ctx is cancelled. listen and upstream are host:port.
func (s *Server) Serve(ctx context.Context, listen, upstream string) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go s.splice(c, upstream)
	}
}

func (s *Server) splice(client net.Conn, upstream string) {
	defer client.Close()
	up, err := net.Dial("tcp", upstream)
	if err != nil {
		return
	}
	defer up.Close()
	cc := &countConn{Conn: client, n: &s.n}
	uc := &countConn{Conn: up, n: &s.n}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(uc, cc)
		_ = up.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(cc, uc)
		_ = client.Close()
	}()
	wg.Wait()
}

// countConn adds every byte read to n, so a long-lived session reports
// traffic before either side closes.
type countConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}
