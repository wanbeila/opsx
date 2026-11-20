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
	var wg sync.WaitGroup
	wg.Add(2)
	go s.copy(&wg, up, client)
	go s.copy(&wg, client, up)
	wg.Wait()
}

func (s *Server) copy(wg *sync.WaitGroup, dst, src net.Conn) {
	defer wg.Done()
	n, _ := io.Copy(dst, src)
	s.n.Add(n)
}
