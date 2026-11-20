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
	"net/http"
	"strings"
	"sync"

	"github.com/suaniao-tech/opsx/internal/agent/artifact"
)

// ServeArtifacts serves GET /api/v1/artifacts/{sha256} from cache. A miss
// calls fetch, which must put the object in the cache, and then serves it.
// sha256 values that are not 64 lowercase hex characters get 400.
func ServeArtifacts(ctx context.Context, listen string, cache *artifact.Cache, fetch func(ctx context.Context, sha string) error) error {
	var (
		mu       sync.Mutex
		inflight = map[string]*artifactFill{}
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/artifacts/", func(w http.ResponseWriter, r *http.Request) {
		sha := strings.TrimPrefix(r.URL.Path, "/api/v1/artifacts/")
		if !hexSHA(sha) {
			http.Error(w, "bad sha256", http.StatusBadRequest)
			return
		}
		if _, ok := cache.Get(sha); !ok {
			if err := fillOnce(r.Context(), sha, fetch, &mu, inflight); err != nil {
				http.NotFound(w, r)
				return
			}
			if _, ok = cache.Get(sha); !ok {
				http.NotFound(w, r)
				return
			}
		}
		http.ServeFile(w, r, cache.Path(sha))
	})
	srv := &http.Server{Addr: listen, Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err := srv.ListenAndServe()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

type artifactFill struct {
	done chan struct{}
	err  error
}

// fillOnce runs fetch once per sha256 even when several clients miss
// together. The fetch itself is not cancelled when the first client leaves.
func fillOnce(ctx context.Context, sha string, fetch func(context.Context, string) error, mu *sync.Mutex, inflight map[string]*artifactFill) error {
	if fetch == nil {
		return http.ErrMissingFile
	}
	mu.Lock()
	if f, ok := inflight[sha]; ok {
		mu.Unlock()
		select {
		case <-f.done:
			return f.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f := &artifactFill{done: make(chan struct{})}
	inflight[sha] = f
	mu.Unlock()
	f.err = fetch(context.WithoutCancel(ctx), sha)
	close(f.done)
	mu.Lock()
	delete(inflight, sha)
	mu.Unlock()
	return f.err
}

func hexSHA(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}
