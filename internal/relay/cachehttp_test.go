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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/agent/artifact"
)

func TestRelayCacheHitDoesNotRefetch(t *testing.T) {
	cache := artifact.NewCache(t.TempDir(), 0)
	body := []byte("cached-artifact")
	sumBytes := sha256.Sum256(body)
	sum := hex.EncodeToString(sumBytes[:])
	_, err := cache.Put(sum, bytes.NewReader(body))
	require.NoError(t, err)

	fetches := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeAddr(t)
	go ServeArtifacts(ctx, addr, cache, func(context.Context, string) error {
		fetches++
		return nil
	})

	var resp *http.Response
	for i := 0; i < 50; i++ {
		resp, err = http.Get("http://" + addr + "/api/v1/artifacts/" + sum)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.NoError(t, err)
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, body, got)
	require.Zero(t, fetches)
}

func TestRelayCacheMissFetchesOnce(t *testing.T) {
	cache := artifact.NewCache(t.TempDir(), 0)
	body := []byte("shared-artifact")
	sumBytes := sha256.Sum256(body)
	sum := hex.EncodeToString(sumBytes[:])
	var fetches atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeAddr(t)
	go ServeArtifacts(ctx, addr, cache, func(context.Context, string) error {
		fetches.Add(1)
		time.Sleep(80 * time.Millisecond)
		_, err := cache.Put(sum, bytes.NewReader(body))
		return err
	})
	var ready *http.Response
	var err error
	for i := 0; i < 50; i++ {
		ready, err = http.Get("http://" + addr + "/api/v1/artifacts/" + hex.EncodeToString(bytes.Repeat([]byte{0}, 32)))
		if err == nil {
			ready.Body.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := http.Get("http://" + addr + "/api/v1/artifacts/" + sum)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			_, _ = io.ReadAll(resp.Body)
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), fetches.Load())
}
