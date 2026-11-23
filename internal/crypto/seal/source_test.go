// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package seal

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileSourceUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	want := bytes.Repeat([]byte{0xAB}, 32)
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	got, err := FileSource(path).Unwrap(context.Background())
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Unwrap = %x, want the 32 bytes from the file", got)
	}
}

func TestEnvSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "master.key")
	fileKey := bytes.Repeat([]byte{0x11}, 32)
	if err := os.WriteFile(path, fileKey, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	const envName = "OPSX_MASTER_KEY_SOURCE_TEST"
	envKey := []byte("from-the-environment")
	t.Setenv(envName, string(envKey))

	got, err := EnvSource(envName).Unwrap(context.Background())
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, envKey) {
		t.Fatalf("Unwrap = %q, want the environment value", got)
	}
	if bytes.Equal(got, fileKey) {
		t.Fatal("explicit env source returned the file key")
	}
	if _, err := os.ReadFile(path); err != nil {
		t.Fatalf("key file should still be unused and readable: %v", err)
	}
}

func TestSplitNeedsThreshold(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, 32)
	parts, err := Split(key, 2, 3)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	if len(parts) != 3 {
		t.Fatalf("shares = %d, want 3", len(parts))
	}

	pairs := [][2]int{{0, 1}, {0, 2}, {1, 2}}
	for _, pair := range pairs {
		got, err := Combine([][]byte{parts[pair[0]], parts[pair[1]]})
		if err != nil {
			t.Fatalf("Combine %v: %v", pair, err)
		}
		if !bytes.Equal(got, key) {
			t.Fatalf("Combine %v changed the key", pair)
		}
	}

	got, err := Combine([][]byte{parts[0]})
	if err == nil || err.Error() != "主密钥分片不足" {
		t.Fatalf("one share error = %v, want 主密钥分片不足", err)
	}
	if got != nil {
		t.Fatalf("one share returned %#v, want nil", got)
	}
}

func TestCombineRejectsTamperedShare(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, 32)
	parts, err := Split(key, 2, 3)
	if err != nil {
		t.Fatalf("Split: %v", err)
	}
	parts[0][len(parts[0])-1] ^= 0xff

	got, err := Combine([][]byte{parts[0], parts[1]})
	if err == nil || got != nil {
		t.Fatalf("tampered combine = %x, %v; want nil key and an error", got, err)
	}
}

func TestSplitRejectsBadThreshold(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, 32)
	cases := []struct {
		threshold int
		shares    int
	}{
		{threshold: 1, shares: 3},
		{threshold: 4, shares: 3},
	}
	for _, tc := range cases {
		parts, err := Split(key, tc.threshold, tc.shares)
		if err == nil || err.Error() != "门限至少为 2 且不能大于份数" {
			t.Fatalf("threshold %d shares %d: err = %v", tc.threshold, tc.shares, err)
		}
		if parts != nil {
			t.Fatalf("threshold %d shares %d: parts = %#v, want nil", tc.threshold, tc.shares, parts)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestKMSEmptyDoesNotDial(t *testing.T) {
	dials := 0
	prev := kmsClient
	t.Cleanup(func() { kmsClient = prev })
	kmsClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		dials++
		return nil, http.ErrServerClosed
	})}

	_, err := KMSSource("", "OPSX_KMS_TOKEN").Unwrap(context.Background())
	if err == nil {
		t.Fatal("empty endpoint succeeded")
	}
	if dials != 0 {
		t.Fatalf("dial count = %d, want 0", dials)
	}
}

func TestKMSTokenStaysOutOfErrors(t *testing.T) {
	const token = "sekret-token"
	t.Setenv("OPSX_KMS_TOKEN", token)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, token, http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	prev := kmsClient
	kmsClient = srv.Client()
	t.Cleanup(func() { kmsClient = prev })

	_, err := KMSSource(srv.URL, "OPSX_KMS_TOKEN").Unwrap(context.Background())
	if err == nil || err.Error() != "外部 KMS 解包失败" {
		t.Fatalf("error = %v, want 外部 KMS 解包失败", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("token leaked into error: %v", err)
	}
}

func TestKMSUnwraps(t *testing.T) {
	const token = "sekret-token"
	t.Setenv("OPSX_KMS_TOKEN", token)
	want := bytes.Repeat([]byte{0x3C}, 32)
	var header string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("Authorization")
		_, _ = w.Write(want)
	}))
	t.Cleanup(srv.Close)
	prev := kmsClient
	kmsClient = srv.Client()
	t.Cleanup(func() { kmsClient = prev })

	got, err := KMSSource(srv.URL, "OPSX_KMS_TOKEN").Unwrap(context.Background())
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Unwrap = %x, want the 32-byte body", got)
	}
	if header != token {
		t.Fatalf("Authorization = %q, want the environment token", header)
	}
}

func TestKMSRejectsHTTP(t *testing.T) {
	dials := 0
	prev := kmsClient
	t.Cleanup(func() { kmsClient = prev })
	kmsClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		dials++
		return nil, http.ErrServerClosed
	})}

	_, err := KMSSource("http://127.0.0.1:9/unwrap", "OPSX_KMS_TOKEN").Unwrap(context.Background())
	if err == nil || err.Error() != "KMS 需要 HTTPS" {
		t.Fatalf("error = %v, want KMS 需要 HTTPS", err)
	}
	if strings.Contains(err.Error(), "sekret-token") {
		t.Fatalf("token leaked into error: %v", err)
	}
	if dials != 0 {
		t.Fatalf("dial count = %d, want 0", dials)
	}
}
