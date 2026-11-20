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

package instancebackup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// S3 is a path-style client for MinIO and other S3-compatible stores.
type S3 struct {
	Endpoint string
	Key      string
	Secret   string
	Client   *http.Client
	now      func() time.Time
}

// NewS3 builds a client. Region is fixed to us-east-1. Credentials are
// the caller's; production reads OPSX_BACKUP_S3_KEY and OPSX_BACKUP_S3_SECRET.
func NewS3(endpoint, key, secret string) *S3 {
	return &S3{Endpoint: strings.TrimRight(endpoint, "/"), Key: key, Secret: secret, Client: http.DefaultClient, now: time.Now}
}

// Put writes an object. object is bucket/key.
func (c *S3) Put(ctx context.Context, object string, body []byte) error {
	_, err := c.do(ctx, http.MethodPut, object, body)
	return err
}

// Get reads an object back.
func (c *S3) Get(ctx context.Context, object string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, object, nil)
}

func (c *S3) do(ctx context.Context, method, object string, body []byte) ([]byte, error) {
	if body == nil {
		body = []byte{}
	}
	u, err := url.Parse(c.Endpoint + "/" + object)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	now := c.now().UTC()
	amz := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	payload := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(payload[:])
	req.Header.Set("x-amz-content-sha256", payloadHex)
	req.Header.Set("x-amz-date", amz)
	req.Host = u.Host
	canon := strings.Join([]string{
		method,
		u.EscapedPath(),
		"",
		"host:" + u.Host,
		"x-amz-content-sha256:" + payloadHex,
		"x-amz-date:" + amz,
		"",
		"host;x-amz-content-sha256;x-amz-date",
		payloadHex,
	}, "\n")
	scope := day + "/us-east-1/s3/aws4_request"
	canonHash := sha256.Sum256([]byte(canon))
	toSign := "AWS4-HMAC-SHA256\n" + amz + "\n" + scope + "\n" + hex.EncodeToString(canonHash[:])
	sig := hex.EncodeToString(hmacSHA256(signingKey(c.Secret, day), []byte(toSign)))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.Key+"/"+scope+", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="+sig)
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("s3 %s: %s", resp.Status, out)
	}
	if method == http.MethodPut {
		return nil, nil
	}
	return out, nil
}

func signingKey(secret, day string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), []byte(day))
	k = hmacSHA256(k, []byte("us-east-1"))
	k = hmacSHA256(k, []byte("s3"))
	return hmacSHA256(k, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
