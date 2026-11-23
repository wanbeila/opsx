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
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const kmsKeyLen = 32

// kmsClient performs KMS requests. Tests replace it to count dials and to
// trust a local TLS server. An empty endpoint never uses it.
var kmsClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL == nil || req.URL.Scheme != "https" {
			return errors.New("KMS 需要 HTTPS")
		}
		if len(via) >= 3 {
			return errors.New("外部 KMS 解包失败")
		}
		return nil
	},
}

type kmsSource struct {
	endpoint string
	tokenEnv string
}

// KMSSource unwraps the master key by calling an HTTPS endpoint.
// The bearer token is read from the environment variable tokenEnv
// (production uses OPSX_KMS_TOKEN) and is never put in an error string.
// An empty endpoint does not dial. http:// is rejected.
func KMSSource(endpoint, tokenEnv string) Source {
	return kmsSource{endpoint: endpoint, tokenEnv: tokenEnv}
}

func (s kmsSource) Unwrap(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.endpoint == "" {
		return nil, errors.New("KMS 地址为空")
	}
	if !strings.HasPrefix(strings.ToLower(s.endpoint), "https://") {
		return nil, errors.New("KMS 需要 HTTPS")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.endpoint, nil)
	if err != nil {
		return nil, errors.New("外部 KMS 解包失败")
	}
	// Header value is the environment variable itself. Failures below
	// use fixed sentences so the token cannot leak through a wrapped error
	// or a response body.
	req.Header.Set("Authorization", os.Getenv(s.tokenEnv))

	resp, err := kmsClient.Do(req)
	if err != nil {
		return nil, errors.New("外部 KMS 解包失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("外部 KMS 解包失败")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, kmsKeyLen+1))
	if err != nil || len(body) != kmsKeyLen {
		return nil, errors.New("外部 KMS 解包失败")
	}
	return body, nil
}
