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

// Package suite selects a replaceable cryptography suite.
//
// The default name is std. An empty name selects the same suite.
// The name gm is reserved and reports that the suite is not wired.
package suite

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
)

// Suite is the cryptography operations a deployment can swap as a unit.
type Suite interface {
	Name() string
	ServerTLS(cert tls.Certificate) (*tls.Config, error)
	Hash(data []byte) []byte
	Sign(key ed25519.PrivateKey, data []byte) []byte
}

const nameStd = "std"

var (
	errGMNotWired   = errors.New("国密套件尚未接入")
	errUnknownSuite = errors.New("未知加密套件")
)

// Open returns the suite named by name. An empty name selects std.
func Open(name string) (Suite, error) {
	switch name {
	case "", nameStd:
		return stdSuite{}, nil
	case "gm":
		return nil, errGMNotWired
	default:
		return nil, errUnknownSuite
	}
}
