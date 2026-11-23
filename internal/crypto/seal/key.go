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
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/suaniao-tech/opsx/internal/fsutil"
)

// Key is a 256-bit master key used for envelope encryption.
type Key [32]byte

// ErrNoMasterKey is returned when no master key is available and
// key creation is not allowed.
var ErrNoMasterKey = errors.New("seal: no master key available")

// envMasterKey is the environment variable name for the master key.
const envMasterKey = "OPSX_MASTER_KEY"

// LoadOrCreateKey loads the master key from the environment variable
// OPSX_MASTER_KEY (standard base64, must decode to 32 bytes), or from
// the file at path (containing a single line of standard base64).
//
// If the file does not exist and allowCreate is true, a new random key
// is generated and written to path with 0600 permissions atomically.
// If allowCreate is false and no key is found, it returns ErrNoMasterKey.
func LoadOrCreateKey(path string, allowCreate bool) (Key, error) {
	var zero Key

	// 1. Environment variable, then the key file. Callers that pick
	// EnvSource or FileSource explicitly do not use this order.
	raw, err := EnvSource(envMasterKey).Unwrap(context.Background())
	if err == nil {
		decoded, err := base64.StdEncoding.DecodeString(string(raw))
		if err != nil {
			return zero, fmt.Errorf("seal: decode env %s: %w", envMasterKey, err)
		}
		if len(decoded) != 32 {
			return zero, fmt.Errorf("seal: env %s must decode to 32 bytes, got %d", envMasterKey, len(decoded))
		}
		var k Key
		copy(k[:], decoded)
		return k, nil
	}
	if !errors.Is(err, errEnvEmpty) {
		return zero, err
	}

	// 2. Try reading from file.
	data, err := FileSource(path).Unwrap(context.Background())
	if err == nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return zero, fmt.Errorf("seal: decode key file: %w", err)
		}
		if len(decoded) != 32 {
			return zero, fmt.Errorf("seal: key file must contain 32 bytes (base64), got %d", len(decoded))
		}
		var k Key
		copy(k[:], decoded)
		return k, nil
	}

	if !os.IsNotExist(err) {
		return zero, fmt.Errorf("seal: read key file: %w", err)
	}

	// 3. File does not exist — create if allowed.
	if !allowCreate {
		return zero, ErrNoMasterKey
	}

	var k Key
	if _, err := io.ReadFull(rand.Reader, k[:]); err != nil {
		return zero, fmt.Errorf("seal: generate key: %w", err)
	}

	encoded := base64.StdEncoding.EncodeToString(k[:])
	if err := fsutil.WriteFileAtomic(path, []byte(encoded), 0600); err != nil {
		return zero, fmt.Errorf("seal: write key file: %w", err)
	}

	return k, nil
}
