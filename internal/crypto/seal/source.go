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
	"os"
)

// Source unwraps a master key from one configured place.
// The default lookup, used when the caller does not pick a source,
// is still the OPSX_MASTER_KEY environment variable and then the key file.
type Source interface {
	Unwrap(ctx context.Context) ([]byte, error)
}

// errEnvEmpty is returned when the named variable is unset or empty.
// The default lookup treats that as "try the next source".
var errEnvEmpty = errors.New("seal: master key env is empty")

type fileSource struct {
	path string
}

// FileSource reads the key file at path and returns its bytes unchanged.
func FileSource(path string) Source {
	return fileSource{path: path}
}

func (s fileSource) Unwrap(ctx context.Context) ([]byte, error) {
	if err := contextErr(ctx); err != nil {
		return nil, err
	}
	return os.ReadFile(s.path)
}

type envSource struct {
	name string
}

// EnvSource reads the named environment variable and returns its value.
// It does not open a key file.
func EnvSource(name string) Source {
	return envSource{name: name}
}

func (s envSource) Unwrap(ctx context.Context) ([]byte, error) {
	if err := contextErr(ctx); err != nil {
		return nil, err
	}
	v, ok := os.LookupEnv(s.name)
	if !ok || v == "" {
		return nil, errEnvEmpty
	}
	return []byte(v), nil
}

func contextErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
