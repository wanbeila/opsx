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

//go:build !linux

package agent

import (
	"errors"
	"io"
)

// openSystemPTY is the production PTY allocator. Tests never call it:
// they inject a pipe stand-in. Non-Linux builds have no /dev/ptmx, so
// this returns an error instead of opening a console.
func openSystemPTY() (io.ReadWriteCloser, error) {
	return nil, errors.New("系统伪终端仅在 Linux 上可用")
}
