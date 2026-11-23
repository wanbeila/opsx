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

package agent

import "net"

// execUmask sets the process file-creation mask and returns the previous
// mask. Unix uses syscall.Umask. Windows does not change permissions;
// Serve keeps using the listener the caller passed.
var execUmask = platformExecUmask

// listenUnix binds the execution socket. Tests replace it so they do
// not need a Unix socket on Windows.
var listenUnix = net.Listen

// listenExecSocket creates the socket as 0600. The mask is 0177 only
// for the Listen call and is restored immediately after, including when
// Listen fails. A later chmod cannot close the window in which a
// connection would otherwise see the process umask.
func listenExecSocket(path string) (net.Listener, error) {
	old := execUmask(0o177)
	ln, err := listenUnix("unix", path)
	execUmask(old)
	return ln, err
}
