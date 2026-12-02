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

package cli

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParsePortForwardSpec(t *testing.T) {
	sp, err := parsePortForwardSpec("5432", "127.0.0.1")
	require.NoError(t, err)
	require.Equal(t, portForwardSpec{LocalHost: "127.0.0.1", LocalPort: 5432, RemoteHost: "127.0.0.1", RemotePort: 5432}, sp)

	sp, err = parsePortForwardSpec("15432:5432", "127.0.0.1")
	require.NoError(t, err)
	require.Equal(t, portForwardSpec{LocalHost: "127.0.0.1", LocalPort: 15432, RemoteHost: "127.0.0.1", RemotePort: 5432}, sp)

	sp, err = parsePortForwardSpec("0:10.0.0.8:8080", "127.0.0.1")
	require.NoError(t, err)
	require.Equal(t, portForwardSpec{LocalHost: "127.0.0.1", LocalPort: 0, RemoteHost: "10.0.0.8", RemotePort: 8080}, sp)

	sp, err = parsePortForwardSpec("0.0.0.0:18080:127.0.0.1:8080", "127.0.0.1")
	require.NoError(t, err)
	require.Equal(t, portForwardSpec{LocalHost: "0.0.0.0", LocalPort: 18080, RemoteHost: "127.0.0.1", RemotePort: 8080}, sp)

	_, err = parsePortForwardSpec("15432:0", "127.0.0.1")
	require.Error(t, err)
	_, err = parsePortForwardSpec("bad:port", "127.0.0.1")
	require.Error(t, err)
}

func TestPortForwardWSBaseURL(t *testing.T) {
	u, err := portForwardWSBaseURL("https://vps.example.com:8443/", "node-1")
	require.NoError(t, err)
	require.Equal(t, "wss://vps.example.com:8443/api/v1/nodes/node-1/port-forward/ws", u.String())

	u, err = portForwardWSBaseURL("http://127.0.0.1:8080", "node-2")
	require.NoError(t, err)
	require.Equal(t, "ws://127.0.0.1:8080/api/v1/nodes/node-2/port-forward/ws", u.String())
}
