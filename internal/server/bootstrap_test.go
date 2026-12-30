package server

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestServerHostsStripPort(t *testing.T) {
	require.Equal(t, []string{"example.org", "::1", "127.0.0.1", "localhost"},
		serverHosts([]string{"example.org:8443", "example.org", "[::1]:8443", "127.0.0.1:8443"}))
}
