package wire

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/relay"
)

func TestDialAcceptEchoOverYamux(t *testing.T) {
	// Create a test server that accepts WebSocket and echoes back
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := Accept(w, r)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer sess.Close()

		// Open a stream and echo back
		stream, err := sess.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 1024)
		n, err := stream.Read(buf)
		if err != nil {
			return
		}
		stream.Write(buf[:n])
	})

	srv := httptest.NewTLSServer(handler)
	defer srv.Close()

	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
	}

	sess, err := Dial(context.Background(), srv.URL, tlsCfg, "0.1.0")
	require.NoError(t, err)
	defer sess.Close()

	// Open a stream and send "ping"
	stream, err := sess.Open()
	require.NoError(t, err)
	_, err = stream.Write([]byte("ping"))
	require.NoError(t, err)

	buf := make([]byte, 1024)
	n, err := stream.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf[:n]))
}

func TestDialReturnsHandshakeError(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "node denied", 403)
	})
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()

	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
	}

	_, err := Dial(context.Background(), srv.URL, tlsCfg, "0.1.0")
	var he *HandshakeError
	require.ErrorAs(t, err, &he)
	require.Equal(t, 403, he.StatusCode)
	require.Contains(t, he.Message, "node denied")
}

func TestDialSendsProtoAndAgentVersion(t *testing.T) {
	var gotProto, gotAgent string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProto = r.URL.Query().Get("proto")
		gotAgent = r.URL.Query().Get("agent")
		// Accept the connection but don't keep it open
		w.WriteHeader(200)
	})
	srv := httptest.NewTLSServer(handler)
	defer srv.Close()

	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
	}

	// This will fail because we don't actually upgrade to WebSocket,
	// but we can check the query parameters were sent
	Dial(context.Background(), srv.URL, tlsCfg, "0.3.2")
	require.Equal(t, "1.0", gotProto)
	require.Equal(t, "0.3.2", gotAgent)
}

func TestDialViaUsesCustomDial(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, err := Accept(w, r)
		if err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
		sess.Close()
	}))
	defer srv.Close()

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	spliceAddr := probe.Addr().String()
	probe.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&relay.Server{}).Serve(ctx, spliceAddr, srv.Listener.Addr().String())
	require.Eventually(t, func() bool {
		c, err := net.DialTimeout("tcp", spliceAddr, 50*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 2*time.Second, 10*time.Millisecond)

	sess, err := DialVia(ctx, srv.URL, &tls.Config{InsecureSkipVerify: true}, "test", func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", spliceAddr)
	})
	require.NoError(t, err)
	sess.Close()
}
