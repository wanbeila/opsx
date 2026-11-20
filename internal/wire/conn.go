package wire

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Accept upgrades an HTTP connection to WebSocket and creates a yamux server session.
func Accept(w http.ResponseWriter, r *http.Request) (*yamux.Session, error) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: false,
	})
	if err != nil {
		return nil, fmt.Errorf("websocket accept: %w", err)
	}
	conn.SetReadLimit(MaxMessageBytes)

	netConn := websocket.NetConn(context.Background(), conn, websocket.MessageBinary)
	session, err := yamux.Server(netConn, YamuxConfig())
	if err != nil {
		netConn.Close()
		return nil, fmt.Errorf("yamux server: %w", err)
	}
	return session, nil
}

// Dial connects to the server WebSocket endpoint and creates a yamux client session.
func Dial(ctx context.Context, serverURL string, tlsCfg *tls.Config, agentVersion string) (*yamux.Session, error) {
	return DialVia(ctx, serverURL, tlsCfg, agentVersion, nil)
}

// DialVia is Dial with an optional raw dialer. A non-nil dial connects the
// TCP session (for example through a relay) while TLS still uses serverURL.
func DialVia(ctx context.Context, serverURL string, tlsCfg *tls.Config, agentVersion string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*yamux.Session, error) {
	url := fmt.Sprintf("%s%s?proto=%s&agent=%s", serverURL, WSPath, ProtoVersion, agentVersion)

	transport := &http.Transport{TLSClientConfig: tlsCfg}
	if dial != nil {
		transport.DialContext = dial
	}
	httpClient := &http.Client{Transport: transport}

	conn, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		HTTPClient: httpClient,
	})
	if err != nil {
		if resp != nil {
			msg := readResponseBody(resp, 1024)
			return nil, &HandshakeError{
				StatusCode: resp.StatusCode,
				Message:    msg,
			}
		}
		return nil, fmt.Errorf("websocket dial: %w", err)
	}
	conn.SetReadLimit(MaxMessageBytes)

	netConn := websocket.NetConn(ctx, conn, websocket.MessageBinary)
	session, err := yamux.Client(netConn, YamuxConfig())
	if err != nil {
		netConn.Close()
		return nil, fmt.Errorf("yamux client: %w", err)
	}
	return session, nil
}

// ClientConn creates a gRPC client connection over a yamux session.
func ClientConn(sess *yamux.Session) (*grpc.ClientConn, error) {
	conn, err := grpc.NewClient(
		"passthrough:///opsx",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return sess.Open()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		return nil, fmt.Errorf("grpc client: %w", err)
	}
	return conn, nil
}

func readResponseBody(resp *http.Response, maxBytes int) string {
	if resp.Body == nil {
		return ""
	}
	buf := make([]byte, maxBytes)
	n, _ := resp.Body.Read(buf)
	resp.Body.Close()
	return string(buf[:n])
}
