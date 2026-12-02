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
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/coder/websocket"
	"github.com/spf13/cobra"
)

type portForwardSpec struct {
	LocalHost  string
	LocalPort  int
	RemoteHost string
	RemotePort int
}

// parsePortForwardSpec parses kubectl / ssh -L style mappings:
//   - "5432"                        -> defaultLocalHost:5432 -> 127.0.0.1:5432
//   - "15432:5432"                  -> defaultLocalHost:15432 -> 127.0.0.1:5432
//   - "15432:10.0.0.8:5432"         -> defaultLocalHost:15432 -> 10.0.0.8:5432
//   - "0.0.0.0:15432:10.0.0.8:5432" -> 0.0.0.0:15432 -> 10.0.0.8:5432
func parsePortForwardSpec(raw, defaultLocalHost string) (portForwardSpec, error) {
	if strings.TrimSpace(defaultLocalHost) == "" {
		defaultLocalHost = "127.0.0.1"
	}
	parts := strings.Split(strings.TrimSpace(raw), ":")
	parsePort := func(s string, allowZero bool) (int, error) {
		p, err := strconv.Atoi(strings.TrimSpace(s))
		min := 1
		if allowZero {
			min = 0
		}
		if err != nil || p < min || p > 65535 {
			return 0, fmt.Errorf("端口无效: %q", s)
		}
		return p, nil
	}
	switch len(parts) {
	case 1:
		rp, err := parsePort(parts[0], false)
		if err != nil {
			return portForwardSpec{}, err
		}
		return portForwardSpec{LocalHost: defaultLocalHost, LocalPort: rp, RemoteHost: "127.0.0.1", RemotePort: rp}, nil
	case 2:
		lp, err := parsePort(parts[0], true)
		if err != nil {
			return portForwardSpec{}, err
		}
		rp, err := parsePort(parts[1], false)
		if err != nil {
			return portForwardSpec{}, err
		}
		return portForwardSpec{LocalHost: defaultLocalHost, LocalPort: lp, RemoteHost: "127.0.0.1", RemotePort: rp}, nil
	case 3:
		lp, err := parsePort(parts[0], true)
		if err != nil {
			return portForwardSpec{}, err
		}
		rh := strings.TrimSpace(parts[1])
		if rh == "" {
			rh = "127.0.0.1"
		}
		rp, err := parsePort(parts[2], false)
		if err != nil {
			return portForwardSpec{}, err
		}
		return portForwardSpec{LocalHost: defaultLocalHost, LocalPort: lp, RemoteHost: rh, RemotePort: rp}, nil
	case 4:
		lh := strings.TrimSpace(parts[0])
		if lh == "" {
			lh = defaultLocalHost
		}
		lp, err := parsePort(parts[1], true)
		if err != nil {
			return portForwardSpec{}, err
		}
		rh := strings.TrimSpace(parts[2])
		if rh == "" {
			rh = "127.0.0.1"
		}
		rp, err := parsePort(parts[3], false)
		if err != nil {
			return portForwardSpec{}, err
		}
		return portForwardSpec{LocalHost: lh, LocalPort: lp, RemoteHost: rh, RemotePort: rp}, nil
	default:
		return portForwardSpec{}, fmt.Errorf("无效的端口映射格式 %q（示例: 15432:5432 或 15432:127.0.0.1:5432）", raw)
	}
}

func newPortForwardCommand() *cobra.Command {
	var (
		address string
		caFile  string
	)
	cmd := &cobra.Command{
		Use:   "port-forward <node-id> <spec> [spec...]",
		Short: "将远端被管主机的 TCP 端口映射到本地（类似 kubectl port-forward）",
		Example: strings.Join([]string{
			"  opsx port-forward node-1 15432:5432",
			"  opsx port-forward node-1 18080:127.0.0.1:8080 16379:6379",
			"  opsx port-forward node-1 0.0.0.0:15432:127.0.0.1:5432",
		}, "\n"),
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			nodeID := strings.TrimSpace(args[0])
			if nodeID == "" {
				return errors.New("节点 ID 不能为空")
			}
			specs := make([]portForwardSpec, 0, len(args)-1)
			for _, raw := range args[1:] {
				sp, err := parsePortForwardSpec(raw, address)
				if err != nil {
					return err
				}
				specs = append(specs, sp)
			}
			sess, err := loadCLISession()
			if err != nil {
				return err
			}
			httpClient, err := newAPIClient(caFile)
			if err != nil {
				return err
			}
			// Long-lived WebSocket streams must not inherit the 60s request timeout.
			httpClient.Timeout = 0

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			return runCLIPortForward(ctx, sess, httpClient, nodeID, specs, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	cmd.Flags().StringVar(&address, "address", "127.0.0.1", "本地默认监听地址")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "站点 CA PEM 文件")
	return cmd
}

func runCLIPortForward(
	ctx context.Context,
	sess *cliSession,
	httpClient *http.Client,
	nodeID string,
	specs []portForwardSpec,
	out io.Writer,
	errOut io.Writer,
) error {
	baseURL, err := portForwardWSBaseURL(sess.Server, nodeID)
	if err != nil {
		return err
	}

	listeners := make([]net.Listener, 0, len(specs))
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()

	var wg sync.WaitGroup
	for _, sp := range specs {
		ln, lerr := net.Listen("tcp", net.JoinHostPort(sp.LocalHost, strconv.Itoa(sp.LocalPort)))
		if lerr != nil {
			return fmt.Errorf("监听本地 %s:%d 失败: %w", sp.LocalHost, sp.LocalPort, lerr)
		}
		listeners = append(listeners, ln)
		fmt.Fprintf(out, "Forwarding from %s -> %s (%s:%d)\n", ln.Addr().String(), nodeID, sp.RemoteHost, sp.RemotePort)

		spec := sp
		wg.Add(1)
		go func(listener net.Listener) {
			defer wg.Done()
			for {
				conn, aerr := listener.Accept()
				if aerr != nil {
					if ctx.Err() != nil || errors.Is(aerr, net.ErrClosed) {
						return
					}
					fmt.Fprintf(errOut, "接受本地连接失败: %v\n", aerr)
					continue
				}
				go bridgeCLIConn(ctx, baseURL, sess.SessionCookie, httpClient, spec, conn, errOut)
			}
		}(ln)
	}

	<-ctx.Done()
	for _, ln := range listeners {
		_ = ln.Close()
	}
	wg.Wait()
	return nil
}

func portForwardWSBaseURL(serverURL, nodeID string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(serverURL), "/"))
	if err != nil {
		return nil, fmt.Errorf("无效的控制面地址 %q: %w", serverURL, err)
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
	default:
		return nil, fmt.Errorf("不支持的控制面协议 %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/nodes/" + url.PathEscape(nodeID) + "/port-forward/ws"
	return u, nil
}

func bridgeCLIConn(
	parentCtx context.Context,
	baseURL *url.URL,
	sessionCookie string,
	httpClient *http.Client,
	spec portForwardSpec,
	conn net.Conn,
	errOut io.Writer,
) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	target := *baseURL
	q := url.Values{}
	q.Set("host", spec.RemoteHost)
	q.Set("port", strconv.Itoa(spec.RemotePort))
	target.RawQuery = q.Encode()

	ws, resp, err := websocket.Dial(ctx, target.String(), &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: http.Header{"Cookie": {"opsx_session=" + sessionCookie}},
	})
	if err != nil {
		detail := err.Error()
		if resp != nil && resp.Body != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if msg := strings.TrimSpace(string(body)); msg != "" {
				detail = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, msg)
			}
		}
		fmt.Fprintf(errOut, "端口转发 %s:%d 连接失败: %s\n", spec.RemoteHost, spec.RemotePort, detail)
		return
	}
	ws.SetReadLimit(1 << 20)
	defer func() { _ = ws.Close(websocket.StatusNormalClosure, "") }()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			_, data, rerr := ws.Read(ctx)
			if rerr != nil {
				_ = conn.Close()
				return
			}
			if len(data) > 0 {
				if _, werr := conn.Write(data); werr != nil {
					cancel()
					return
				}
			}
		}
	}()

	buf := make([]byte, 32*1024)
	for {
		n, rerr := conn.Read(buf)
		if n > 0 {
			if werr := ws.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	cancel()
	wg.Wait()
}
