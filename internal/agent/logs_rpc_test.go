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

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/task"
)

// TestTailLogsRPCWired exercises the TailLogs RPC end to end over a real
// gRPC connection (bufconn), wired exactly like serve(): the
// agentService wrapper delegates to the package-level TailLogs. Fake
// journalctl output must arrive as LogLine messages, the stream must end
// with EOF when follow=false, and a non-opsx unit must be rejected with
// InvalidArgument over the wire.
func TestTailLogsRPCWired(t *testing.T) {
	// __REALTIME_TIMESTAMP is microseconds; derive it from a fixed
	// second count so the usec→ms expectation cannot drift.
	const sec int64 = 1700000000
	out := strings.Join([]string{
		fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":"line-one","PRIORITY":"6"}`, sec*1000000),
		fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":"line-two","PRIORITY":"3"}`, (sec+1)*1000000),
	}, "\n") + "\n"
	orig := journalctlFn
	journalctlFn = func(_ context.Context, _ ...string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(out)), nil
	}
	t.Cleanup(func() { journalctlFn = orig })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	exec := task.NewExecutor(task.NewRegistry("monitor", nil, nil, ""), t.TempDir(), 1, logger)
	svc := task.NewService(exec, nil, logger)

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(srv, &agentService{Service: svc, collector: fakeFacts{hostname: "logs-test"}})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc client: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := agentv1.NewAgentServiceClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := client.TailLogs(ctx, &agentv1.LogRequest{
		Source:    "journald",
		Unit:      "opsx-demo",
		TailLines: 10,
	})
	if err != nil {
		t.Fatalf("TailLogs: %v", err)
	}
	var lines []*agentv1.LogLine
	for {
		ll, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		lines = append(lines, ll)
	}
	if len(lines) != 2 {
		t.Fatalf("received %d lines, want 2: %+v", len(lines), lines)
	}
	want := []struct {
		ts      int64
		stream  string
		message string
	}{
		{sec * 1000, "stdout", "line-one"},
		{(sec + 1) * 1000, "stderr", "line-two"},
	}
	for i, w := range want {
		got := lines[i]
		if got.GetTimestamp() != w.ts || got.GetStream() != w.stream || got.GetMessage() != w.message {
			t.Errorf("line[%d] = {ts:%d stream:%q message:%q}, want {ts:%d stream:%q message:%q}",
				i, got.GetTimestamp(), got.GetStream(), got.GetMessage(), w.ts, w.stream, w.message)
		}
	}

	// The unit prefix policy must surface over the RPC as
	// InvalidArgument (the error may arrive on the call or first Recv).
	badStream, err := client.TailLogs(ctx, &agentv1.LogRequest{Source: "journald", Unit: "nginx.service"})
	if err == nil {
		_, err = badStream.Recv()
	}
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("TailLogs(non-opsx unit) code = %v (err %v), want InvalidArgument", status.Code(err), err)
	}
}