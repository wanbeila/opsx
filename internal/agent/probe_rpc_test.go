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
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/agent/task"
)

// TestProbeRPC exercises the Probe RPC end to end over a real gRPC
// connection (bufconn), wired exactly like serve(): the agentService
// wrapper delegates to probe.Run. A free port and a clock item must both
// come back ok, and the result must carry the agent's wall clock.
func TestProbeRPC(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	exec := task.NewExecutor(task.NewRegistry("monitor", nil, nil, ""), t.TempDir(), 1, logger)
	svc := task.NewService(exec, nil, logger)

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	agentv1.RegisterAgentServiceServer(srv, &agentService{Service: svc, collector: fakeFacts{hostname: "probe-test"}})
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

	// Reserve an ephemeral port and release it so the probe finds it free.
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	req := &agentv1.ProbeRequest{Items: []*agentv1.ProbeItem{
		{Id: "port", Type: "port_free", Args: []byte(fmt.Sprintf(`{"port":%d}`, port))},
		{Id: "clock", Type: "clock", Args: []byte(`{}`)},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before := time.Now().UnixMilli()
	res, err := client.Probe(ctx, req)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	after := time.Now().UnixMilli()

	if res.GetAgentTime() == 0 {
		t.Error("agent_time = 0, want the agent wall clock in Unix milliseconds")
	}
	if res.GetAgentTime() < before || res.GetAgentTime() > after {
		t.Errorf("agent_time = %d, want within [%d, %d]", res.GetAgentTime(), before, after)
	}
	if len(res.GetOutcomes()) != len(req.GetItems()) {
		t.Fatalf("outcomes = %d, want %d", len(res.GetOutcomes()), len(req.GetItems()))
	}
	for i, out := range res.GetOutcomes() {
		if out.GetId() != req.GetItems()[i].GetId() {
			t.Errorf("outcome[%d].id = %q, want %q", i, out.GetId(), req.GetItems()[i].GetId())
		}
		if !out.GetOk() {
			t.Errorf("outcome[%d] (%s): ok=false, want true (message %q)", i, out.GetId(), out.GetMessage())
		}
		if out.GetMessage() == "" {
			t.Errorf("outcome[%d] (%s): empty message", i, out.GetId())
		}
	}

	// Occupy the port: the same RPC must now report the port as in use,
	// proving outcomes reflect real probe execution rather than a stub.
	occupied, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatalf("occupy port %d: %v", port, err)
	}
	defer occupied.Close()
	res, err = client.Probe(ctx, req)
	if err != nil {
		t.Fatalf("Probe (occupied port): %v", err)
	}
	if len(res.GetOutcomes()) != 2 {
		t.Fatalf("outcomes = %d, want 2", len(res.GetOutcomes()))
	}
	if res.GetOutcomes()[0].GetOk() {
		t.Errorf("occupied port %d: ok=true, want false (message %q)", port, res.GetOutcomes()[0].GetMessage())
	}
	if !res.GetOutcomes()[1].GetOk() {
		t.Error("clock outcome must stay ok while the port probe fails")
	}
}
