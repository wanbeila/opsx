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

package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
	"github.com/suaniao-tech/opsx/internal/tsdb"
	"github.com/suaniao-tech/opsx/internal/wire"
)

// clockSkewWarnThreshold is the absolute agent/server clock difference
// above which a node is flagged with a warning once its skew is measured
// after joining. The node is still allowed to join; deployment gating is
// handled separately by the preflight clock check.
const clockSkewWarnThreshold = task.DefaultClockSkewThreshold

// controlService implements the agent-facing ControlService for one
// session. Every RPC is implicitly bound to the session's node ID; all
// other RPCs stay Unimplemented.
type controlService struct {
	agentv1.UnimplementedControlServiceServer
	srv  *Server
	sess *Session
}

// Hello records the agent version and whether it is outdated, and returns
// the node ID, the server version and the outdated flag.
func (c *controlService) Hello(ctx context.Context, req *agentv1.HelloRequest) (*agentv1.HelloResponse, error) {
	agentVersion := req.GetAgentVersion()
	outdated := wire.AgentOutdated(c.srv.opts.Version, agentVersion)
	// Hello records version and last_seen. Online status belongs to the
	// session loop, which already wrote it when the connection was accepted.
	if c.srv.ownsSession(c.sess) {
		if err := c.srv.store.UpdateNodeAgent(ctx, c.sess.NodeID, agentVersion, outdated, time.Now()); err != nil {
			return nil, status.Errorf(codes.Internal, "record hello: %v", err)
		}
	}
	if policy := req.GetPolicy(); policy != nil {
		if err := c.srv.store.SaveNodePolicySummary(ctx, c.sess.NodeID, store.NodePolicySummary{
			Mode:              policy.GetMode(),
			Terminal:          policy.GetTerminal(),
			PortForward:       policy.GetPortForward(),
			Scripts:           policy.GetScripts(),
			ReadonlyAllowlist: policy.GetReadonlyAllowlist(),
		}); err != nil {
			return nil, status.Errorf(codes.Internal, "record policy summary: %v", err)
		}
	}
	nodeID := c.sess.NodeID
	go func() {
		pushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if c.srv.deployments != nil {
			_ = c.srv.deployments.PushScrapeTargets(pushCtx, nodeID)
		}
		if err := c.pushRelays(pushCtx, nodeID); err != nil {
			c.srv.logger.Warn("server: push relays", "node", nodeID, "err", err)
		}
	}()
	return &agentv1.HelloResponse{
		NodeId:        c.sess.NodeID,
		ServerVersion: c.srv.opts.Version,
		Outdated:      outdated,
	}, nil
}

// pushRelays sends the node's relay-group addresses. An empty group is
// skipped. A missing group is reported to the caller.
func (c *controlService) pushRelays(ctx context.Context, nodeID string) error {
	node, err := c.srv.store.GetNode(ctx, nodeID)
	if err != nil {
		return err
	}
	if node.RelayGroup == "" {
		return nil
	}
	g, err := c.srv.store.GetRelayGroup(ctx, node.RelayGroup)
	if err != nil {
		return err
	}
	_, err = c.sess.AgentClient().SetRelays(ctx, &agentv1.RelayList{Addresses: g.Addresses})
	return err
}

// Heartbeat refreshes last_seen, measures the agent's clock skew against
// the receive time and flags an announced orderly shutdown.
func (c *controlService) Heartbeat(ctx context.Context, req *agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
	now := time.Now()
	if req.GetShuttingDown() {
		c.sess.markShuttingDown()
	}
	// A heartbeat after the session has ended must not refresh last_seen
	// or status. Status is written only when the session starts and ends.
	if !c.srv.ownsSession(c.sess) {
		return &agentv1.HeartbeatResponse{ServerTime: timestamppb.New(now)}, nil
	}
	if err := c.srv.store.TouchNodeSeen(ctx, c.sess.NodeID, now); err != nil {
		return nil, status.Errorf(codes.Internal, "record heartbeat: %v", err)
	}
	if agentTime := req.GetAgentTime(); agentTime != nil {
		skew := agentTime.AsTime().Sub(now)
		if err := c.srv.store.SetClockSkew(ctx, c.sess.NodeID, skew); err != nil {
			return nil, status.Errorf(codes.Internal, "record clock skew: %v", err)
		}
		if skew > clockSkewWarnThreshold || skew < -clockSkewWarnThreshold {
			c.srv.logger.Warn("server: node clock skew exceeds threshold",
				"node", c.sess.NodeID, "skew", skew, "threshold", clockSkewWarnThreshold)
		}
	}
	return &agentv1.HeartbeatResponse{ServerTime: timestamppb.New(now)}, nil
}

// ReportFacts stores the facts blob, serialized deterministically so that
// identical facts always produce identical bytes and the store's change
// detection works.
func (c *controlService) ReportFacts(ctx context.Context, req *agentv1.Facts) (*agentv1.Ack, error) {
	blob, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal facts: %v", err)
	}
	if _, err := c.srv.store.SaveFacts(ctx, c.sess.NodeID, blob, time.Now()); err != nil {
		return nil, status.Errorf(codes.Internal, "save facts: %v", err)
	}
	return &agentv1.Ack{}, nil
}

// PushMetrics receives the agent's streamed metric batches, drops series
// beyond the per-target/per-node ceilings (the limiter logs a warning for
// every drop), writes the allowed series to the embedded TSDB and records
// the agent's reported WAL backlog for backfill scheduling. The stream is
// acknowledged once the client half-closes it.
func (c *controlService) PushMetrics(stream agentv1.ControlService_PushMetricsServer) error {
	backfill := scrapeBackfill(stream.Context())
	for {
		batch, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&agentv1.Ack{})
		}
		if err != nil {
			return err
		}

		series := make([]*prompb.TimeSeries, 0, len(batch.GetTimeseries()))
		for _, ts := range batch.GetTimeseries() {
			series = append(series, toPromTimeSeries(ts))
		}
		target := batch.GetTarget()
		if target == "" {
			target = "agent"
		}
		allowed, dropped := c.srv.limiter.Check(c.sess.NodeID, target, series)
		if dropped > 0 && c.srv.OnSeriesDrop != nil {
			c.srv.OnSeriesDrop(c.sess.NodeID, target, dropped)
		}
		if err := c.srv.writeMetrics(stream.Context(), allowed); err != nil {
			return status.Errorf(codes.Internal, "write metrics: %v", err)
		}
		if !backfill {
			c.observeLiveScrapes(allowed, target)
		}
		c.srv.recordWALBacklog(c.sess.NodeID, batch.GetWalBytes(), batch.GetWalOldestTs())
	}
}

const scrapeObserveStaleAfter = 45 * time.Second

func scrapeBackfill(ctx context.Context) bool {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return false
	}
	vals := md.Get("opsx-backfill")
	return len(vals) > 0 && vals[0] == "1"
}

// observeLiveScrapes updates scrape alert state from successfully written
// live samples. Stale original timestamps are stored but ignored here.
func (c *controlService) observeLiveScrapes(series []*prompb.TimeSeries, batchTarget string) {
	if c.srv.OnScrapeObserve == nil {
		return
	}
	now := time.Now()
	for _, ts := range series {
		var name, target string
		for _, l := range ts.Labels {
			switch l.Name {
			case "__name__":
				name = l.Value
			case "target":
				target = l.Value
			}
		}
		if name != "opsx_scrape_up" || len(ts.Samples) == 0 {
			continue
		}
		if target == "" {
			target = batchTarget
		}
		if target == "" || target == "agent" {
			continue
		}
		sample := ts.Samples[len(ts.Samples)-1]
		at := time.UnixMilli(sample.Timestamp)
		if now.Sub(at) > scrapeObserveStaleAfter {
			continue
		}
		c.srv.OnScrapeObserve(c.sess.NodeID, target, at, sample.Value == 1)
	}
}

// writeMetrics stores the batch locally unless metrics_local=false, then
// forwards it to metrics_remote_write. Forward failures stay in the TSDB
// and are retried by the maintenance loop.
func (s *Server) writeMetrics(ctx context.Context, series []*prompb.TimeSeries) error {
	local, endpoint := s.metricsSink(ctx)
	return s.tsdb.Maintain(ctx, local, endpoint, series)
}

// metricsSink reads metrics_local and metrics_remote_write. A missing
// setting keeps the local TSDB and does not forward.
func (s *Server) metricsSink(ctx context.Context) (bool, string) {
	local := true
	if raw, err := s.store.GetSetting(ctx, tsdb.SettingMetricsLocal); err == nil && strings.TrimSpace(raw) == "false" {
		local = false
	}
	endpoint := ""
	if raw, err := s.store.GetSetting(ctx, tsdb.SettingMetricsRemoteWrite); err == nil {
		endpoint = strings.TrimSpace(raw)
	}
	return local, endpoint
}

// toPromTimeSeries converts one wire TimeSeries to the Prometheus
// remote_write representation consumed by the TSDB and the series
// limiter. Labels and samples map one-to-one; timestamps stay Unix
// milliseconds.
func toPromTimeSeries(ts *agentv1.TimeSeries) *prompb.TimeSeries {
	out := &prompb.TimeSeries{
		Labels:  make([]prompb.Label, 0, len(ts.GetLabels())),
		Samples: make([]prompb.Sample, 0, len(ts.GetSamples())),
	}
	for _, l := range ts.GetLabels() {
		out.Labels = append(out.Labels, prompb.Label{Name: l.GetName(), Value: l.GetValue()})
	}
	for _, s := range ts.GetSamples() {
		out.Samples = append(out.Samples, prompb.Sample{Value: s.GetValue(), Timestamp: s.GetTimestamp()})
	}
	return out
}

// ReportTaskEvents ingests the agent's streamed task events into the task
// service, which deduplicates them and applies the implied status
// transitions. Events for another node's task (or an unknown task) abort
// the stream. The stream is acknowledged once the client half-closes it.
func (c *controlService) ReportTaskEvents(stream agentv1.ControlService_ReportTaskEventsServer) error {
	for {
		ev, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&agentv1.Ack{})
		}
		if err != nil {
			return err
		}
		if err := c.srv.tasks.IngestEvents(c.sess.NodeID, []*agentv1.TaskEvent{ev}); err != nil {
			switch {
			case errors.Is(err, task.ErrForeignNode):
				return status.Errorf(codes.PermissionDenied, "ingest task event: %v", err)
			case errors.Is(err, store.ErrNotFound):
				return status.Errorf(codes.NotFound, "ingest task event: %v", err)
			default:
				return status.Errorf(codes.Internal, "ingest task event: %v", err)
			}
		}
	}
}

// ReportPolicyDenial records a task step the agent refused under its
// local policy: a warning log plus a chained audit entry.
func (c *controlService) ReportPolicyDenial(ctx context.Context, req *agentv1.PolicyDenial) (*agentv1.Ack, error) {
	c.srv.tasks.RecordDenial(c.sess.NodeID, req)
	return &agentv1.Ack{}, nil
}

// ReportAudit appends the agent's backfilled local audit records to the
// control-plane audit log, attributed to the session's node. The stream
// is acknowledged once the client half-closes it.
func (c *controlService) ReportAudit(stream agentv1.ControlService_ReportAuditServer) error {
	for {
		rec, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&agentv1.Ack{})
		}
		if err != nil {
			return err
		}
		ts := time.Now()
		if rec.GetTimestamp() > 0 {
			ts = time.UnixMilli(rec.GetTimestamp())
		}
		entry := audit.Entry{
			Timestamp:  ts,
			Actor:      "node:" + c.sess.NodeID,
			SourceIP:   c.sess.RemoteIP,
			Action:     rec.GetAction(),
			TargetType: "node",
			TargetID:   c.sess.NodeID,
			Params:     rec.GetDetail(),
			Result:     "success",
		}
		if err := audit.Log(stream.Context(), c.srv.store, entry); err != nil {
			return status.Errorf(codes.Internal, "append audit record: %v", err)
		}
	}
}

// RenewCertificate signs a new certificate for the session's node. The CSR
// must carry the same public key as the client certificate presented at
// handshake; a different key is refused with PermissionDenied so a stolen
// session cannot mint certificates for another key pair.
func (c *controlService) RenewCertificate(ctx context.Context, req *agentv1.RenewRequest) (*agentv1.RenewResponse, error) {
	csr, err := x509.ParseCertificateRequest(req.GetCsrDer())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "CSR signature: %v", err)
	}
	if !samePublicKey(csr.PublicKey, c.sess.cert.PublicKey) {
		return nil, status.Error(codes.PermissionDenied, "CSR public key does not match the session certificate")
	}
	node, err := c.srv.store.GetNode(ctx, c.sess.NodeID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "get node: %v", err)
	}
	cert, err := c.srv.ca.SignNode(req.GetCsrDer(), c.sess.NodeID, node.Role, c.srv.opts.CertTTL, time.Now())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "sign certificate: %v", err)
	}
	if err := c.srv.store.UpdateNodeCert(ctx, c.sess.NodeID, cert.SerialNumber.String(), cert.NotAfter); err != nil {
		return nil, status.Errorf(codes.Internal, "update node certificate: %v", err)
	}
	return &agentv1.RenewResponse{CertDer: cert.Raw}, nil
}

// samePublicKey reports whether two public keys are identical.
func samePublicKey(a, b crypto.PublicKey) bool {
	type equaler interface {
		Equal(crypto.PublicKey) bool
	}
	ea, ok := a.(equaler)
	if !ok {
		return false
	}
	return ea.Equal(b)
}
