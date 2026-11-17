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
	"io"
	"time"

	"github.com/prometheus/prometheus/prompb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/wire"
)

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
	if err := c.srv.store.UpdateNodeSession(ctx, c.sess.NodeID, store.SessionUpdate{
		Status:       store.StatusOnline,
		Seen:         time.Now(),
		AgentVersion: agentVersion,
		Outdated:     outdated,
	}); err != nil {
		return nil, status.Errorf(codes.Internal, "record hello: %v", err)
	}
	return &agentv1.HelloResponse{
		NodeId:        c.sess.NodeID,
		ServerVersion: c.srv.opts.Version,
		Outdated:      outdated,
	}, nil
}

// Heartbeat refreshes last_seen, measures the agent's clock skew against
// the receive time and flags an announced orderly shutdown.
func (c *controlService) Heartbeat(ctx context.Context, req *agentv1.HeartbeatRequest) (*agentv1.HeartbeatResponse, error) {
	now := time.Now()
	if req.GetShuttingDown() {
		c.sess.markShuttingDown()
	}
	if err := c.srv.setNodeStatus(ctx, c.sess.NodeID, store.StatusOnline, now); err != nil {
		return nil, status.Errorf(codes.Internal, "record heartbeat: %v", err)
	}
	if agentTime := req.GetAgentTime(); agentTime != nil {
		skew := agentTime.AsTime().Sub(now)
		if err := c.srv.store.SetClockSkew(ctx, c.sess.NodeID, skew); err != nil {
			return nil, status.Errorf(codes.Internal, "record clock skew: %v", err)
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
		allowed, _ := c.srv.limiter.Check(c.sess.NodeID, "agent", series)
		if err := c.srv.tsdb.Write(allowed); err != nil {
			return status.Errorf(codes.Internal, "write metrics: %v", err)
		}
		c.srv.recordWALBacklog(c.sess.NodeID, batch.GetWalBytes(), batch.GetWalOldestTs())
	}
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
