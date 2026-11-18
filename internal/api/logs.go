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

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/task"
)

// defaultLogTailLines is the history depth requested when the tail query
// parameter is absent; it matches the agent-side default.
const defaultLogTailLines = 100

// opsxLogUnitPrefix restricts journald tailing to opsx-managed units at
// the API edge (the agent enforces the same prefix).
const opsxLogUnitPrefix = "opsx-"

// logLineView is the JSON representation of one streamed log line.
// Timestamp is Unix milliseconds, matching agentv1.LogLine.
type logLineView struct {
	Timestamp int64  `json:"timestamp"`
	Stream    string `json:"stream"`
	Message   string `json:"message"`
}

// logsHandler serves GET /api/v1/nodes/{id}/logs: it opens the node's
// TailLogs gRPC stream and forwards every line as a Server-Sent Event
// (`data: <LogLine JSON>`). The control plane stores nothing; the stream
// lives exactly as long as the HTTP request.
//
// Query parameters: source (journald|container, required), unit
// (journald, opsx- prefix), container (container), tail (default 100)
// and follow (default true). A node without a live session yields 503;
// when no session registry is configured the endpoint reports 501.
//
// The gRPC stream is bound to r.Context(): when the SSE client
// disconnects, the request context is cancelled, which cancels the
// stream and makes the agent kill its journalctl/docker child process.
// A stream error (other than EOF) ends the response with a terminal
// `event: error` SSE event; EOF ends it normally.
func logsHandler(sessions task.SessionLookup) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sessions == nil {
			writeError(w, http.StatusNotImplemented, "session registry not configured")
			return
		}
		req, err := parseLogRequest(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		nodeID := chi.URLParam(r, "id")
		sess, ok := sessions.Session(nodeID)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "node is offline")
			return
		}
		stream, err := sess.AgentClient().TailLogs(r.Context(), req)
		if err != nil {
			// The node may have gone offline between lookup and call.
			slog.Warn("api: start log stream", "node_id", nodeID, "error", err)
			writeError(w, http.StatusServiceUnavailable, "failed to start log stream")
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_ = rc.Flush()

		for {
			line, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return // follow=false history drained: normal end
			}
			if err != nil {
				if r.Context().Err() != nil {
					return // client gone; the stream is already cancelled
				}
				slog.Warn("api: log stream ended", "node_id", nodeID, "error", err)
				writeSSEError(w, rc, err.Error())
				return
			}
			blob, _ := json.Marshal(logLineView{
				Timestamp: line.GetTimestamp(),
				Stream:    line.GetStream(),
				Message:   line.GetMessage(),
			})
			if _, err := fmt.Fprintf(w, "data: %s\n\n", blob); err != nil {
				return // client disconnected mid-write
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	}
}

// parseLogRequest builds the TailLogs request from the query string.
// source selects the required unit/container parameter; tail defaults
// to 100 and follow defaults to true. Invalid values yield an error
// (rendered as 400 by the handler).
func parseLogRequest(r *http.Request) (*agentv1.LogRequest, error) {
	q := r.URL.Query()
	req := &agentv1.LogRequest{
		Source:    q.Get("source"),
		Unit:      strings.TrimSpace(q.Get("unit")),
		Container: strings.TrimSpace(q.Get("container")),
		TailLines: defaultLogTailLines,
		Follow:    true,
	}
	switch req.Source {
	case "journald":
		if req.Unit == "" {
			return nil, errors.New("unit is required for source=journald")
		}
		if !strings.HasPrefix(req.Unit, opsxLogUnitPrefix) {
			return nil, fmt.Errorf("unit must start with %q", opsxLogUnitPrefix)
		}
	case "container":
		if req.Container == "" {
			return nil, errors.New("container is required for source=container")
		}
	default:
		return nil, errors.New("source must be journald or container")
	}
	if v := q.Get("tail"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return nil, errors.New("tail must be a positive integer")
		}
		req.TailLines = n
	}
	if v := q.Get("follow"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("follow must be a boolean")
		}
		req.Follow = b
	}
	return req, nil
}

// writeSSEError emits the terminal SSE error event carrying
// {"error": msg} and flushes it to the client.
func writeSSEError(w http.ResponseWriter, rc *http.ResponseController, msg string) {
	blob, _ := json.Marshal(map[string]string{"error": msg})
	_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", blob)
	_ = rc.Flush()
}