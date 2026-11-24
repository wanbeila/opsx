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
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/auth"
	"github.com/suaniao-tech/opsx/internal/store"
	"github.com/suaniao-tech/opsx/internal/task"
	"github.com/suaniao-tech/opsx/internal/terminal"
)

// terminalAuditParams is the only JSON stored on terminal.open and
// terminal.close. Session bytes never go here.
type terminalAuditParams struct {
	SessionID string `json:"session_id"`
	NodeID    string `json:"node_id"`
	Actor     string `json:"actor"`
}

// terminalHandler serves GET /api/v1/terminal/ws. Every open consumes a
// terminal.open approval. The handler does not look at an environment:
// nothing in the schema distinguishes production yet.
func terminalHandler(st *store.Store, sessions task.SessionLookup, dataDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sessions == nil || dataDir == "" {
			writeError(w, http.StatusNotImplemented, "terminal is not configured")
			return
		}
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			writeError(w, http.StatusBadRequest, "node_id is required")
			return
		}
		// Scope and liveness are checked before the approval is spent.
		// A missing or out-of-scope node is 404, same as the node API.
		node, err := st.GetNode(r.Context(), nodeID)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if err != nil {
			slog.Error("api: terminal node", "node_id", nodeID, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if !hideOutOfScope(w, r, st, node.Group) {
			return
		}
		agentSess, ok := sessions.Session(nodeID)
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "node is offline")
			return
		}
		if !consumeTerminalOpen(w, r, st, nodeID) {
			return
		}
		login := SessionFromContext(r.Context())
		if login == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		sessionID, err := auth.GenerateSessionID()
		if err != nil {
			slog.Error("api: terminal session id", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stream, err := agentSess.AgentClient().OpenTerminal(ctx)
		if err != nil {
			slog.Warn("api: open terminal", "node_id", nodeID, "error", err)
			writeError(w, http.StatusServiceUnavailable, "failed to open terminal")
			return
		}
		// OpenTerminal returns before the agent handler finishes. The
		// first Recv is the empty ready output, or the policy refusal.
		if _, rerr := stream.Recv(); rerr != nil {
			if status.Convert(rerr).Message() == "终端已关闭" {
				writeError(w, http.StatusForbidden, "终端已关闭")
				writeTerminalAudit(r, st, "terminal.open", sessionID, nodeID, login.Username, "failure")
				return
			}
			slog.Warn("api: terminal ready", "node_id", nodeID, "error", rerr)
			writeError(w, http.StatusServiceUnavailable, "failed to open terminal")
			return
		}

		rec := terminal.NewRecorder(dataDir)
		if err := rec.Open(sessionID, nodeID, login.Username); err != nil {
			slog.Error("api: open terminal recording", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		var wrote atomic.Bool
		defer func() {
			_ = rec.Close(sessionID)
			if !wrote.Load() {
				_ = os.RemoveAll(filepath.Join(dataDir, "terminal-recordings", sessionID))
			}
		}()
		if err := st.InsertTerminalSession(r.Context(), sessionID, nodeID, login.Username, time.Now()); err != nil {
			slog.Error("api: insert terminal session", "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeTerminalAudit(r, st, "terminal.open", sessionID, nodeID, login.Username, "success")
		var closeFailed atomic.Bool
		defer func() {
			_ = st.CloseTerminalSession(context.Background(), sessionID, time.Now())
			result := "success"
			if closeFailed.Load() {
				result = "failure"
			}
			writeTerminalAudit(r, st, "terminal.close", sessionID, nodeID, login.Username, result)
		}()

		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			slog.Warn("api: terminal websocket", "error", err)
			return
		}
		defer func() { _ = ws.Close(websocket.StatusNormalClosure, "") }()

		appendBytes := func(p []byte) error {
			if len(p) == 0 {
				return nil
			}
			if err := rec.Append(sessionID, p); err != nil {
				return err
			}
			wrote.Store(true)
			return nil
		}

		var closeOnce sync.Once
		endAgent := func() {
			closeOnce.Do(func() {
				_ = stream.Send(&agentv1.TerminalInput{SessionId: sessionID, Close: true})
			})
		}

		errCh := make(chan error, 1)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				out, rerr := stream.Recv()
				if rerr != nil {
					// A browser hang-up cancels ctx first and stays a
					// successful close. An agent error while the request
					// is still live ends the socket and is a failure.
					if !errors.Is(rerr, io.EOF) && ctx.Err() == nil {
						closeFailed.Store(true)
						cancel()
					}
					return
				}
				if len(out.GetData()) > 0 {
					if aerr := appendBytes(out.GetData()); aerr != nil {
						select {
						case errCh <- aerr:
						default:
						}
						return
					}
					if werr := ws.Write(ctx, websocket.MessageBinary, out.GetData()); werr != nil {
						select {
						case errCh <- werr:
						default:
						}
						return
					}
				}
				if out.GetClosed() {
					return
				}
			}
		}()
		defer func() {
			endAgent()
			cancel()
			wg.Wait()
		}()

		for {
			kind, data, rerr := ws.Read(ctx)
			if rerr != nil {
				return
			}
			if len(data) == 0 {
				continue
			}
			// Text frames carry window-size updates. Keystrokes stay on
			// binary frames, and any other text is still forwarded so
			// older clients that sent text keep working.
			if kind == websocket.MessageText {
				if cols, rows, ok := resizeFromBrowser(data); ok {
					payload := terminal.EncodeResize(cols, rows)
					if serr := stream.Send(&agentv1.TerminalInput{SessionId: sessionID, Data: payload}); serr != nil {
						slog.Warn("api: send terminal resize", "error", serr)
						return
					}
					continue
				}
			}
			if aerr := appendBytes(data); aerr != nil {
				slog.Warn("api: record terminal input", "error", aerr)
				return
			}
			if serr := stream.Send(&agentv1.TerminalInput{SessionId: sessionID, Data: data}); serr != nil {
				slog.Warn("api: send terminal input", "error", serr)
				return
			}
		}
	}
}

// consumeTerminalOpen consumes one approved terminal.open row bound to
// nodeID when that operation is in the approval policy. A missing id
// answers 202 and does not call the agent. When the policy omits
// terminal.open, the caller proceeds and the session is still audited.
// The node's environment is not consulted.
func consumeTerminalOpen(w http.ResponseWriter, r *http.Request, st *store.Store, nodeID string) bool {
	sess := SessionFromContext(r.Context())
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return false
	}
	now := time.Now()
	required, err := approvalRequired(r.Context(), st, "terminal.open")
	if err != nil {
		slog.Error("api: read terminal approval policy", "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	// A policy that omits terminal.open lets an authorized role connect
	// directly. The open and close are still audited and recorded.
	if !required {
		return true
	}
	id := strings.TrimSpace(r.URL.Query().Get("approval_id"))
	if id == "" {
		id = strings.TrimSpace(r.Header.Get("X-Approval-Id"))
	}
	if id == "" {
		writePendingApproval(w, r, st, sess.Username, "terminal.open", nodeID, now)
		return false
	}
	rec, err := st.GetApproval(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "approval not found")
		return false
	}
	if err != nil {
		slog.Error("api: get terminal approval", "id", id, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return false
	}
	if rec.Requester != sess.Username || rec.Operation != "terminal.open" || rec.Payload != nodeID {
		writeError(w, http.StatusConflict, "approval does not match this request")
		return false
	}
	if !rec.ExpiresAt.After(now) {
		writeError(w, http.StatusConflict, "approval expired")
		return false
	}
	if rec.Status != "approved" {
		writeError(w, http.StatusConflict, "approval is not approved")
		return false
	}
	if err := st.ConsumeApproval(r.Context(), id, sess.Username, "terminal.open", nodeID, now); err != nil {
		writeError(w, http.StatusConflict, "approval is not approved")
		return false
	}
	return true
}

func resizeFromBrowser(data []byte) (uint16, uint16, bool) {
	var msg struct {
		Type string `json:"type"`
		Cols int    `json:"cols"`
		Rows int    `json:"rows"`
	}
	if err := json.Unmarshal(data, &msg); err != nil || msg.Type != "resize" {
		return 0, 0, false
	}
	if msg.Cols < 1 || msg.Cols > 1000 || msg.Rows < 1 || msg.Rows > 1000 {
		return 0, 0, false
	}
	return uint16(msg.Cols), uint16(msg.Rows), true
}

func writeTerminalAudit(r *http.Request, st *store.Store, action, sessionID, nodeID, actor, result string) {
	blob, err := json.Marshal(terminalAuditParams{
		SessionID: sessionID,
		NodeID:    nodeID,
		Actor:     actor,
	})
	if err != nil {
		slog.Error("api: terminal audit params", "error", err)
		return
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     action,
		TargetType: "terminal",
		TargetID:   sessionID,
		Params:     string(blob),
		Result:     result,
	}
	// The request context is already canceled when the socket closes.
	// The close audit still has to land.
	if err := audit.Log(context.WithoutCancel(r.Context()), st, entry); err != nil {
		slog.Error("api: terminal audit", "action", action, "error", err)
	}
}
