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
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/audit"
	"github.com/suaniao-tech/opsx/internal/change"
	"github.com/suaniao-tech/opsx/internal/store"
)

// requestInEnvironment tags r so authorizeChange evaluates that
// environment's window and freeze. An empty name leaves the site settings
// in effect.
func requestInEnvironment(r *http.Request, name string) *http.Request {
	name = strings.TrimSpace(name)
	if name == "" {
		return r
	}
	return r.WithContext(change.WithEnvironment(r.Context(), name))
}

// authorizeChange applies ?override=true and the service gate before a
// mutating deployment or product call. A denied gate is 403. When the
// query asks for an override, the decision is audited as change.override
// in addition to the route's own audit entry. The returned context carries
// the override mark so the asynchronous call sees the same decision.
func authorizeChange(w http.ResponseWriter, r *http.Request, st *store.Store, gate func(context.Context) error, targetType, targetID string) (context.Context, bool) {
	ctx := r.Context()
	override := r.URL.Query().Get("override") == "true"
	if override {
		ctx = change.WithOverride(ctx)
	}
	if gate != nil {
		if err := gate(ctx); err != nil {
			if override {
				writeOverrideAudit(r, st, targetType, targetID, "denied")
			}
			writeError(w, http.StatusForbidden, err.Error())
			return ctx, false
		}
	}
	if override {
		writeOverrideAudit(r, st, targetType, targetID, "success")
	}
	return ctx, true
}

func writeOverrideAudit(r *http.Request, st *store.Store, targetType, targetID, result string) {
	actor := "anonymous"
	if sess := SessionFromContext(r.Context()); sess != nil {
		actor = sess.Username
	}
	err := audit.Log(r.Context(), st, audit.Entry{
		Timestamp:  time.Now(),
		Actor:      actor,
		SourceIP:   sourceIP(r),
		Action:     "change.override",
		TargetType: targetType,
		TargetID:   targetID,
		Params:     "override=true",
		Result:     result,
	})
	if err != nil {
		slog.Error("api: audit change.override", "error", err)
	}
}
