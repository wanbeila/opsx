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

package store

import (
	"context"
	"fmt"
	"time"
)

// InsertTerminalSession records that a terminal session was opened.
// The recording bytes are not stored here.
func (s *Store) InsertTerminalSession(ctx context.Context, id, nodeID, actor string, opened time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO terminal_sessions (id, node_id, actor, opened_at) VALUES (?, ?, ?, ?)`,
		id, nodeID, actor, opened.UnixMilli())
	if err != nil {
		return fmt.Errorf("store: insert terminal session %q: %w", id, err)
	}
	return nil
}

// CloseTerminalSession marks the session closed. A missing row is not
// an error: the caller still has to finish the recording file.
func (s *Store) CloseTerminalSession(ctx context.Context, id string, closed time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE terminal_sessions SET closed_at = ? WHERE id = ? AND closed_at IS NULL`,
		closed.UnixMilli(), id)
	if err != nil {
		return fmt.Errorf("store: close terminal session %q: %w", id, err)
	}
	return nil
}
