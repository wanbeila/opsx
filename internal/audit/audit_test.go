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

package audit

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/store"
)

// openTestStore opens a fresh store in a temporary directory and
// registers cleanup.
func TestAppendTxRollsBackWithCaller(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	require.NoError(t, st.PutSetting(ctx, store.SeparationSetting, "on"))
	tx, err := st.DB().BeginTx(ctx, nil)
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx,
		`INSERT INTO settings (name, value) VALUES (?, ?)
		 ON CONFLICT(name) DO UPDATE SET value = excluded.value`,
		store.SeparationSetting, "")
	require.NoError(t, err)
	require.NoError(t, AppendTx(ctx, tx, Entry{
		Timestamp: time.UnixMilli(1_700_000_000_000),
		Actor:     "cli",
		Action:    "separation.disable",
		Result:    "success",
	}))
	require.NoError(t, tx.Rollback())

	got, err := st.GetSetting(ctx, store.SeparationSetting)
	require.NoError(t, err)
	require.Equal(t, "on", got)
	entries, err := ListAction(ctx, st, "separation.disable", time.UnixMilli(0))
	require.NoError(t, err)
	require.Empty(t, entries)
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "audit.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return st
}

// testEntry builds a fully populated entry. Times use whole milliseconds
// because storage precision is Unix milliseconds.
func testEntry(ts time.Time, action string) Entry {
	return Entry{
		Timestamp:  ts,
		Actor:      "alice",
		SourceIP:   "192.0.2.10",
		Action:     action,
		TargetType: "node",
		TargetID:   "node-1",
		Params:     `{"reason":"test"}`,
		Result:     "success",
	}
}

func TestAuditLogCreatesHashChain(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	base := time.UnixMilli(1_700_000_000_000)

	e1 := testEntry(base, "user.login")
	e2 := testEntry(base.Add(time.Second), "node.delete")
	require.NoError(t, Log(ctx, st, e1))
	require.NoError(t, Log(ctx, st, e2))

	entries, err := List(ctx, st, base.Add(-time.Hour), base.Add(time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, entries, 2)

	// List is descending: entries[0] is the second record written.
	second, first := entries[0], entries[1]
	require.Equal(t, e1, first.Entry, "fields must round-trip unchanged")
	require.Equal(t, e2, second.Entry)
	require.Empty(t, first.PrevHash, "the first record chains from nothing")
	require.Len(t, first.Hash, sha256.Size)
	require.Len(t, second.Hash, sha256.Size)
	require.Equal(t, first.Hash, second.PrevHash, "second prev_hash must equal first hash")
	require.NotEqual(t, first.Hash, second.Hash)

	require.NoError(t, VerifyChain(ctx, st))
}

func TestAuditChainDetectsTampering(t *testing.T) {
	base := time.UnixMilli(1_700_000_000_000)

	// seed writes two chained records and sanity-checks the chain.
	seed := func(t *testing.T) *store.Store {
		t.Helper()
		st := openTestStore(t)
		ctx := context.Background()
		require.NoError(t, Log(ctx, st, testEntry(base, "user.login")))
		require.NoError(t, Log(ctx, st, testEntry(base.Add(time.Second), "node.delete")))
		require.NoError(t, VerifyChain(ctx, st))
		return st
	}

	t.Run("modified field", func(t *testing.T) {
		st := seed(t)
		ctx := context.Background()
		_, err := st.DB().ExecContext(ctx,
			`UPDATE audit_logs SET action = 'node.reboot' WHERE id = (SELECT MIN(id) FROM audit_logs)`)
		require.NoError(t, err)
		require.ErrorIs(t, VerifyChain(ctx, st), ErrChainBroken)
	})

	t.Run("modified hash", func(t *testing.T) {
		st := seed(t)
		ctx := context.Background()
		_, err := st.DB().ExecContext(ctx,
			`UPDATE audit_logs SET hash = ? WHERE id = (SELECT MAX(id) FROM audit_logs)`,
			make([]byte, sha256.Size))
		require.NoError(t, err)
		require.ErrorIs(t, VerifyChain(ctx, st), ErrChainBroken)
	})

	t.Run("relinked prev_hash", func(t *testing.T) {
		st := seed(t)
		ctx := context.Background()
		_, err := st.DB().ExecContext(ctx,
			`UPDATE audit_logs SET prev_hash = NULL WHERE id = (SELECT MAX(id) FROM audit_logs)`)
		require.NoError(t, err)
		require.ErrorIs(t, VerifyChain(ctx, st), ErrChainBroken)
	})
}

func TestAuditListRespectsTimeRange(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	base := time.UnixMilli(1_700_000_000_000)

	for i, action := range []string{"a.one", "a.two", "a.three", "a.four"} {
		require.NoError(t, Log(ctx, st, testEntry(base.Add(time.Duration(i)*time.Hour), action)))
	}

	// Inclusive boundaries, descending order.
	got, err := List(ctx, st, base.Add(time.Hour), base.Add(2*time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, base.Add(2*time.Hour), got[0].Timestamp)
	require.Equal(t, "a.three", got[0].Action)
	require.Equal(t, base.Add(time.Hour), got[1].Timestamp)
	require.Equal(t, "a.two", got[1].Action)

	// Limit keeps the newest records in the range.
	got, err = List(ctx, st, base, base.Add(3*time.Hour), 2)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "a.four", got[0].Action)
	require.Equal(t, "a.three", got[1].Action)

	// A range outside all records is empty.
	got, err = List(ctx, st, base.Add(4*time.Hour), base.Add(5*time.Hour), 0)
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestAuditPurgeOlderThan(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	now := time.UnixMilli(time.Now().UnixMilli())
	old := now.Add(-200 * 24 * time.Hour)
	mid := now.Add(-100 * 24 * time.Hour)
	recent := now.Add(-24 * time.Hour)

	require.NoError(t, Log(ctx, st, testEntry(old, "a.old")))
	require.NoError(t, Log(ctx, st, testEntry(mid, "a.mid")))
	require.NoError(t, Log(ctx, st, testEntry(recent, "a.recent")))

	// The default 180-day retention cutoff removes only the oldest record.
	require.NoError(t, PurgeOlderThan(ctx, st, now.Add(-DefaultRetention)))
	got, err := List(ctx, st, old.Add(-time.Hour), now.Add(time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, recent, got[0].Timestamp)
	require.Equal(t, mid, got[1].Timestamp)

	// The surviving chain still verifies from its new anchor.
	require.NoError(t, VerifyChain(ctx, st))

	// A cutoff older than every record deletes nothing.
	require.NoError(t, PurgeOlderThan(ctx, st, old))
	got, err = List(ctx, st, old.Add(-time.Hour), now.Add(time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, got, 2)
}

func TestVerifyChainEmptyStore(t *testing.T) {
	st := openTestStore(t)
	require.NoError(t, VerifyChain(context.Background(), st))
}
