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
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
	"github.com/suaniao-tech/opsx/internal/identity"
)

// openTestStore opens a fresh store in a temporary directory and registers
// cleanup.
func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"), "")
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

// testNode builds a node record with all fields populated. Times use whole
// milliseconds because storage precision is Unix milliseconds.
func testNode(id string) Node {
	return Node{
		ID:       id,
		Hostname: id + ".example.com",
		Role:     pki.RoleAgent,
		Group:    "default",
		Identity: identity.Features{
			MachineID:   "mid-" + id,
			MACs:        []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"},
			Hostname:    id,
			DiskSerials: []string{"disk-001"},
		},
		CertSerial:   "serial-" + id,
		CertNotAfter: time.UnixMilli(1_800_000_000_000),
		Status:       StatusPending,
		LastAddr:     "10.0.0.1:7001",
		AgentVersion: "0.1.0",
		CreatedAt:    time.UnixMilli(1_700_000_000_000),
		AccessMode:   AccessModeAgent,
		SSH: NodeSSHConfig{
			Port:           22,
			AuthType:       "key",
			CredentialMode: SSHCredentialEphemeral,
			SecretSealed:   []byte{},
			DeployRoot:     "/opt/apps",
		},
	}
}

func TestOpenAppliesMigrationsIdempotently(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")

	s1, err := Open(context.Background(), path, "")
	require.NoError(t, err)
	var v1 int
	require.NoError(t, s1.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v1))
	require.GreaterOrEqual(t, v1, 5, "all migrations through 0005 must be applied")
	require.NoError(t, s1.Close())

	s2, err := Open(context.Background(), path, "")
	require.NoError(t, err)
	defer s2.Close()
	var v2 int
	require.NoError(t, s2.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v2))
	require.Equal(t, v1, v2, "reopening must not re-apply migrations")

	// The schema must be usable after the second open.
	var n int
	require.NoError(t, s2.db.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&n))
	require.Equal(t, 0, n)
}

func TestSecretsRoundTripAndNotFound(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	_, err := s.GetSecret(ctx, "ca-key")
	require.ErrorIs(t, err, ErrNotFound)

	blob := []byte{0x01, 0x02, 0x03}
	require.NoError(t, s.PutSecret(ctx, "ca-key", blob))
	got, err := s.GetSecret(ctx, "ca-key")
	require.NoError(t, err)
	require.Equal(t, blob, got)

	// PutSecret overwrites an existing name.
	require.NoError(t, s.PutSecret(ctx, "ca-key", []byte{0x09}))
	got, err = s.GetSecret(ctx, "ca-key")
	require.NoError(t, err)
	require.Equal(t, []byte{0x09}, got)
}

func TestSettingsRoundTripAndNotFound(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	_, err := s.GetSetting(ctx, "site-name")
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, s.PutSetting(ctx, "site-name", "prod"))
	got, err := s.GetSetting(ctx, "site-name")
	require.NoError(t, err)
	require.Equal(t, "prod", got)

	require.NoError(t, s.PutSetting(ctx, "site-name", "staging"))
	got, err = s.GetSetting(ctx, "site-name")
	require.NoError(t, err)
	require.Equal(t, "staging", got)
}

func TestHasSealedData(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	has, err := s.HasSealedData(ctx)
	require.NoError(t, err)
	require.False(t, has)

	require.NoError(t, s.PutSecret(ctx, "ca-key", []byte{0x01}))
	has, err = s.HasSealedData(ctx)
	require.NoError(t, err)
	require.True(t, has)
}

func TestListSecretNames(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	for _, name := range []string{"site:b", "site:a", "dep:1:p", "ca-key"} {
		require.NoError(t, s.PutSecret(ctx, name, []byte{0x01}))
	}

	got, err := s.ListSecretNames(ctx, "site:")
	require.NoError(t, err)
	require.Equal(t, []string{"site:a", "site:b"}, got)

	got, err = s.ListSecretNames(ctx, "dep:")
	require.NoError(t, err)
	require.Equal(t, []string{"dep:1:p"}, got)

	// Empty prefix lists everything, sorted by name.
	got, err = s.ListSecretNames(ctx, "")
	require.NoError(t, err)
	require.Equal(t, []string{"ca-key", "dep:1:p", "site:a", "site:b"}, got)

	got, err = s.ListSecretNames(ctx, "zzz")
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestConsumeJoinTokenOnce(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	hash := []byte("secret-hash")

	require.NoError(t, s.CreateJoinToken(ctx, JoinToken{
		ID:         "t1",
		SecretHash: hash,
		Group:      "default",
		ExpiresAt:  now.Add(time.Hour),
		CreatedAt:  now,
	}))

	got, err := s.ConsumeJoinToken(ctx, "t1", hash, now, "n1")
	require.NoError(t, err)
	require.Equal(t, "n1", got.UsedBy)
	require.NotNil(t, got.UsedAt)
	require.Equal(t, now.UnixMilli(), got.UsedAt.UnixMilli())
	require.Equal(t, "default", got.Group)

	_, err = s.ConsumeJoinToken(ctx, "t1", hash, now, "n2")
	require.ErrorIs(t, err, ErrTokenInvalid)
}

func TestConsumeJoinTokenExpired(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	hash := []byte("secret-hash")

	require.NoError(t, s.CreateJoinToken(ctx, JoinToken{
		ID:         "t1",
		SecretHash: hash,
		ExpiresAt:  now.Add(-time.Hour),
		CreatedAt:  now.Add(-2 * time.Hour),
	}))

	_, err := s.ConsumeJoinToken(ctx, "t1", hash, now, "n1")
	require.ErrorIs(t, err, ErrTokenInvalid)
}

func TestConsumeJoinTokenWrongSecret(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateJoinToken(ctx, JoinToken{
		ID:         "t1",
		SecretHash: []byte("right-hash"),
		ExpiresAt:  now.Add(time.Hour),
		CreatedAt:  now,
	}))

	_, err := s.ConsumeJoinToken(ctx, "t1", []byte("wrong-hash"), now, "n1")
	require.ErrorIs(t, err, ErrTokenInvalid)

	// A failed attempt must not burn the token.
	got, err := s.ConsumeJoinToken(ctx, "t1", []byte("right-hash"), now, "n1")
	require.NoError(t, err)
	require.Equal(t, "n1", got.UsedBy)
}

func TestConsumeJoinTokenConcurrent(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)
	hash := []byte("secret-hash")

	require.NoError(t, s.CreateJoinToken(ctx, JoinToken{
		ID:         "t1",
		SecretHash: hash,
		ExpiresAt:  now.Add(time.Hour),
		CreatedAt:  now,
	}))

	const workers = 20
	var success atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			nodeID := fmt.Sprintf("n%d", i)
			_, err := s.ConsumeJoinToken(ctx, "t1", hash, now, nodeID)
			if err == nil {
				success.Add(1)
			} else if !errors.Is(err, ErrTokenInvalid) {
				t.Errorf("worker %d: unexpected error: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	require.Equal(t, int32(1), success.Load(), "exactly one consumer must succeed")
}

func TestDeleteNodeAddsDenylist(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateNode(ctx, testNode("n1")))
	_, err := s.SaveFacts(ctx, "n1", []byte("facts"), now)
	require.NoError(t, err)

	require.NoError(t, s.DeleteNode(ctx, "n1", "removed by admin"))

	_, err = s.GetNode(ctx, "n1")
	require.ErrorIs(t, err, ErrNotFound)

	denied, err := s.IsDenied(ctx, "n1")
	require.NoError(t, err)
	require.True(t, denied)

	_, err = s.GetFacts(ctx, "n1")
	require.ErrorIs(t, err, ErrNotFound)

	ids, err := s.DeniedIDs(ctx)
	require.NoError(t, err)
	_, ok := ids["n1"]
	require.True(t, ok)

	// Deleting an unknown node reports ErrNotFound.
	require.ErrorIs(t, s.DeleteNode(ctx, "n1", "again"), ErrNotFound)
}

func TestUpdateNodeSessionKeepsAddrWhenEmpty(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	n := testNode("n1")
	require.NoError(t, s.CreateNode(ctx, n))

	// Empty Addr and AgentVersion must keep the stored values.
	require.NoError(t, s.UpdateNodeSession(ctx, "n1", SessionUpdate{
		Status: StatusOnline,
		Seen:   now,
	}))
	got, err := s.GetNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, StatusOnline, got.Status)
	require.Equal(t, n.LastAddr, got.LastAddr)
	require.Equal(t, n.AgentVersion, got.AgentVersion)
	require.NotNil(t, got.LastSeen)
	require.Equal(t, now.UnixMilli(), got.LastSeen.UnixMilli())

	// Non-empty values overwrite.
	require.NoError(t, s.UpdateNodeSession(ctx, "n1", SessionUpdate{
		Status:       StatusOffline,
		Addr:         "10.0.0.2:7002",
		Seen:         now.Add(time.Minute),
		AgentVersion: "0.2.0",
		Outdated:     true,
	}))
	got, err = s.GetNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, StatusOffline, got.Status)
	require.Equal(t, "10.0.0.2:7002", got.LastAddr)
	require.Equal(t, "0.2.0", got.AgentVersion)
	require.True(t, got.Outdated)

	require.NoError(t, s.TouchNodeSeen(ctx, "n1", now.Add(2*time.Minute)))
	got, err = s.GetNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, StatusOffline, got.Status, "touching last_seen must not change status")
	require.Equal(t, now.Add(2*time.Minute).UnixMilli(), got.LastSeen.UnixMilli())

	changed, err := s.SetNodeStatusIf(ctx, "n1", StatusOnline, StatusStopped)
	require.NoError(t, err)
	require.False(t, changed)
	changed, err = s.SetNodeStatusIf(ctx, "n1", StatusOffline, StatusStopped)
	require.NoError(t, err)
	require.True(t, changed)
	got, err = s.GetNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, StatusStopped, got.Status)
	require.Equal(t, now.Add(2*time.Minute).UnixMilli(), got.LastSeen.UnixMilli())

	require.ErrorIs(t, s.UpdateNodeSession(ctx, "missing", SessionUpdate{Status: StatusOnline, Seen: now}), ErrNotFound)
}

func TestSaveFactsHistoryOnlyOnChange(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	t0 := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateNode(ctx, testNode("n1")))

	changed, err := s.SaveFacts(ctx, "n1", []byte("x"), t0)
	require.NoError(t, err)
	require.True(t, changed)

	changed, err = s.SaveFacts(ctx, "n1", []byte("x"), t0.Add(time.Second))
	require.NoError(t, err)
	require.False(t, changed)

	changed, err = s.SaveFacts(ctx, "n1", []byte("y"), t0.Add(2*time.Second))
	require.NoError(t, err)
	require.True(t, changed)

	got, err := s.GetFacts(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, []byte("y"), got)

	hist, err := s.FactsHistory(ctx, "n1")
	require.NoError(t, err)
	require.Len(t, hist, 2)
	require.Equal(t, []byte("x"), hist[0].Facts)
	require.Equal(t, t0.UnixMilli(), hist[0].ChangedAt.UnixMilli())
	require.Equal(t, []byte("y"), hist[1].Facts)
	require.Equal(t, t0.Add(2*time.Second).UnixMilli(), hist[1].ChangedAt.UnixMilli())

	_, err = s.GetFacts(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestNodeIdentityRoundTrip(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()

	n := testNode("n1")
	require.NoError(t, s.CreateNode(ctx, n))

	got, err := s.GetNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, n.Identity, got.Identity)
	require.Equal(t, n, got, "all node fields must round-trip")

	_, err = s.GetNode(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestNodeListAndUpdateHelpers(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.UnixMilli(1_700_000_000_000)

	require.NoError(t, s.CreateNode(ctx, testNode("n2")))
	require.NoError(t, s.CreateNode(ctx, testNode("n1")))

	nodes, err := s.ListNodes(ctx)
	require.NoError(t, err)
	require.Len(t, nodes, 2)
	require.Equal(t, "n1", nodes[0].ID)
	require.Equal(t, "n2", nodes[1].ID)

	require.NoError(t, s.UpdateNodeCert(ctx, "n1", "serial-new", now.Add(24*time.Hour)))
	require.NoError(t, s.SetClockSkew(ctx, "n1", 1500*time.Millisecond))
	require.NoError(t, s.MarkSuspectedCopy(ctx, "n1"))

	got, err := s.GetNode(ctx, "n1")
	require.NoError(t, err)
	require.Equal(t, "serial-new", got.CertSerial)
	require.Equal(t, now.Add(24*time.Hour).UnixMilli(), got.CertNotAfter.UnixMilli())
	require.Equal(t, 1500*time.Millisecond, got.ClockSkew)
	require.True(t, got.SuspectedCopy)

	assert.ErrorIs(t, s.UpdateNodeCert(ctx, "missing", "s", now), ErrNotFound)
	assert.ErrorIs(t, s.SetClockSkew(ctx, "missing", 0), ErrNotFound)
	assert.ErrorIs(t, s.MarkSuspectedCopy(ctx, "missing"), ErrNotFound)
}
