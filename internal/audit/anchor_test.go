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
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestParseRetentionFloor(t *testing.T) {
	floor := 180 * 24 * time.Hour
	got, err := ParseRetention("180d")
	require.NoError(t, err)
	require.Equal(t, floor, got)
	got, err = ParseRetention("4320h")
	require.NoError(t, err)
	require.Equal(t, floor, got)
	got, err = ParseRetention("365d")
	require.NoError(t, err)
	require.Greater(t, got, floor)
	for _, raw := range []string{"90d", "179d", ""} {
		_, err = ParseRetention(raw)
		require.ErrorContains(t, err, "audit retention below 180d")
	}
}

func TestWriteAnchorReplacesHead(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "head.txt")

	head, err := ChainHead(ctx, st)
	require.NoError(t, err)
	require.Equal(t, bytes.Repeat([]byte{0}, 32), head)
	require.NoError(t, WriteAnchor(path, head))
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "sha256:"+hex.EncodeToString(head)+"\n", string(body))

	require.NoError(t, Log(ctx, st, testEntry(time.UnixMilli(1_700_000_000_000), "node.adopt")))
	head, err = ChainHead(ctx, st)
	require.NoError(t, err)
	require.NotEqual(t, bytes.Repeat([]byte{0}, 32), head)
	require.NoError(t, WriteAnchor(path, head))
	body, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "sha256:"+hex.EncodeToString(head)+"\n", string(body))

	missing := filepath.Join(dir, "no-such", "head.txt")
	err = WriteAnchor(missing, bytes.Repeat([]byte{0}, 32))
	require.Error(t, err)
	_, statErr := os.Stat(missing)
	require.ErrorIs(t, statErr, os.ErrNotExist)

	bad := filepath.Join(dir, "bad.txt")
	err = WriteAnchor(bad, []byte{1, 2, 3})
	require.Error(t, err)
	_, statErr = os.Stat(bad)
	require.ErrorIs(t, statErr, os.ErrNotExist)
}

func TestDialForwarderOff(t *testing.T) {
	w, err := DialForwarder("")
	require.NoError(t, err)
	require.Nil(t, w)

	_, err = DialForwarder("file:///tmp/x")
	require.ErrorContains(t, err, "audit syslog address")
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestForwardRetriesAfterDialError(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	base := time.UnixMilli(1_700_000_000_000)
	require.NoError(t, Log(ctx, st, testEntry(base, "node.adopt")))
	require.NoError(t, Log(ctx, st, testEntry(base.Add(time.Second), "node.revoke")))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	_, err = DialForwarder("tcp://" + addr)
	require.Error(t, err)

	got, err := ForwardNew(ctx, st, failWriter{}, 0)
	require.Error(t, err)
	require.Equal(t, int64(0), got)

	var buf bytes.Buffer
	got, err = ForwardNew(ctx, st, &buf, 0)
	require.NoError(t, err)
	rows, err := List(ctx, st, base.Add(-time.Hour), base.Add(time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	var secondID int64
	for _, row := range rows {
		if row.ID > secondID {
			secondID = row.ID
		}
	}
	require.Equal(t, secondID, got)
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	require.Len(t, lines, 2)
	for _, row := range rows {
		require.Contains(t, buf.String(), "sha256:"+hex.EncodeToString(row.Hash))
	}
	require.True(t, strings.HasSuffix(buf.String(), "\n"))
}

func TestMaintainWritesHeadAndForwards(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "head.txt")
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })

	require.NoError(t, st.PutSetting(ctx, "audit_anchor_file", path))
	require.NoError(t, st.PutSetting(ctx, "audit_syslog", "udp://"+pc.LocalAddr().String()))
	base := time.Now().UTC().Truncate(time.Millisecond)
	require.NoError(t, Log(ctx, st, testEntry(base, "node.adopt")))
	require.NoError(t, Maintain(ctx, st))

	head, err := ChainHead(ctx, st)
	require.NoError(t, err)
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "sha256:"+hex.EncodeToString(head)+"\n", string(body))

	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Contains(t, string(buf[:n]), "node.adopt")

	cursor, err := st.GetSetting(ctx, "audit_syslog_cursor")
	require.NoError(t, err)
	require.NoError(t, pc.Close())

	// A closed UDP port still accepts writes on Windows, so the retry uses a
	// TCP port that has just been closed and therefore refuses the dial.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	tcpAddr := ln.Addr().String()
	require.NoError(t, ln.Close())
	require.NoError(t, st.PutSetting(ctx, "audit_syslog", "tcp://"+tcpAddr))

	require.NoError(t, Log(ctx, st, testEntry(base.Add(time.Second), "node.revoke")))
	require.Error(t, Maintain(ctx, st))
	again, err := st.GetSetting(ctx, "audit_syslog_cursor")
	require.NoError(t, err)
	require.Equal(t, cursor, again)

	rows, err := List(ctx, st, base.Add(-time.Hour), base.Add(time.Hour), 0)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	var firstID, secondID int64
	for _, row := range rows {
		if firstID == 0 || row.ID < firstID {
			firstID = row.ID
		}
		if row.ID > secondID {
			secondID = row.ID
		}
	}
	require.Equal(t, strconv.FormatInt(firstID, 10), cursor)
	require.NotEqual(t, strconv.FormatInt(secondID, 10), cursor)
}

func TestFormatSyslogStaysOneLine(t *testing.T) {
	e := StoredEntry{
		Entry: Entry{
			Timestamp:  time.Unix(1_700_000_000, 0).UTC(),
			Actor:      "x\n999 2026-01-01T00:00:00Z admin user.delete user bob success sha256:00",
			Action:     "login.fail\r",
			TargetType: "user",
			TargetID:   "bob y",
			Params:     "a\nb",
			Result:     "failure",
		},
		ID:   7,
		Hash: bytes.Repeat([]byte{1}, 32),
	}
	line := FormatSyslog(e)
	require.Equal(t, 1, strings.Count(line, "\n"))
	require.True(t, strings.HasSuffix(line, "\n"))
	require.NotContains(t, strings.TrimRight(line, "\n"), "\n")
	require.NotContains(t, line, "\r")
	require.NotContains(t, line, " bob ")
	require.Contains(t, line, "sha256:"+hex.EncodeToString(e.Hash))
}

func TestParseSyslogAddrShape(t *testing.T) {
	require.NoError(t, ParseSyslogAddr(""))
	require.NoError(t, ParseSyslogAddr("udp://127.0.0.1:514"))
	require.NoError(t, ParseSyslogAddr("tcp://[::1]:514"))
	for _, addr := range []string{
		"udp://host",
		"udp://host:99999",
		"udp://host:0",
		"udp://host:514/path",
		"udp://u:p@host:514",
		"udp://host:514?x=1",
		"udp://host:514#frag",
		"udp://:514",
		"file:///tmp/x",
	} {
		require.ErrorContains(t, ParseSyslogAddr(addr), "audit syslog address", addr)
	}
}

func TestMaintainReturnsWhenForwardStalls(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := openTestStore(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	t.Cleanup(func() {
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
	})

	require.NoError(t, st.PutSetting(ctx, "audit_syslog", "tcp://"+ln.Addr().String()))
	payload := strings.Repeat("x", 64*1024)
	base := time.Now().UTC().Truncate(time.Millisecond)
	for i := 0; i < 64; i++ {
		entry := testEntry(base.Add(time.Duration(i)*time.Millisecond), "node.adopt")
		entry.Params = payload
		require.NoError(t, Log(ctx, st, entry))
	}

	done := make(chan error, 1)
	go func() { done <- Maintain(ctx, st) }()
	select {
	case err := <-done:
		t.Fatalf("Maintain returned before cancel: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Maintain ignored cancel")
	}
}
