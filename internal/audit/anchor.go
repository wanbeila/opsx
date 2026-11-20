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
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/store"
)

// ParseRetention parses an audit retention duration. Whole days use a
// "d" suffix; other values use time.ParseDuration. Anything shorter
// than 180 days is rejected.
func ParseRetention(s string) (time.Duration, error) {
	const floor = 180 * 24 * time.Hour
	below := errors.New("audit retention below 180d")
	if s == "" {
		return 0, below
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(days, 64)
		if err != nil || n <= 0 {
			return 0, below
		}
		d = time.Duration(n * float64(24*time.Hour))
	} else {
		parsed, err := time.ParseDuration(s)
		if err != nil || parsed <= 0 {
			return 0, below
		}
		d = parsed
	}
	if d < floor {
		return 0, below
	}
	return d, nil
}

// ChainHead returns the newest audit hash. An empty log is 32 zero bytes.
func ChainHead(ctx context.Context, st *store.Store) ([]byte, error) {
	hash, err := lastHash(ctx, st.DB())
	if err != nil {
		return nil, err
	}
	if hash == nil {
		return make([]byte, 32), nil
	}
	return hash, nil
}

// WriteAnchor writes one sha256 line for head. The file is replaced by
// renaming a temporary file in the same directory. A head that is not 32
// bytes is rejected before any file is created. A missing parent directory
// is an error; this function does not create it.
func WriteAnchor(path string, head []byte) error {
	if len(head) != 32 {
		return errors.New("audit anchor head")
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".audit-anchor-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.WriteString("sha256:" + hex.EncodeToString(head) + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := replaceFile(tmp, path); err != nil {
		return err
	}
	committed = true
	return nil
}

// replaceFile renames tmp onto path. Windows refuses to rename over an
// existing file, so a failed rename removes the destination and retries.
func replaceFile(tmp, path string) error {
	err := os.Rename(tmp, path)
	if err == nil {
		return nil
	}
	if rmErr := os.Remove(path); rmErr != nil && !os.IsNotExist(rmErr) {
		return err
	}
	return os.Rename(tmp, path)
}

// ParseSyslogAddr accepts an empty address or udp/tcp with a host and
// port. It does not open a connection. Anything other than
// scheme://host:port is rejected.
func ParseSyslogAddr(addr string) error {
	if addr == "" {
		return nil
	}
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "udp" && u.Scheme != "tcp") {
		return errors.New("audit syslog address")
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("audit syslog address")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return errors.New("audit syslog address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("audit syslog address")
	}
	return nil
}

// FormatSyslog renders one audit record as a single syslog line.
// Every text field is escaped so a value cannot break the line or shift
// the following fields.
func FormatSyslog(e StoredEntry) string {
	return fmt.Sprintf("%d %s %s %s %s %s %s sha256:%s %s\n",
		e.ID,
		e.Timestamp.UTC().Format(time.RFC3339),
		syslogField(e.Actor),
		syslogField(e.Action),
		syslogField(e.TargetType),
		syslogField(e.TargetID),
		syslogField(e.Result),
		hex.EncodeToString(e.Hash),
		syslogField(e.Params),
	)
}

func syslogField(s string) string {
	return url.PathEscape(s)
}

// DialForwarder opens a UDP or TCP syslog connection. An empty address
// means forwarding is off and returns a nil writer.
func DialForwarder(addr string) (io.WriteCloser, error) {
	return dialForwarder(context.Background(), addr)
}

func dialForwarder(ctx context.Context, addr string) (io.WriteCloser, error) {
	if err := ParseSyslogAddr(addr); err != nil {
		return nil, err
	}
	if addr == "" {
		return nil, nil
	}
	u, err := url.Parse(addr)
	if err != nil {
		return nil, errors.New("audit syslog address")
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	return dialer.DialContext(ctx, u.Scheme, u.Host)
}

// ForwardNew writes records with id greater than afterID. The returned id
// is the last record whose write succeeded. A nil writer forwards nothing.
func ForwardNew(ctx context.Context, st *store.Store, w io.Writer, afterID int64) (int64, error) {
	if w == nil {
		return afterID, nil
	}
	entries, err := entriesAfter(ctx, st.DB(), afterID)
	if err != nil {
		return afterID, err
	}
	last := afterID
	for _, e := range entries {
		if _, err := io.WriteString(w, FormatSyslog(e)); err != nil {
			return last, err
		}
		last = e.ID
	}
	return last, nil
}

const syslogCursorSetting = "audit_syslog_cursor"

// Maintain writes the chain head, forwards new records, then purges
// records older than the effective retention. A forward failure still
// purges and is returned to the caller.
func Maintain(ctx context.Context, st *store.Store) error {
	anchorPath, err := optionalSetting(ctx, st, "audit_anchor_file")
	if err != nil {
		return err
	}
	syslogAddr, err := optionalSetting(ctx, st, "audit_syslog")
	if err != nil {
		return err
	}
	var anchorErr error
	if anchorPath != "" {
		head, err := ChainHead(ctx, st)
		if err != nil {
			anchorErr = err
		} else {
			anchorErr = WriteAnchor(anchorPath, head)
		}
	}
	var forwardErr error
	if syslogAddr != "" {
		forwardErr = forwardSinceCursor(ctx, st, syslogAddr)
	}
	purgeErr := purgeExpired(ctx, st)
	if forwardErr != nil {
		return forwardErr
	}
	if anchorErr != nil {
		return anchorErr
	}
	return purgeErr
}

func optionalSetting(ctx context.Context, st *store.Store, key string) (string, error) {
	val, err := st.GetSetting(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return val, err
}

func forwardSinceCursor(ctx context.Context, st *store.Store, addr string) error {
	raw, err := optionalSetting(ctx, st, syslogCursorSetting)
	if err != nil {
		return err
	}
	var after int64
	if raw != "" {
		after, err = strconv.ParseInt(raw, 10, 64)
		if err != nil {
			after = 0
		}
	}
	w, err := dialForwarder(ctx, addr)
	if err != nil {
		return err
	}
	if w == nil {
		return nil
	}
	defer w.Close()
	if conn, ok := w.(net.Conn); ok {
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	}
	last, err := ForwardNew(ctx, st, w, after)
	if last > after {
		if putErr := st.PutSetting(ctx, syslogCursorSetting, strconv.FormatInt(last, 10)); putErr != nil && err == nil {
			return putErr
		}
	}
	return err
}

func purgeExpired(ctx context.Context, st *store.Store) error {
	raw, err := optionalSetting(ctx, st, "audit_retention")
	if err != nil {
		return err
	}
	retention := DefaultRetention
	if raw != "" {
		parsed, err := ParseRetention(raw)
		if err == nil {
			retention = parsed
		}
	}
	return PurgeOlderThan(ctx, st, time.Now().Add(-retention))
}
