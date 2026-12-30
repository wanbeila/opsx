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

// Package apparchive validates the restricted, uncompressed Nginx USTAR stream.
// Inspect raw blocks: a general tar reader may silently apply extension headers
// or stop before checking all padding and the transport EOF.
package apparchive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ScopeBind   = "nginx_bind"
	ScopeVolume = "nginx_volume"

	MaxArchiveBytes = 256 << 20
	maxFileBytes    = 64 << 20
	maxConfigBytes  = 64 << 10
	maxMembers      = 10000
	blockSize       = 512
	recordSize      = 20 * blockSize

	regular   = '0'
	symlink   = '2'
	directory = '5'
)

// BoundedWriter rejects the entire write that would exceed Remaining. Keep
// the first error so a producer ignoring a failed write cannot publish a
// valid-looking prefix.
type BoundedWriter struct {
	Out       io.Writer
	Remaining int
	Err       error
}

func (w *BoundedWriter) Write(p []byte) (int, error) {
	if w.Err == nil && len(p) > w.Remaining {
		w.Err = errors.New("应用数据超过大小限制")
	}
	if w.Err != nil {
		return 0, w.Err
	}
	n, err := w.Out.Write(p)
	w.Remaining -= n
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	w.Err = err
	return n, err
}

var errFormat = errors.New("应用归档格式或范围不符")

// Check validates one complete archive, retaining only path and link metadata.
// Errors never include member names, file contents or raw transport diagnostics.
func Check(ctx context.Context, scope string, in io.Reader) error {
	if scope != ScopeBind && scope != ScopeVolume {
		return errFormat
	}
	s := stream{ctx: ctx, in: in}
	entries := make(map[string]byte)
	var targets []string
	var buf [32 << 10]byte
	for {
		h := buf[:blockSize]
		if err := s.read(h); err != nil {
			return err
		}
		if zero(h) {
			break
		}
		m, ok := parseHeader(h)
		if !ok || len(entries) >= maxMembers || entries[m.name] != 0 {
			return errFormat
		}
		switch len(entries) {
		case 0:
			if m.name != "opsx.scope" || m.kind != regular || m.size != len(scope) {
				return errFormat
			}
		case 1:
			if m.name != "config/default.conf" || m.kind != regular || m.size > maxConfigBytes {
				return errFormat
			}
		case 2:
			if m.name != "html" || m.kind != directory {
				return errFormat
			}
		default:
			if !strings.HasPrefix(m.name, "html/") || entries[path.Dir(m.name)] != directory {
				return errFormat
			}
			if m.kind == symlink {
				targets = append(targets, path.Join(path.Dir(m.name), m.link))
			}
		}
		entries[m.name] = m.kind
		for left := m.size; left > 0; {
			n := min(left, len(buf))
			if err := s.read(buf[:n]); err != nil {
				return err
			}
			if len(entries) == 1 && string(buf[:n]) != scope {
				return errFormat
			}
			left -= n
		}
		if err := s.padding(buf[:(blockSize-m.size%blockSize)%blockSize]); err != nil {
			return err
		}
	}
	if len(entries) < 3 {
		return errFormat
	}
	// Links may point forward. A direct lookup excludes cycles and chains.
	for _, target := range targets {
		if entries[target] != regular {
			return errFormat
		}
	}
	// The first zero block has been consumed. Require the second even when
	// that starts a new record, then exactly the padding to its boundary.
	if err := s.padding(buf[:blockSize]); err != nil {
		return err
	}
	if err := s.padding(buf[:(recordSize-s.total%recordSize)%recordSize]); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := in.Read(buf[:1])
	if canceled := ctx.Err(); canceled != nil {
		return canceled
	}
	if n != 0 || err != io.EOF {
		return errFormat
	}
	return nil
}

type stream struct {
	ctx   context.Context
	in    io.Reader
	total int
}

// Check cancellation before each underlying read, including partial blocks.
func (s *stream) read(p []byte) error {
	if len(p) > MaxArchiveBytes-s.total {
		return errFormat
	}
	for len(p) > 0 {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		n, err := s.in.Read(p)
		if canceled := s.ctx.Err(); canceled != nil {
			return canceled
		}
		if n <= 0 || n > len(p) || (err != nil && (err != io.EOF || n != len(p))) {
			return errFormat
		}
		s.total += n
		p = p[n:]
	}
	return nil
}

func (s *stream) padding(p []byte) error {
	if err := s.read(p); err != nil {
		return err
	}
	if !zero(p) {
		return errFormat
	}
	return nil
}

type member struct {
	name, link string
	size       int
	kind       byte
}

func parseHeader(h []byte) (member, bool) {
	var m member
	if string(h[257:263]) != "ustar\x00" || string(h[263:265]) != "00" || !zero(h[345:]) || h[155] != ' ' {
		return m, false
	}
	sum := int64(8 * ' ')
	for i, b := range h {
		if i < 148 || i >= 156 {
			sum += int64(b)
		}
	}
	if octal(h[148:155]) != sum {
		return m, false
	}
	mode, size := octal(h[100:108]), octal(h[124:136])
	if mode < 0 || mode > 0777 || octal(h[108:116]) < 0 || octal(h[116:124]) < 0 ||
		size < 0 || size > maxFileBytes || octal(h[136:148]) < 0 {
		return m, false
	}
	for _, dev := range [][]byte{h[329:337], h[337:345]} {
		if !zero(dev) && octal(dev) != 0 {
			return m, false
		}
	}
	name, link := field(h[:100]), field(h[157:257])
	if !validText(name) || !validText(link) || !validText(field(h[265:297])) || !validText(field(h[297:329])) {
		return m, false
	}
	m = member{name: name, link: link, size: int(size), kind: h[156]}
	if (m.kind != regular && m.size != 0) || (m.kind != symlink && m.link != "") {
		return m, false
	}
	switch m.kind {
	case regular:
	case symlink:
		if !validPath(m.link) {
			return m, false
		}
	case directory:
		var ok bool
		m.name, ok = strings.CutSuffix(m.name, "/")
		if !ok {
			return m, false
		}
	default:
		return m, false
	}
	return m, validPath(m.name)
}

// Python USTAR emits zero-padded octal with a NUL terminator. At most
// eleven digits fit (33 bits), and UID/GID fields have only seven digits.
func octal(b []byte) int64 {
	if b[len(b)-1] != 0 {
		return -1
	}
	var n int64
	for _, c := range b[:len(b)-1] {
		if c < '0' || c > '7' {
			return -1
		}
		n = 8*n + int64(c-'0')
	}
	return n
}

func zero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Trim trailing NULs only. Embedded NULs fail the control character check.
func field(b []byte) string { return string(bytes.TrimRight(b, "\x00")) }

func validText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

func validPath(s string) bool {
	if strings.Contains(s, "\\") || strings.Count(s, "/") >= 32 {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}
