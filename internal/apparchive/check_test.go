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

package apparchive

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The reference exporter uses TarInfo directly (no PAX path overrides).
// Blocks 0, 2, 4, 5, 6, 7 and 9 are the member headers, in order.
func pythonTar(t *testing.T, scope string) []byte {
	t.Helper()
	const script = `
import io, sys, tarfile
with tarfile.open(fileobj=sys.stdout.buffer, mode='w|', format=tarfile.USTAR_FORMAT, encoding='utf-8', errors='strict') as tar:
    def add(name, data=b'', kind=tarfile.REGTYPE, link=''):
        info = tarfile.TarInfo(name)
        info.type, info.size, info.linkname = kind, len(data), link
        info.mode, info.uid, info.gid, info.mtime = 0o777, 2097151, 42, 1700000000
        tar.addfile(info, io.BytesIO(data))
    add('opsx.scope', sys.argv[1].encode('ascii'))
    add('config/default.conf', b'fixture')
    add('html/', kind=tarfile.DIRTYPE)
    add('html/入口', kind=tarfile.SYMTYPE, link='中文/首页')
    add('html/中文/', kind=tarfile.DIRTYPE)
    add('html/中文/首页', b'\xff\x00')
    add('html/empty')
`
	raw, err := exec.CommandContext(t.Context(), "python3", "-I", "-X", "utf8", "-c", script, scope).Output()
	require.NoError(t, err)
	require.Len(t, raw, 10240)
	return raw
}

func checksum(h []byte) {
	copy(h[148:], "        ")
	sum := 0
	for _, b := range h[:512] {
		sum += int(b)
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
}

func TestAppTarFormat(t *testing.T) {
	ctx := t.Context()
	check := func(scope string, raw []byte) error { return Check(ctx, scope, bytes.NewReader(raw)) }
	for _, scope := range []string{ScopeBind, ScopeVolume} {
		require.NoError(t, check(scope, pythonTar(t, scope)))
	}
	raw := pythonTar(t, ScopeBind)
	require.Error(t, check(ScopeVolume, raw))
	require.Error(t, check("unknown", pythonTar(t, "unknown")))
	require.Error(t, check(ScopeBind, pythonTar(t, ScopeBind+"\n")))
	for name, bad := range map[string][]byte{
		"empty": nil, "partial header": raw[:513], "partial body": raw[:8*512+1],
		"one end block": raw[:11*512], "short record": raw[:len(raw)-1],
		"concatenated": bytes.Repeat(raw, 2), "extra padding": append(bytes.Clone(raw), make([]byte, 512)...),
		"diagnostic": append(bytes.Clone(raw), "warning"...),
	} {
		require.Error(t, check(ScopeBind, bad), name)
	}
	for _, pos := range []int{0, 512, 525, 2000, 8*512 + 2, 10 * 512, 11 * 512, len(raw) - 1} {
		bad := bytes.Clone(raw)
		bad[pos]++
		require.Error(t, check(ScopeBind, bad), pos)
	}

	// Recompute the checksum so structural errors reach the actual parser.
	for _, tc := range []struct {
		block, offset int
		value         string
	}{
		{0, 0, "wrong"}, {2, 0, "html/private"}, {2, 156, "2"}, {4, 0, "html\x00"}, {4, 156, "0"},
		{5, 157, "/中文/首页"}, {5, 157, "../config/default.conf"}, {5, 157, "./中文/首页"},
		{5, 157, "中文"}, {5, 157, "入口"}, {5, 157, "missing"}, {5, 157, "中文//首页"},
		{5, 157, "中文\\首页"}, {5, 157, "中文/首\n页"}, {5, 157, "\xff"},
		{5, 124, "00000000001"}, {6, 124, "00000000001"}, {6, 156, "0"},
		{9, 100, "0004777"}, {9, 108, "10000000"}, {9, 116, "0000088"},
		{9, 124, "\x80"}, {9, 124, "777777777777"}, {9, 136, "-0000000001"},
		{9, 157, "bogus"}, {9, 257, "ustar "}, {9, 263, "01"}, {9, 329, "0000001"}, {9, 345, "prefix"}, {9, 511, "x"},
	} {
		bad := bytes.Clone(raw)
		h := bad[tc.block*512:]
		if tc.offset == 157 {
			clear(h[157:257])
		}
		copy(h[tc.offset:], tc.value)
		checksum(h)
		require.Error(t, check(ScopeBind, bad), "%+v", tc)
	}
	for _, kind := range []byte{'1', '3', '4', '6', '7', 'x', 'g', 'L', 'K', 'S', 0} {
		bad := bytes.Clone(raw)
		h := bad[9*512:]
		h[156] = kind
		checksum(h)
		require.Error(t, check(ScopeBind, bad), kind)
	}
	for _, name := range []string{
		"", "/html/private", "html/", "html//private", "html/./private", "html/../private",
		"html/private\\x", "html/private\n", "html/\x7f", "html/\u0085", "html/\xff", "html/private\x00x",
		"html/中文/首页", "html/中文", "html/入口/x", "html/中文/首页/x", "html/missing/x", "html2/private",
	} {
		bad := bytes.Clone(raw)
		h := bad[9*512:]
		clear(h[:100])
		copy(h, name)
		checksum(h)
		err := check(ScopeBind, bad)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), "private")
	}
	for _, target := range []string{"入口", "中文/首页"} {
		bad := bytes.Clone(raw)
		first, last := bad[5*512:], bad[9*512:]
		clear(first[157:257])
		copy(first[157:], "empty")
		last[156] = '2'
		copy(last[157:], target)
		checksum(first)
		checksum(last)
		require.Error(t, check(ScopeBind, bad)) // cycle or chained link
	}
}

type cancelReader struct {
	cancel context.CancelFunc
	reads  int
	failed bool
}

func (r *cancelReader) Read(p []byte) (int, error) {
	r.reads++
	r.cancel()
	if r.failed {
		return 0, context.Canceled
	}
	p[0] = 'o'
	return 1, nil
}

func TestAppTarBoundary(t *testing.T) {
	for _, failed := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		r := &cancelReader{cancel: cancel, failed: failed}
		err := Check(ctx, ScopeBind, r)
		cancel()
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, 1, r.reads)
	}
	raw := pythonTar(t, ScopeBind)
	header := func(name string, size int, kind byte) []byte {
		h := bytes.Clone(raw[9*512 : 10*512])
		clear(h[:100])
		copy(h, name)
		h[156] = kind
		copy(h[124:], fmt.Sprintf("%011o", size))
		checksum(h)
		return h
	}
	check := func(buf *bytes.Buffer) error {
		buf.Write(make([]byte, 1024))
		buf.Write(make([]byte, (10240-buf.Len()%10240)%10240))
		return Check(t.Context(), ScopeBind, buf)
	}
	for _, extra := range []int{0, 1} {
		assertBound := func(err error) {
			t.Helper()
			if extra == 0 {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		}
		buf := bytes.NewBuffer(bytes.Clone(raw[:2*512]))
		buf.Write(header("config/default.conf", 65536+extra, '0'))
		buf.Write(make([]byte, 65536+extra*512))
		buf.Write(raw[4*512 : 5*512])
		assertBound(check(buf))

		buf = bytes.NewBuffer(bytes.Clone(raw[:5*512]))
		for i := 1; i < 32+extra; i++ {
			buf.Write(header("html/"+strings.Repeat("x/", i), 0, '5'))
		}
		assertBound(check(buf))
		buf = bytes.NewBuffer(bytes.Clone(raw[:5*512]))
		for i := 3; i < 10000+extra; i++ {
			buf.Write(header(fmt.Sprintf("html/%d", i), 0, '0'))
		}
		assertBound(check(buf))
	}
	buf := bytes.NewBuffer(bytes.Clone(raw[:5*512]))
	target := strings.Repeat("中", 31) + "ab"
	buf.Write(header("html/"+target, 0, '0'))
	link := header("html/link", 0, '2')
	copy(link[157:257], target)
	checksum(link)
	buf.Write(link)
	buf.Write(header("html/"+strings.Repeat("y", 94)+"/", 0, '5'))
	require.NoError(t, check(buf))

	// Keep allocations small while exercising the actual byte limits.
	// Four files add 11 blocks of overhead including the fixed entries and
	// end blocks. The largest whole record ends 8 blocks below 256 MiB.
	const limit = 64 << 20
	for _, sizes := range [][]int{
		{limit}, {limit + 1},
		{limit, limit, limit, limit - 19*512},
		{limit, limit, limit, limit - 18*512},
	} {
		readers := []io.Reader{bytes.NewReader(raw[:5*512])}
		length := 5 * 512
		for i, size := range sizes {
			h := header(fmt.Sprintf("html/%d", i), size, '0')
			padded := (size + 511) / 512 * 512
			readers = append(readers, bytes.NewReader(h), io.LimitReader(zeros{}, int64(padded)))
			length += 512 + padded
		}
		length += 1024
		pad := (10240 - length%10240) % 10240
		readers = append(readers, io.LimitReader(zeros{}, int64(1024+pad)))
		err := Check(t.Context(), ScopeBind, io.MultiReader(readers...))
		if sizes[0] > 64<<20 || length+pad > 256<<20 {
			require.Error(t, err)
		} else {
			require.NoError(t, err)
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
