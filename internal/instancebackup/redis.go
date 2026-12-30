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

package instancebackup

import (
	"context"
	"errors"
	"io"
)

// RedisDatabase denotes a snapshot of all logical databases.
const RedisDatabase = "all"

const redisHeader = "REDIS0012"

var errRedisFormat = errors.New("Redis RDB 归档格式错误")

// CheckRedisRDBContext stops a local scan between reads on cancellation.
// Keep the context error even if a partial header looks like an invalid RDB.
func CheckRedisRDBContext(ctx context.Context, in io.Reader) error {
	err := CheckRedisRDB(redisScanReader{ctx, in})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Expose only Read, so io.Copy cannot bypass cancellation through WriteTo.
type redisScanReader struct {
	ctx context.Context
	in  io.Reader
}

func (r redisScanReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.in.Read(p)
}

// CheckRedisRDB checks only the Redis 7.4 envelope. The source runs the
// native checker, and the archive ledger binds the complete stream by SHA-256.
func CheckRedisRDB(in io.Reader) error {
	var header [len(redisHeader)]byte
	if _, err := io.ReadFull(in, header[:]); err != nil || string(header[:]) != redisHeader {
		return errRedisFormat
	}
	var tail redisTrailer
	if _, err := io.Copy(&tail, in); err != nil {
		return err
	}
	if !tail.valid() {
		return errRedisFormat
	}
	return nil
}

// Reject mismatched exporter/checker pairs before passing the full stream
// to the configured checker or restore operation. ReadAt preserves the offset.
func checkRedisFile(f io.ReaderAt, size int64) error {
	var header [len(redisHeader)]byte
	var tail redisTrailer
	if size < int64(len(header)+len(tail)) {
		return errRedisFormat
	}
	if _, err := f.ReadAt(header[:], 0); err != nil || string(header[:]) != redisHeader {
		return errRedisFormat
	}
	if _, err := f.ReadAt(tail[:], size-int64(len(tail))); err != nil || !tail.valid() {
		return errRedisFormat
	}
	return nil
}

// Keep only the EOF opcode and eight checksum bytes, even for fragmented reads.
type redisTrailer [9]byte

func (tail *redisTrailer) Write(p []byte) (int, error) {
	n := min(len(p), len(tail))
	copy(tail[:], tail[n:])
	copy(tail[len(tail)-n:], p[len(p)-n:])
	return len(p), nil
}

func (tail redisTrailer) valid() bool {
	// A disabled checksum is encoded as eight zero bytes. Short streams
	// retain a leading zero and therefore also fail the opcode check.
	return tail[0] == 0xff && tail != (redisTrailer{0xff})
}
