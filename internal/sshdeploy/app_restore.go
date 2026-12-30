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

package sshdeploy

import (
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/suaniao-tech/opsx/internal/apparchive"
)

type AppRestore struct {
	BackupID, Target, SHA256 string
	SizeBytes                int64
}

//go:embed app_restore.py
var appRestore string

var (
	appRestoreName  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	appLabelID      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
	errRestoreReply = errors.New("invalid restore control frame")
)

const appImport = `
try:
    require_platform()
    restore_app(json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.stdin.buffer.raw)
    sys.stdout.buffer.write(b"!")
    sys.stdout.buffer.flush()
except ConfigMismatch:
    sys.exit(82)
except Exception:
    sys.exit(84)
`

// Withhold the final chunk until the local reader proves the expected length
// with a clean EOF. The wire then switches from archive bytes to control frames.
type appRestoreInput struct {
	ctx        context.Context
	in         io.Reader
	left       int64
	validUntil time.Time
}

// Each '?' carries a fresh 16-byte challenge. Echo it with the remaining
// budget in milliseconds. The remote measures both the budget and the short
// write permission from before sending the challenge, independent of clock skew.
func (r *appRestoreInput) confirm(stdin io.Writer, stdout io.Reader) error {
	deadline, _ := r.ctx.Deadline()
	var tag [1]byte
	var reply [20]byte
	for {
		if _, err := io.ReadFull(stdout, tag[:]); err != nil {
			return io.ErrUnexpectedEOF
		}
		if tag[0] == '!' && !r.validUntil.IsZero() {
			if n, err := stdout.Read(tag[:]); n == 0 && err == io.EOF {
				return nil
			}
			return errRestoreReply
		}
		if tag[0] != '?' {
			return errRestoreReply
		}
		if _, err := io.ReadFull(stdout, reply[:16]); err != nil {
			return err
		}
		now := time.Now()
		ms := deadline.Sub(now).Milliseconds()
		if r.ctx.Err() != nil || ms <= 0 {
			return context.Canceled
		}
		binary.BigEndian.PutUint32(reply[16:], uint32(ms))
		r.validUntil = now.Add(min(2*time.Second, deadline.Sub(now)))
		if n, err := stdin.Write(reply[:]); err != nil || n != len(reply) {
			return io.ErrShortWrite
		}
	}
}

func (r *appRestoreInput) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.left == 0 {
		return 0, io.EOF
	}
	n, err := r.in.Read(p[:min(int64(len(p)), r.left)])
	if int64(n) == r.left && err == nil {
		var extra [1]byte
		if k, end := r.in.Read(extra[:]); k != 0 || end != io.EOF {
			return 0, io.ErrUnexpectedEOF
		}
	}
	if err != nil && err != io.EOF {
		return 0, err
	}
	if canceled := r.ctx.Err(); canceled != nil {
		return 0, canceled
	}
	r.left -= int64(n)
	return n, err
}

// RestoreApp requires a dedicated SSH connection.
func (c *Client) RestoreApp(ctx context.Context, src AppSource, req AppRestore, in io.Reader) error {
	if src.Fingerprint == "" || in == nil || !appLabelID.MatchString(src.DeploymentID) ||
		!appLabelID.MatchString(req.BackupID) || !appRestoreName.MatchString(req.Target) ||
		!isHexSHA256(req.SHA256) || req.SizeBytes <= 0 || req.SizeBytes > apparchive.MaxArchiveBytes || req.SizeBytes%10240 != 0 {
		return errors.New("Nginx 恢复来源、归档或目标无效")
	}
	cmd, err := appCommand(src, appDump+appRestore+appImport)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	deadline, _ := ctx.Deadline()
	payload, _ := json.Marshal(struct {
		AppRestore
		TimeoutMS int64
	}{req, time.Until(deadline).Milliseconds()})
	cmd += " " + shellQuote(string(payload))
	input := &appRestoreInput{ctx: ctx, in: in, left: req.SizeBytes}
	err = c.runPrivStreamChecked(ctx, cmd, input, io.Discard, streamApp)
	if err == nil && input.left != 0 {
		err = errors.New("Nginx 归档传输长度不符")
	}
	if err != nil {
		// A disconnected SSH server may keep the process alive. Keep the
		// instance lock until even the last outstanding permission expires.
		time.Sleep(time.Until(input.validUntil))
		location := "/var/lib/opsx-app-restores/" + req.Target
		if src.Scope == apparchive.ScopeVolume {
			location += " 和卷 opsx-app-restore-" + req.Target
		}
		return fmt.Errorf("%w，请核对 %s 的归属和残留", err, location)
	}
	return nil
}
