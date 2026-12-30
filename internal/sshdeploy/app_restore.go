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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/suaniao-tech/opsx/internal/apparchive"
)

type AppRestore struct {
	BackupID, Target, SHA256 string
	SizeBytes                int64
}

//go:embed app_restore.py
var appRestore string

var (
	appRestoreName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	appLabelID     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
)

const appImport = `
try:
    require_platform()
    restore_app(json.loads(sys.argv[1]), json.loads(sys.argv[2]), sys.stdin.buffer)
except ConfigMismatch:
    sys.exit(82)
except Exception:
    sys.exit(84)
`

// SSH closes stdin on both EOF and read errors. Withhold the final chunk
// until the local reader proves the expected length with a clean EOF.
type appRestoreInput struct {
	ctx  context.Context
	in   io.Reader
	left int64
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
	payload, _ := json.Marshal(req)
	cmd += " " + shellQuote(string(payload))
	input := &appRestoreInput{ctx: ctx, in: in, left: req.SizeBytes}
	err = c.runPrivStreamChecked(ctx, cmd, input, &apparchive.BoundedWriter{Out: io.Discard}, streamApp)
	if err == nil && input.left != 0 {
		err = errors.New("Nginx 归档传输长度不符")
	}
	if err != nil {
		location := "/var/lib/opsx-app-restores/" + req.Target
		if src.Scope == apparchive.ScopeVolume {
			location += " 和卷 opsx-app-restore-" + req.Target
		}
		return fmt.Errorf("%w，请核对 %s 的归属和残留", err, location)
	}
	return nil
}
