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
	"errors"
	"io"

	"github.com/suaniao-tech/opsx/internal/apparchive"
)

//go:embed app_dump.py
var appDump string

const appExport = `
try:
    require_platform()
    dump_app(json.loads(sys.argv[1]), sys.stdout.buffer)
    sys.stdout.buffer.flush()
except ConfigMismatch:
    sys.exit(82)
except Exception:
    sys.exit(83)
`

// DumpApp requires a dedicated SSH connection for this invocation. The
// control plane checks the entire archive again from disk before publication.
func (c *Client) DumpApp(ctx context.Context, src AppSource, out io.Writer) error {
	if src.Fingerprint == "" || out == nil {
		return errors.New("Nginx 备份来源或输出无效")
	}
	cmd, err := appCommand(src, appDump+appExport)
	if err != nil {
		return err
	}
	dst := &apparchive.BoundedWriter{Out: out, Remaining: apparchive.MaxArchiveBytes}
	if err := c.runPrivStreamChecked(ctx, cmd, nil, dst, streamApp); err != nil {
		return err
	}
	n := apparchive.MaxArchiveBytes - dst.Remaining
	if n == 0 || n%10240 != 0 {
		return errors.New("Nginx 归档传输不完整")
	}
	return nil
}
