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
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/suaniao-tech/opsx/internal/apparchive"
	"golang.org/x/crypto/ssh"
)

// AppSource is derived entirely from the authorized ledger entry. Fingerprint
// is empty for initial discovery and mandatory for export and restore.
type AppSource struct {
	DeploymentID, Dir, DataDir, Image, Scope, ConfigSHA256, Fingerprint string
}

//go:embed app_probe.py
var appProbe string

var appImage = regexp.MustCompile(`^([A-Za-z0-9]+([.-][A-Za-z0-9]+)*(:[0-9]+)?/([a-z0-9]+([._-][a-z0-9]+)*/)*)?nginx:1\.27-alpine$`)

func appCommand(src AppSource, action string) (string, error) {
	project := path.Base(src.Dir)
	if src.DeploymentID == "" || !composeProjectRe.MatchString(project) || strings.ToLower(project) != project ||
		!appImage.MatchString(src.Image) || !isHexSHA256(src.ConfigSHA256) || (src.Fingerprint != "" && !isHexSHA256(src.Fingerprint)) ||
		(src.Scope != apparchive.ScopeBind && src.Scope != apparchive.ScopeVolume) ||
		(src.Scope == apparchive.ScopeBind && src.DataDir != "/data/opsx-nginx" && src.DataDir != "/data/opsx-sites/"+project) {
		return "", errors.New("Nginx 备份来源无效")
	}
	for _, dir := range []string{src.Dir, src.DataDir} {
		if validateRemotePath(dir) != nil || !path.IsAbs(dir) || dir == "/" || path.Clean(dir) != dir || strings.Contains(dir, ":") {
			return "", errors.New("Nginx 来源目录无效")
		}
	}
	payload, _ := json.Marshal(src)
	return "exec python3 -I -c " + shellQuote(appProbe+action) + " " + shellQuote(string(payload)), nil
}

const appInspect = `
try:
    require_platform()
    print(inspect_app(json.loads(sys.argv[1]))[0])
except ConfigMismatch:
    sys.exit(82)
except Exception:
    sys.exit(81)
`

// InspectApp accepts only the digest, never Docker output or diagnostics.
func (c *Client) InspectApp(ctx context.Context, src AppSource) (string, error) {
	cmd, err := appCommand(src, appInspect)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	out, diag, err := c.runPrivSplit(ctx, cmd)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	var exit *ssh.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitStatus() {
		case 127, 80:
			return "", errors.New("Nginx 探测需要 Python 3.10+ 和 Linux 挂载检查能力")
		case 82:
			return "", errors.New("Nginx 配置已变更，请核对内置模板与配置绑定")
		}
	}
	digest := strings.TrimSuffix(out, "\n")
	if err != nil || diag != "" || out != digest+"\n" || !isHexSHA256(digest) || (src.Fingerprint != "" && src.Fingerprint != digest) {
		return "", errors.New("Nginx 来源探测失败，请核对 Docker 容器、镜像及挂载")
	}
	return digest, nil
}
