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

// Package install installs the opsx control plane and agent on Linux
// hosts: it renders the systemd service units, copies the binaries into
// place and enables the services.
package install

import (
	"bytes"
	"embed"
	"fmt"
	"path/filepath"
	"strings"
	"text/template"
)

//go:embed templates/*.tmpl
var unitTemplates embed.FS

// ServerUnitOptions configures the rendered opsx control-plane systemd unit.
type ServerUnitOptions struct {
	// CoLocated marks a host that runs both the control plane and an agent;
	// the unit then caps CPU and memory so the two services stay within the
	// shared resource budget.
	CoLocated      bool
	BinDir         string
	DataDir        string
	Listen         string
	AgentListen    string
	Advertise      []string
	MasterKeyFile  string
	TLSCert        string
	TLSKey         string
	TrustedProxies []string
	EnvFile        string
}

// serverUnitData carries the template variables for the control-plane unit.
type serverUnitData struct {
	CoLocated bool
	EnvFile   string
	ExecStart string
}

// RenderServerUnit renders the opsx control-plane systemd unit with default
// paths. Prefer RenderServerUnitWithOptions for real installs so --advertise
// and other runtime flags are included.
func RenderServerUnit(coLocated bool) ([]byte, error) {
	return RenderServerUnitWithOptions(ServerUnitOptions{
		CoLocated: coLocated,
	})
}

// RenderServerUnitWithOptions renders the opsx control-plane systemd unit
// using the supplied flags and paths.
func RenderServerUnitWithOptions(opts ServerUnitOptions) ([]byte, error) {
	binDir := orDefault(opts.BinDir, DefaultBinDir)
	dataDir := orDefault(opts.DataDir, DefaultServerDataDir)
	listen := orDefault(opts.Listen, ":443")

	args := []string{
		filepath.Join(binDir, "opsx"),
		"server",
		"--data-dir", dataDir,
		"--listen", listen,
	}
	if strings.TrimSpace(opts.AgentListen) != "" {
		args = append(args, "--agent-listen", strings.TrimSpace(opts.AgentListen))
	}
	if adv := cleanNonEmpty(opts.Advertise); len(adv) > 0 {
		args = append(args, "--advertise", strings.Join(adv, ","))
	}
	if strings.TrimSpace(opts.MasterKeyFile) != "" {
		args = append(args, "--master-key-file", strings.TrimSpace(opts.MasterKeyFile))
	}
	if strings.TrimSpace(opts.TLSCert) != "" {
		args = append(args, "--tls-cert", strings.TrimSpace(opts.TLSCert))
	}
	if strings.TrimSpace(opts.TLSKey) != "" {
		args = append(args, "--tls-key", strings.TrimSpace(opts.TLSKey))
	}
	if proxies := cleanNonEmpty(opts.TrustedProxies); len(proxies) > 0 {
		args = append(args, "--trusted-proxies", strings.Join(proxies, ","))
	}
	for _, a := range args {
		if strings.ContainsAny(a, "\r\n\x00") {
			return nil, fmt.Errorf("install: invalid control character in systemd argument %q", a)
		}
	}
	if strings.ContainsAny(opts.EnvFile, "\r\n\x00") {
		return nil, fmt.Errorf("install: invalid control character in env file %q", opts.EnvFile)
	}

	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = systemdQuote(a)
	}
	return renderUnit("templates/opsx.service.tmpl", serverUnitData{
		CoLocated: opts.CoLocated,
		EnvFile:   strings.TrimSpace(opts.EnvFile),
		ExecStart: strings.Join(quoted, " "),
	})
}

func cleanNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func systemdQuote(s string) string {
	if !strings.ContainsAny(s, " \t\"'\\") {
		return s
	}
	repl := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + repl.Replace(s) + `"`
}

// RenderAgentUnit renders the opsx-agent systemd unit.
func RenderAgentUnit() ([]byte, error) {
	return renderUnit("templates/opsx-agent.service.tmpl", nil)
}

// renderUnit parses the named embedded template and executes it with data.
func renderUnit(name string, data any) ([]byte, error) {
	tmpl, err := template.ParseFS(unitTemplates, name)
	if err != nil {
		return nil, fmt.Errorf("install: parse %s: %w", name, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("install: render %s: %w", name, err)
	}
	return buf.Bytes(), nil
}
