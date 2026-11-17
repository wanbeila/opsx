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
	"text/template"
)

//go:embed templates/*.tmpl
var unitTemplates embed.FS

// serverUnitData carries the template variables for the control-plane unit.
type serverUnitData struct {
	// CoLocated marks a host that runs both the control plane and an agent;
	// the unit then caps CPU and memory so the two services stay within the
	// shared resource budget.
	CoLocated bool
}

// RenderServerUnit renders the opsx control-plane systemd unit. When
// coLocated is true the unit additionally sets CPUQuota=100% and
// MemoryMax=1536M to bound resource usage on hosts that also run an agent.
func RenderServerUnit(coLocated bool) ([]byte, error) {
	return renderUnit("templates/opsx.service.tmpl", serverUnitData{CoLocated: coLocated})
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
