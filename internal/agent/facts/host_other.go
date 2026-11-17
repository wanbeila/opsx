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

//go:build !linux

package facts

import (
	"context"
	"os"
	"runtime"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// NewHost returns a Collector for non-Linux platforms. Only hostname, os
// and arch are filled; these platforms exist for development, production
// agents run on Linux.
func NewHost() Collector { return hostCollector{} }

type hostCollector struct{}

func (hostCollector) Collect(context.Context) (*agentv1.Facts, error) {
	f := &agentv1.Facts{
		Os:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}
	if h, err := os.Hostname(); err == nil {
		f.Hostname = h
	}
	return f, nil
}
