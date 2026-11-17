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

package metrics

import (
	"context"
	"time"
)

// newHostCollector returns the non-Linux collector: CPU, memory and load
// only; disk, network and file-descriptor metrics are Linux-only. These
// platforms exist for development, production agents run on Linux.
func newHostCollector(nodeID, hostname string) Collector {
	return &otherCollector{baseCollector{nodeID: nodeID, hostname: hostname}}
}

type otherCollector struct{ baseCollector }

func (c *otherCollector) Collect(ctx context.Context) (*Batch, error) {
	now := time.Now()
	b := &Batch{NodeID: c.nodeID}
	if err := c.collectCPU(ctx, b, now); err != nil {
		return nil, err
	}
	if err := c.collectMem(ctx, b, now); err != nil {
		return nil, err
	}
	if err := c.collectLoad(ctx, b, now); err != nil {
		return nil, err
	}
	return b, nil
}
