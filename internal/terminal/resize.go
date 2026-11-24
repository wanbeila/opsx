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

package terminal

import (
	"fmt"
	"strings"
)

// resizePrefix keeps a window-size update distinct from keystrokes.
const resizePrefix = "\x00opsx-resize "

// EncodeResize builds the frame the control plane sends to the agent.
func EncodeResize(cols, rows uint16) []byte {
	return []byte(fmt.Sprintf("%s%d %d", resizePrefix, cols, rows))
}

// ParseResize reports cols and rows when data is a resize frame.
func ParseResize(data []byte) (uint16, uint16, bool) {
	rest, ok := strings.CutPrefix(string(data), resizePrefix)
	if !ok {
		return 0, 0, false
	}
	var cols, rows int
	if _, err := fmt.Sscanf(rest, "%d %d", &cols, &rows); err != nil {
		return 0, 0, false
	}
	if rest != fmt.Sprintf("%d %d", cols, rows) {
		return 0, 0, false
	}
	if cols < 1 || cols > 1000 || rows < 1 || rows > 1000 {
		return 0, 0, false
	}
	return uint16(cols), uint16(rows), true
}
