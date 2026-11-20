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

package audit

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// ParseRetention parses an audit retention duration. Whole days use a
// "d" suffix; other values use time.ParseDuration. Anything shorter
// than 180 days is rejected.
func ParseRetention(s string) (time.Duration, error) {
	const floor = 180 * 24 * time.Hour
	below := errors.New("audit retention below 180d")
	if s == "" {
		return 0, below
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(days, 64)
		if err != nil || n <= 0 {
			return 0, below
		}
		d = time.Duration(n * float64(24*time.Hour))
	} else {
		parsed, err := time.ParseDuration(s)
		if err != nil || parsed <= 0 {
			return 0, below
		}
		d = parsed
	}
	if d < floor {
		return 0, below
	}
	return d, nil
}
