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

// Package relay is the one-level TCP forwarder and the dial-order helper
// agents use to reach the control plane through it.
package relay

import (
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/suaniao-tech/opsx/internal/crypto/pki"
)

// PreferredRelayInterval is how often a new dial tries the first relay
// before the one that is currently active. A live session is not torn
// down to make that attempt.
const PreferredRelayInterval = 30 * time.Second

// DialOrder returns relay indexes to try. An empty list means dial the
// control plane directly. active is the index in use, or -1 when none is.
// When the active relay is not the first and PreferredRelayInterval has
// elapsed, index 0 is tried first and nextLast becomes now.
func DialOrder(relays []string, active int, now, lastPreferred time.Time) (order []int, nextLast time.Time) {
	n := len(relays)
	if n == 0 {
		return nil, lastPreferred
	}
	nextLast = lastPreferred
	start := 0
	if active >= 0 && active < n {
		start = active
	}
	if active > 0 && (lastPreferred.IsZero() || !now.Before(lastPreferred.Add(PreferredRelayInterval))) {
		start = 0
		nextLast = now
	}
	order = make([]int, 0, n)
	for i := 0; i < n; i++ {
		order = append(order, (start+i)%n)
	}
	return order, nextLast
}

// ArtifactAddr is the HTTP cache address for a control listen address:
// the same host and the port plus one. Port 65535 has no next port.
func ArtifactAddr(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", fmt.Errorf("relay: listen %q: %w", listen, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n >= 65535 {
		return "", fmt.Errorf("relay: listen %q has no artifact port", listen)
	}
	return net.JoinHostPort(host, strconv.Itoa(n+1)), nil
}

// ValidateRole rejects a relay that is itself configured to dial relays.
func ValidateRole(role pki.Role, relays []string) error {
	if role == pki.RoleRelay && len(relays) > 0 {
		return fmt.Errorf("relay: a relay cannot dial through another relay")
	}
	return nil
}
