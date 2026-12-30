package wire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/suaniao-tech/opsx/internal/version"
)

const (
	// WSPath is the WebSocket endpoint for agent connections.
	WSPath = "/api/v1/agent/connect"

	// ProtoVersion is the current protocol version.
	ProtoVersion = "1.0"

	// MaxMessageBytes is the maximum size of a single RPC message and WebSocket read.
	MaxMessageBytes = 4 << 20 // 4 MiB
)

// Timing configures heartbeat parameters.
type Timing struct {
	Interval time.Duration
	Misses   int
}

// DefaultTiming returns the default heartbeat configuration.
func DefaultTiming() Timing {
	return Timing{
		Interval: 15 * time.Second,
		Misses:   3,
	}
}

// ErrPeerUnresponsive is returned when Monitor detects consecutive ping failures.
var ErrPeerUnresponsive = errors.New("peer unresponsive")

// Pinger is an interface for ping-able connections (yamux.Session satisfies this).
type Pinger interface {
	Ping() (time.Duration, error)
}

// Monitor runs periodic pings and returns ErrPeerUnresponsive after consecutive failures.
func Monitor(ctx context.Context, p Pinger, t Timing) error {
	ticker := time.NewTicker(t.Interval)
	defer ticker.Stop()

	misses := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			_, err := p.Ping()
			if err != nil {
				misses++
				if misses >= t.Misses {
					return ErrPeerUnresponsive
				}
			} else {
				misses = 0
			}
		}
	}
}

// CheckProto validates the protocol version format and major version.
func CheckProto(v string) error {
	parts := strings.Split(v, ".")
	if len(parts) != 2 {
		return fmt.Errorf("invalid proto version: %s", v)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return fmt.Errorf("invalid proto major version: %s", v)
	}
	if major != 1 {
		return fmt.Errorf("unsupported major version: %s", v)
	}
	return nil
}

type Compatibility string

const (
	Compatible   Compatibility = "compatible"
	Incompatible Compatibility = "incompatible"
	Unknown      Compatibility = "unknown"
)

// AgentCompatibility is shared by deployment preflight and Hello.
// An unversioned historical build needs operator review, not a hard veto.
func AgentCompatibility(serverVersion, agentVersion string) Compatibility {
	sm, sn, err := parseSemVer(serverVersion)
	if err != nil {
		return Unknown
	}
	am, an, err := parseSemVer(agentVersion)
	if err != nil {
		return Unknown
	}
	if sm != am || sn-an > 2 {
		return Incompatible
	}
	return Compatible
}

func AgentOutdated(serverVersion, agentVersion string) bool {
	return AgentCompatibility(serverVersion, agentVersion) != Compatible
}

func parseSemVer(raw string) (major, minor int, err error) {
	v, err := version.Normalize(raw)
	if err != nil {
		return 0, 0, err
	}
	parts := strings.SplitN(v, ".", 3)
	major, err = strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, err
	}
	minor, err = strconv.Atoi(parts[1])
	return major, minor, err
}

// Backoff calculates exponential backoff with jitter.
// d = min(100ms * 2^attempt, 10s), returns d/2 + random(0, d/2)
func Backoff(attempt int, rnd *rand.Rand) time.Duration {
	d := 100 * time.Millisecond
	for i := 0; i < attempt; i++ {
		d *= 2
		if d > 10*time.Second {
			d = 10 * time.Second
			break
		}
	}
	half := d / 2
	return half + time.Duration(rnd.Int63n(int64(half)+1))
}

// YamuxConfig returns the default yamux configuration.
func YamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false // Heartbeat is handled by Monitor
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.LogOutput = io.Discard
	return cfg
}

// HandshakeError is returned when the WebSocket handshake fails.
type HandshakeError struct {
	StatusCode int
	Message    string
}

func (e *HandshakeError) Error() string {
	return fmt.Sprintf("handshake failed: %d %s", e.StatusCode, e.Message)
}
