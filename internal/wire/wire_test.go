package wire

import (
	"context"
	"errors"
	"math/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakePinger struct {
	results []error
	calls   int
}

func (f *fakePinger) Ping() (time.Duration, error) {
	if f.calls >= len(f.results) {
		return 0, nil
	}
	err := f.results[f.calls]
	f.calls++
	return 0, err
}

func TestMonitorResetsMissesOnSuccess(t *testing.T) {
	errX := errors.New("timeout")
	p := &fakePinger{results: []error{nil, errX, errX, nil, errX, errX, errX}}
	err := Monitor(context.Background(), p, Timing{Interval: time.Millisecond, Misses: 3})
	require.ErrorIs(t, err, ErrPeerUnresponsive)
	require.Equal(t, 7, p.calls)
}

func TestMonitorStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Monitor(ctx, &fakePinger{}, Timing{Interval: time.Millisecond, Misses: 3})
	require.ErrorIs(t, err, context.Canceled)
}

func TestCheckProto(t *testing.T) {
	require.NoError(t, CheckProto("1.0"))
	require.NoError(t, CheckProto("1.7"))
	require.Error(t, CheckProto("2.0"))
	require.Error(t, CheckProto("x"))
}

func TestAgentOutdated(t *testing.T) {
	require.False(t, AgentOutdated("0.5.0", "0.3.9"))
	require.True(t, AgentOutdated("0.5.0", "0.2.0"))
	require.True(t, AgentOutdated("1.0.0", "0.9.0"))
	require.False(t, AgentOutdated("0.5.0", "0.6.0"))
	require.True(t, AgentOutdated("0.5.0", "garbage"))
}

func TestBackoffBounds(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 50; i++ {
		d0 := Backoff(0, rnd)
		require.GreaterOrEqual(t, d0, 50*time.Millisecond)
		require.LessOrEqual(t, d0, 100*time.Millisecond)
		dMax := Backoff(30, rnd)
		require.GreaterOrEqual(t, dMax, 5*time.Second)
		require.LessOrEqual(t, dMax, 10*time.Second)
	}
}

func TestBackoffJitterSpread(t *testing.T) {
	seen := map[time.Duration]bool{}
	for seed := int64(0); seed < 100; seed++ {
		seen[Backoff(5, rand.New(rand.NewSource(seed)))] = true
	}
	require.GreaterOrEqual(t, len(seen), 50)
}

func TestYamuxConfigUsesExplicitHeartbeat(t *testing.T) {
	cfg := YamuxConfig()
	require.False(t, cfg.EnableKeepAlive)
	require.Equal(t, 10*time.Second, cfg.ConnectionWriteTimeout)
}

func TestAgentCompatibility(t *testing.T) {
	for v, want := range map[string]Compatibility{
		"v0.2.0": Compatible, "0.2.0": Compatible, "0.1.9": Incompatible,
		"1.4.0": Incompatible, "0.5.0-beta.1": Compatible, "0.2": Unknown,
		"": Unknown, "fe3e425": Unknown, "v0.2.no": Unknown,
	} {
		require.Equal(t, want, AgentCompatibility("v0.4.0-rc.1", v), v)
		require.Equal(t, want != Compatible, AgentOutdated("v0.4.0-rc.1", v), v)
	}
}
