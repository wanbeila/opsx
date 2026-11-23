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

package agent

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// TestTerminalMessageFields checks that a terminal stream message survives
// a protobuf round trip. Dropping session_id, data, or close (and, on the
// output, timestamp_ms or closed) would make the web terminal unable to
// name a session or finish it.
func TestTerminalMessageFields(t *testing.T) {
	in := &agentv1.TerminalInput{
		SessionId: "sess-1",
		Data:      []byte("echo hi"),
		Close:     true,
	}
	raw, err := proto.Marshal(in)
	require.NoError(t, err)
	var gotIn agentv1.TerminalInput
	require.NoError(t, proto.Unmarshal(raw, &gotIn))
	require.Equal(t, "sess-1", gotIn.GetSessionId())
	require.Equal(t, []byte("echo hi"), gotIn.GetData())
	require.True(t, gotIn.GetClose())

	out := &agentv1.TerminalOutput{
		SessionId:   "sess-1",
		Data:        []byte("hi\n"),
		TimestampMs: 1_700_000_000_000,
		Closed:      true,
	}
	raw, err = proto.Marshal(out)
	require.NoError(t, err)
	var gotOut agentv1.TerminalOutput
	require.NoError(t, proto.Unmarshal(raw, &gotOut))
	require.Equal(t, "sess-1", gotOut.GetSessionId())
	require.Equal(t, []byte("hi\n"), gotOut.GetData())
	require.Equal(t, int64(1_700_000_000_000), gotOut.GetTimestampMs())
	require.True(t, gotOut.GetClosed())
}
