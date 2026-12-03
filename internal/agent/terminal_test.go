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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

func TestOpenTerminalIsDisabled(t *testing.T) {
	var denied *agentv1.PolicyDenial
	svc := &agentService{
		policy: Policy{Mode: ModeManage, Terminal: true},
		deny:   func(d *agentv1.PolicyDenial) { denied = d },
	}
	err := svc.OpenTerminal(nil)
	require.Error(t, err)
	require.Equal(t, codes.Unimplemented, status.Code(err))
	require.NotNil(t, denied)
	require.Equal(t, "terminal", denied.Module)
}
