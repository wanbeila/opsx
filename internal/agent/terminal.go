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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// OpenTerminal is intentionally disabled so opsx-agent never allocates a PTY
// or spawns interactive host shells.
func (s *agentService) OpenTerminal(_ agentv1.AgentService_OpenTerminalServer) error {
	if s.deny != nil {
		s.deny(&agentv1.PolicyDenial{Module: "terminal", Reason: "Web 终端已移除"})
	}
	return status.Error(codes.Unimplemented, "web terminal is disabled")
}
