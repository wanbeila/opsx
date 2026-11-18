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

package task

import "strings"

// secretMask is the replacement substituted for every known secret
// plaintext in task event messages (spec 04 section 8: 日志打码).
const secretMask = "******"

// RegisterTaskSecrets records the secret plaintexts a task may surface in
// its event messages so IngestEvents can mask them. It must be called
// before the task is dispatched (CreateWithPreflightSecrets does this
// right after creating the record) so no event can be ingested before its
// secrets are known. Empty values are ignored; registering an empty list
// is a no-op. The entry is removed once the task reaches a terminal status.
func (s *Service) RegisterTaskSecrets(taskID string, values []string) {
	cleaned := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" {
			cleaned = append(cleaned, v)
		}
	}
	if len(cleaned) == 0 {
		return
	}
	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	if s.taskSecrets == nil {
		s.taskSecrets = make(map[string][]string)
	}
	s.taskSecrets[taskID] = cleaned
}

// maskMessage replaces every known secret plaintext of taskID in message
// with secretMask. Values are applied in registration order; an unknown
// task (or one with no registered secrets) returns message unchanged.
func (s *Service) maskMessage(taskID, message string) string {
	s.secretsMu.Lock()
	values := s.taskSecrets[taskID]
	s.secretsMu.Unlock()
	for _, v := range values {
		if v == "" {
			continue
		}
		message = strings.ReplaceAll(message, v, secretMask)
	}
	return message
}

// clearTaskSecrets drops the registered secrets of a task once it reaches
// a terminal status, bounding the in-memory plaintext lifetime.
func (s *Service) clearTaskSecrets(taskID string) {
	s.secretsMu.Lock()
	defer s.secretsMu.Unlock()
	delete(s.taskSecrets, taskID)
}
