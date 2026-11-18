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

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

func TestRegisterTaskSecretsMaskMessage(t *testing.T) {
	svc, _ := newTestService(t, fakeSessions{})

	// Empty values are ignored; an empty registration is a no-op.
	svc.RegisterTaskSecrets("empty", []string{"", ""})
	require.Equal(t, "abc", svc.maskMessage("empty", "abc"))

	svc.RegisterTaskSecrets("t1", []string{"abc", "", "def"})
	require.Equal(t, "****** and ******", svc.maskMessage("t1", "abc and def"))
	require.Equal(t, "no secrets here", svc.maskMessage("t1", "no secrets here"))

	// An unknown task is returned unchanged.
	require.Equal(t, "abc", svc.maskMessage("unknown", "abc"))

	// Clearing drops the plaintexts.
	svc.clearTaskSecrets("t1")
	require.Equal(t, "abc", svc.maskMessage("t1", "abc"))
}

// TestCreateWithPreflightSecretsRegistersBeforeDispatch proves the secrets
// are registered before the dispatch goroutine can ingest any event: the
// fake agent masks a probe message at dispatch time (inside RunTask, which
// runs after registration) and must already see the secret registered.
func TestCreateWithPreflightSecretsRegistersBeforeDispatch(t *testing.T) {
	const secret = "topsecret-pw"
	var svc *Service
	var mu sync.Mutex
	var maskedAtDispatch string

	client := &fakeAgentClient{
		eventsFn: func(taskID string) []*agentv1.TaskEvent {
			// Runs in the dispatch goroutine, after CreateWithPreflightSecrets
			// registered the secrets and before any event is ingested.
			mu.Lock()
			maskedAtDispatch = svc.maskMessage(taskID, "leaked "+secret)
			mu.Unlock()
			return []*agentv1.TaskEvent{
				taskEvent(taskID, EventTaskStarted, 1),
				{TaskId: taskID, Seq: 2, Type: "log", Message: "password=" + secret, Timestamp: time.Now().UnixMilli()},
				taskEvent(taskID, EventTaskSucceeded, 3),
			}
		},
	}
	svc, st := newTestService(t, fakeSessions{"n1": {client: client}})
	ctx := context.Background()

	tk, err := svc.CreateWithPreflightSecrets(ctx, "n1", "app", testSteps(), nil, nil, []string{secret})
	require.NoError(t, err)
	waitStatus(t, st, tk.ID, store.TaskStatusSucceeded)

	mu.Lock()
	got := maskedAtDispatch
	mu.Unlock()
	require.Equal(t, "leaked ******", got, "secrets must be registered before dispatch ingests events")
}
