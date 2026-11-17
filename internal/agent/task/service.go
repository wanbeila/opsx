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
	"errors"
	"log/slog"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

// Service implements the task RPCs of AgentServiceServer (RunTask and
// CancelTask) on top of an Executor. Every other RPC stays
// Unimplemented; run.go combines Service with the GetFacts
// implementation when registering the agent's gRPC server.
type Service struct {
	agentv1.UnimplementedAgentServiceServer
	exec   *Executor
	denial func(*agentv1.PolicyDenial)
	logger *slog.Logger
}

// NewService builds a task service around exec. denial, when non-nil,
// is invoked synchronously with the details of every policy-denied
// step so the agent can report it to the control plane. A nil logger
// falls back to slog.Default().
func NewService(exec *Executor, denial func(*agentv1.PolicyDenial), logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{exec: exec, denial: denial, logger: logger}
}

// RunTask executes spec and streams every task event to the control
// plane. Execution is detached from the stream context so a broken
// connection does not cancel the task: events keep being persisted for
// the reconnect re-report, and CancelTask is the only way to stop a
// running task.
//
// Task outcomes (success, step failure, policy denial, cancellation)
// are expressed through events, so the RPC itself returns nil once a
// terminal event was emitted. Only executor-internal errors (invalid
// task ID, persistence failure, ...) become gRPC errors;
// ErrTooManyTasks maps to ResourceExhausted.
func (s *Service) RunTask(spec *agentv1.TaskSpec, stream grpc.ServerStreamingServer[agentv1.TaskEvent]) error {
	// terminal and failedStep are only written for structural events,
	// which the executor emits from the Run goroutine itself (log
	// events may come from module goroutines but touch neither), and
	// are read only after Run returns.
	var terminal bool
	var failedStep string
	emit := func(ev *agentv1.TaskEvent) {
		switch ev.Type {
		case EventTaskSucceeded, EventTaskFailed, EventTaskCancelled:
			terminal = true
		case EventStepFailed:
			failedStep = ev.StepId
		}
		if err := stream.Send(ev); err != nil {
			// The connection may be gone; the event is already durable
			// and will be re-reported after reconnect.
			s.logger.Warn("task: stream send failed",
				"task_id", ev.GetTaskId(), "seq", ev.GetSeq(), "type", ev.GetType(), "err", err)
		}
	}

	err := s.exec.Run(context.WithoutCancel(stream.Context()), spec, emit)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrTooManyTasks):
		return status.Error(codes.ResourceExhausted, err.Error())
	}
	if errors.Is(err, ErrPolicyDenied) {
		s.reportDenial(spec, failedStep, err)
	}
	if terminal {
		// The task outcome was already expressed via events.
		return nil
	}
	return status.Errorf(codes.Internal, "task %s: %v", spec.GetTaskId(), err)
}

// reportDenial invokes the denial callback for a policy-denied step.
// The step ID comes from the step_failed event; the module name is
// looked up in the spec.
func (s *Service) reportDenial(spec *agentv1.TaskSpec, stepID string, cause error) {
	if s.denial == nil {
		return
	}
	d := &agentv1.PolicyDenial{
		TaskId: spec.GetTaskId(),
		StepId: stepID,
		Reason: cause.Error(),
	}
	for _, step := range spec.GetSteps() {
		if step.GetId() == stepID {
			d.Module = step.GetModule()
			break
		}
	}
	s.denial(d)
}

// CancelTask cancels the running step of the requested task. The task
// terminates with a task_cancelled event on its RunTask stream (or in
// the local cache while disconnected). Cancelling an unknown or
// finished task is a no-op and is still acknowledged.
func (s *Service) CancelTask(_ context.Context, req *agentv1.CancelRequest) (*agentv1.Ack, error) {
	s.exec.Cancel(req.GetTaskId())
	return &agentv1.Ack{}, nil
}
