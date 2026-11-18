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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
)

const (
	// defaultTailLines is the history depth used when
	// LogRequest.TailLines is unset.
	defaultTailLines = 100
	// maxLogLineBytes caps a single log line: longer lines are
	// truncated to this many bytes and the remainder is discarded.
	maxLogLineBytes = 64 * 1024
	// opsxUnitPrefix restricts journald tailing to opsx-managed units.
	opsxUnitPrefix = "opsx-"
)

// journalctlFn starts journalctl with args and returns its stdout. It
// is a package variable so tests can substitute fake output.
var journalctlFn = func(ctx context.Context, args ...string) (io.ReadCloser, error) {
	return startLogCmd(ctx, "journalctl", args...)
}

// dockerLogsFn starts docker with args (logs ...) and returns its
// stdout. It is a package variable so tests can substitute fake output.
var dockerLogsFn = func(ctx context.Context, args ...string) (io.ReadCloser, error) {
	return startLogCmd(ctx, "docker", args...)
}

// TailLogs streams log lines to stream. source=journald tails
// `journalctl -u <unit> -n <tail> [-f] -o json` (unit must carry the
// opsx- prefix); source=container tails `docker logs --tail <tail>
// [-f] <container>`. With follow=false the history is sent and TailLogs
// returns nil; with follow=true it keeps streaming until the stream
// context is cancelled, which also kills the child process. Lines
// longer than 64KiB are truncated. Invalid source/unit/container values
// yield codes.InvalidArgument.
func TailLogs(req *agentv1.LogRequest, stream agentv1.AgentService_TailLogsServer) error {
	if req == nil {
		return status.Error(codes.InvalidArgument, "agent: logs: request is required")
	}
	tail := req.GetTailLines()
	if tail <= 0 {
		tail = defaultTailLines
	}

	var (
		args  []string
		start func(context.Context, ...string) (io.ReadCloser, error)
	)
	switch req.GetSource() {
	case "journald":
		unit := req.GetUnit()
		if !strings.HasPrefix(unit, opsxUnitPrefix) {
			return status.Errorf(codes.InvalidArgument, "agent: logs: unit %q must start with %q", unit, opsxUnitPrefix)
		}
		args = []string{"-u", unit, "-n", strconv.FormatInt(tail, 10)}
		if req.GetFollow() {
			args = append(args, "-f")
		}
		args = append(args, "-o", "json")
		start = journalctlFn
	case "container":
		container := req.GetContainer()
		if container == "" || strings.HasPrefix(container, "-") {
			return status.Errorf(codes.InvalidArgument, "agent: logs: invalid container %q", container)
		}
		args = []string{"logs", "--tail", strconv.FormatInt(tail, 10)}
		if req.GetFollow() {
			args = append(args, "-f")
		}
		args = append(args, container)
		start = dockerLogsFn
	default:
		return status.Errorf(codes.InvalidArgument, "agent: logs: unknown source %q", req.GetSource())
	}

	if err := stream.Context().Err(); err != nil {
		return err
	}
	// The child runs under a context derived from the stream so it is
	// killed whenever TailLogs returns (stream cancellation, send
	// failure or read error), not only when the stream itself ends.
	// The single defer cancels first, then closes the reader, which
	// reaps the already-killed process.
	ctx, cancel := context.WithCancel(stream.Context())
	var reader io.ReadCloser
	defer func() {
		cancel()
		if reader != nil {
			_ = reader.Close()
		}
	}()

	var err error
	reader, err = start(ctx, args...)
	if err != nil {
		return status.Errorf(codes.Internal, "agent: logs: start %s: %v", req.GetSource(), err)
	}

	br := bufio.NewReader(reader)
	for {
		line, readErr := scanLogLine(br, maxLogLineBytes)
		if readErr == nil || line != "" {
			if ll := buildLogLine(req.GetSource(), line); ll != nil {
				if err := stream.Send(ll); err != nil {
					return err
				}
			}
		}
		if readErr != nil {
			// CommandContext killed the child on cancellation; report
			// the cause, not the kill-induced read error or EOF.
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return status.Errorf(codes.Internal, "agent: logs: read: %v", readErr)
		}
	}
}

// buildLogLine converts one raw output line into a LogLine. journald
// lines are JSON entries (unparseable lines are skipped via nil);
// container lines are plain text attributed to stdout, timestamped at
// receive time because docker logs carries no per-line timestamps.
func buildLogLine(source, line string) *agentv1.LogLine {
	if source == "container" {
		return &agentv1.LogLine{
			Timestamp: time.Now().UnixMilli(),
			Stream:    "stdout",
			Message:   line,
		}
	}
	var entry struct {
		RealtimeUsec string          `json:"__REALTIME_TIMESTAMP"`
		Message      json.RawMessage `json:"MESSAGE"`
		Priority     json.RawMessage `json:"PRIORITY"`
	}
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return nil
	}
	ll := &agentv1.LogLine{
		Stream:  "stdout",
		Message: journalMessage(entry.Message),
	}
	if usec, err := strconv.ParseInt(entry.RealtimeUsec, 10, 64); err == nil {
		ll.Timestamp = usec / 1000
	}
	if journalPriority(entry.Priority) <= 3 {
		ll.Stream = "stderr"
	}
	return ll
}

// journalMessage decodes MESSAGE, which journald emits as a string or,
// for binary payloads, as an array of byte values.
func journalMessage(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var nums []int
	if err := json.Unmarshal(raw, &nums); err == nil {
		b := make([]byte, 0, len(nums))
		for _, n := range nums {
			if n >= 0 && n <= 255 {
				b = append(b, byte(n))
			}
		}
		return string(b)
	}
	return ""
}

// journalPriority decodes PRIORITY (a string or a number in journalctl
// JSON), defaulting to 6 (info) when absent or invalid.
func journalPriority(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 6
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if p, err := strconv.Atoi(s); err == nil {
			return p
		}
		return 6
	}
	var p int
	if err := json.Unmarshal(raw, &p); err == nil {
		return p
	}
	return 6
}

// scanLogLine reads the next newline-terminated line from r, keeping at
// most limit bytes of content; the rest of an overlong line is read and
// discarded. A trailing \r is stripped. A final line without a newline
// is returned together with io.EOF.
func scanLogLine(r *bufio.Reader, limit int) (string, error) {
	var kept []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(kept) > 0 {
				return string(kept), io.EOF
			}
			return "", err
		}
		if b == '\n' {
			return strings.TrimSuffix(string(kept), "\r"), nil
		}
		if len(kept) < limit {
			kept = append(kept, b)
		}
	}
}

// startLogCmd starts name with args under ctx and returns its stdout
// pipe. Cancelling ctx kills the process (exec.CommandContext); the
// returned reader's Close reaps it.
func startLogCmd(ctx context.Context, name string, args ...string) (io.ReadCloser, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &logCmdReader{pipe: pipe, cmd: cmd}, nil
}

// logCmdReader ties a command's stdout pipe to its lifecycle: Close
// closes the pipe and waits for the process so no zombie is left
// behind. The exit error is ignored: a kill induced by context
// cancellation is an expected outcome, reported via ctx.Err() instead.
type logCmdReader struct {
	pipe io.ReadCloser
	cmd  *exec.Cmd
}

func (r *logCmdReader) Read(p []byte) (int, error) { return r.pipe.Read(p) }

func (r *logCmdReader) Close() error {
	err := r.pipe.Close()
	_ = r.cmd.Wait()
	return err
}
