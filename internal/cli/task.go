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

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/store"
)

// newTaskCommand builds the "opsx task" subcommand group. list/get
// read the data directory directly; run/cancel go through the
// management API using the session saved by "opsx login".
func newTaskCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "task",
		Short: "任务管理（list/get 直读数据目录，run/cancel 经管理 API）",
	}
	cmd.AddCommand(newTaskListCommand(), newTaskGetCommand(), newTaskRunCommand(), newTaskCancelCommand())
	return cmd
}

// cliTaskStep is the JSON representation of a step used by the task
// commands. Args is rendered as the original JSON object, not the base64
// form the protobuf bytes field takes in the stored spec.
type cliTaskStep struct {
	ID             string          `json:"id"`
	IdempotencyKey string          `json:"idempotency_key"`
	Module         string          `json:"module"`
	Args           json.RawMessage `json:"args"`
	TimeoutSeconds int64           `json:"timeout_seconds"`
}

// cliTaskView is the JSON representation of a task used by
// "task list --json" and "task get --json".
type cliTaskView struct {
	ID        string        `json:"id"`
	NodeID    string        `json:"node_id"`
	Instance  string        `json:"instance"`
	Status    string        `json:"status"`
	Steps     []cliTaskStep `json:"steps"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedAt time.Time     `json:"updated_at"`
}

// cliTaskEventView is the JSON representation of one task event. Result
// is omitted for events without one.
type cliTaskEventView struct {
	TaskID    string          `json:"task_id"`
	StepID    string          `json:"step_id"`
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	Timestamp time.Time       `json:"timestamp"`
	Message   string          `json:"message"`
	ExitCode  int32           `json:"exit_code"`
	Result    json.RawMessage `json:"result,omitempty"`
}

// newCLITaskView converts a stored task to its CLI representation.
func newCLITaskView(t store.Task) (cliTaskView, error) {
	steps, err := decodeTaskSteps(t.Spec)
	if err != nil {
		return cliTaskView{}, err
	}
	return cliTaskView{
		ID:        t.ID,
		NodeID:    t.NodeID,
		Instance:  t.Instance,
		Status:    t.Status,
		Steps:     steps,
		CreatedAt: t.CreatedAt,
		UpdatedAt: t.UpdatedAt,
	}, nil
}

// decodeTaskSteps decodes a stored spec (the JSON-serialized protobuf
// step list, whose args field is base64) into step views carrying the
// original JSON-object args.
func decodeTaskSteps(spec []byte) ([]cliTaskStep, error) {
	var steps []*agentv1.Step
	if err := json.Unmarshal(spec, &steps); err != nil {
		return nil, fmt.Errorf("解析任务步骤: %w", err)
	}
	views := make([]cliTaskStep, 0, len(steps))
	for _, s := range steps {
		args := json.RawMessage(s.GetArgs())
		if len(args) == 0 {
			args = json.RawMessage("{}")
		}
		views = append(views, cliTaskStep{
			ID:             s.GetId(),
			IdempotencyKey: s.GetIdempotencyKey(),
			Module:         s.GetModule(),
			Args:           args,
			TimeoutSeconds: s.GetTimeoutSeconds(),
		})
	}
	return views, nil
}

// newTaskListCommand builds "opsx task list", printing a table or, with
// --json, a JSON array of tasks. The optional --node and --status flags
// filter by exact match.
func newTaskListCommand() *cobra.Command {
	var (
		dataDir string
		nodeID  string
		status  string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出任务",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			tasks, err := st.ListTasks(cmd.Context(), nodeID, status)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				views := make([]cliTaskView, 0, len(tasks))
				for _, t := range tasks {
					view, err := newCLITaskView(t)
					if err != nil {
						return err
					}
					views = append(views, view)
				}
				blob, err := json.MarshalIndent(views, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNODE\tINSTANCE\tSTATUS\tCREATED")
			for _, t := range tasks {
				instance := t.Instance
				if instance == "" {
					instance = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
					t.ID, t.NodeID, instance, t.Status, t.CreatedAt.Format("2006-01-02 15:04:05"))
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().StringVar(&nodeID, "node", "", "按节点 ID 过滤")
	cmd.Flags().StringVar(&status, "status", "", "按任务状态过滤（pending/running/succeeded/failed/cancelled/unknown）")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// newTaskGetCommand builds "opsx task get <id>", printing the task and
// its events as text or, with --json, as {"task":...,"events":[...]}.
func newTaskGetCommand() *cobra.Command {
	var (
		dataDir string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "get <id>",
		Short: "查看任务详情与事件",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := openStore(dataDir)
			if err != nil {
				return err
			}
			defer st.Close()
			ctx := cmd.Context()
			id := args[0]
			t, err := st.GetTask(ctx, id)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return fmt.Errorf("任务 %s 不存在", id)
				}
				return err
			}
			evs, err := st.TaskEvents(ctx, id)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				view, err := newCLITaskView(t)
				if err != nil {
					return err
				}
				eventViews := make([]cliTaskEventView, 0, len(evs))
				for _, ev := range evs {
					eventViews = append(eventViews, cliTaskEventView{
						TaskID:    ev.TaskID,
						StepID:    ev.StepID,
						Seq:       ev.Seq,
						Type:      ev.Type,
						Timestamp: ev.Timestamp,
						Message:   ev.Message,
						ExitCode:  ev.ExitCode,
						Result:    json.RawMessage(ev.Result),
					})
				}
				blob, err := json.MarshalIndent(map[string]any{"task": view, "events": eventViews}, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(out, string(blob))
				return nil
			}

			instance := t.Instance
			if instance == "" {
				instance = "-"
			}
			fmt.Fprintf(out, "ID:       %s\n", t.ID)
			fmt.Fprintf(out, "Node:     %s\n", t.NodeID)
			fmt.Fprintf(out, "Instance: %s\n", instance)
			fmt.Fprintf(out, "Status:   %s\n", t.Status)
			fmt.Fprintf(out, "Created:  %s\n", t.CreatedAt.Format("2006-01-02 15:04:05"))
			fmt.Fprintf(out, "Updated:  %s\n", t.UpdatedAt.Format("2006-01-02 15:04:05"))
			fmt.Fprintln(out)
			if len(evs) == 0 {
				fmt.Fprintln(out, "（无事件）")
				return nil
			}
			tw := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "SEQ\tTYPE\tSTEP\tTIME\tMESSAGE")
			for _, ev := range evs {
				step := ev.StepID
				if step == "" {
					step = "-"
				}
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n",
					ev.Seq, ev.Type, step, ev.Timestamp.Format("2006-01-02 15:04:05"), ev.Message)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&dataDir, "data-dir", defaultServerDataDir, "控制面数据目录")
	cmd.Flags().BoolVar(&asJSON, "json", false, "以 JSON 输出")
	return cmd
}

// newTaskRunCommand builds "opsx task run", submitting a step list
// (JSON file) to the management API with the saved login session.
func newTaskRunCommand() *cobra.Command {
	var (
		nodeID   string
		specFile string
		instance string
		caFile   string
	)
	cmd := &cobra.Command{
		Use:   "run",
		Short: "下发任务（经管理 API，需先 opsx login）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if nodeID == "" || specFile == "" {
				return fmt.Errorf("--node 和 --spec 必填")
			}
			blob, err := os.ReadFile(specFile)
			if err != nil {
				return fmt.Errorf("读取步骤文件: %w", err)
			}
			var steps []cliTaskStep
			if err := json.Unmarshal(blob, &steps); err != nil {
				return fmt.Errorf("步骤文件必须是步骤数组 JSON: %w", err)
			}
			if len(steps) == 0 {
				return fmt.Errorf("步骤文件为空")
			}
			sess, err := loadCLISession()
			if err != nil {
				return err
			}
			client, err := newAPIClient(caFile)
			if err != nil {
				return err
			}
			resp, err := callAPI(client, sess, http.MethodPost, "/api/v1/tasks", map[string]any{
				"node_id":  nodeID,
				"instance": instance,
				"steps":    steps,
			})
			if err != nil {
				return err
			}
			if resp.Status != http.StatusCreated {
				return fmt.Errorf("创建任务失败: %s", apiError(resp))
			}
			var out struct {
				Task cliTaskView `json:"task"`
			}
			if err := json.Unmarshal(resp.Body, &out); err != nil {
				return fmt.Errorf("解析响应: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "任务已创建：%s（状态 %s）\n", out.Task.ID, out.Task.Status)
			return nil
		},
	}
	cmd.Flags().StringVar(&nodeID, "node", "", "目标节点 ID")
	cmd.Flags().StringVar(&specFile, "spec", "", "步骤数组 JSON 文件")
	cmd.Flags().StringVar(&instance, "instance", "", "实例名（实例锁）")
	cmd.Flags().StringVar(&caFile, "ca-file", "", "站点 CA PEM 文件")
	return cmd
}

// newTaskCancelCommand builds "opsx task cancel <id>", cancelling a
// task through the management API.
func newTaskCancelCommand() *cobra.Command {
	var caFile string
	cmd := &cobra.Command{
		Use:   "cancel <id>",
		Short: "取消任务（经管理 API，需先 opsx login）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sess, err := loadCLISession()
			if err != nil {
				return err
			}
			client, err := newAPIClient(caFile)
			if err != nil {
				return err
			}
			resp, err := callAPI(client, sess, http.MethodPost, "/api/v1/tasks/"+args[0]+"/cancel", nil)
			if err != nil {
				return err
			}
			if resp.Status != http.StatusNoContent {
				return fmt.Errorf("取消任务失败: %s", apiError(resp))
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已取消任务 %s\n", args[0])
			return nil
		},
	}
	cmd.Flags().StringVar(&caFile, "ca-file", "", "站点 CA PEM 文件")
	return cmd
}
