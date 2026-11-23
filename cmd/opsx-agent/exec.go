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

package main

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/suaniao-tech/opsx/internal/agent"
	"github.com/suaniao-tech/opsx/internal/agent/execd"
)

func newExecCommand() *cobra.Command {
	var (
		configPath string
		socketPath string
	)
	cmd := &cobra.Command{
		Use:   "exec",
		Short: "执行任务（root，监听本机套接字并再查本地策略）",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := agent.LoadConfig(configPath)
			if err != nil {
				return err
			}
			policy, err := agent.LoadPolicy(cfg.PolicyFile)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			logger := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			return agent.ServeExec(ctx, agent.Options{
				Config: cfg,
				Policy: policy,
				Logger: logger,
			}, socketPath, execd.LoadedPolicyPath(cfg.PolicyFile))
		},
	}
	cmd.Flags().StringVar(&configPath, "config", "/etc/opsx/agent.yaml", "配置文件路径")
	cmd.Flags().StringVar(&socketPath, "socket", execd.DefaultSocket, "执行套接字路径")
	return cmd
}
