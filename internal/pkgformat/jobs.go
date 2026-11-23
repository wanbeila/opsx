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

package pkgformat

import (
	"errors"
	"fmt"
	"time"

	"go.yaml.in/yaml/v3"
)

// Job is one scheduled built-in operation declared by a package.
// Cron is not a field: a cron key is rejected and nothing is returned.
type Job struct {
	Name    string
	Every   time.Duration
	Builtin string
}

var (
	errJobInterval = errors.New("定时任务间隔不能小于 1 分钟")
	errNoCrontab   = errors.New("不提供任意 crontab")
)

// ParseJobs reads scheduled jobs from a package jobs node. The only
// accepted fields are name, every, and builtin. A cron field anywhere
// in the node returns errNoCrontab and no jobs.
func ParseJobs(node yaml.Node) ([]Job, error) {
	n := unwrapJobNode(&node)
	if n == nil || n.Kind == 0 || (n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || n.Value == "" || n.Value == "null" || n.Value == "~")) {
		return nil, nil
	}
	if err := rejectCron(n); err != nil {
		return nil, err
	}
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("pkgformat: jobs must be a list")
	}
	jobs := make([]Job, 0, len(n.Content))
	for _, item := range n.Content {
		job, err := parseJob(item)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	return jobs, nil
}

func unwrapJobNode(n *yaml.Node) *yaml.Node {
	if n == nil {
		return nil
	}
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return nil
		}
		return unwrapJobNode(n.Content[0])
	}
	return n
}

func rejectCron(n *yaml.Node) error {
	n = unwrapJobNode(n)
	if n == nil || n.Kind == 0 {
		return nil
	}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "cron" {
				return errNoCrontab
			}
			if err := rejectCron(n.Content[i+1]); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, child := range n.Content {
			if err := rejectCron(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseJob(n *yaml.Node) (Job, error) {
	n = unwrapJobNode(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return Job{}, fmt.Errorf("pkgformat: job must be a mapping")
	}
	fields := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key := n.Content[i].Value
		switch key {
		case "name", "every", "builtin":
			fields[key] = n.Content[i+1]
		case "cron":
			return Job{}, errNoCrontab
		default:
			return Job{}, fmt.Errorf("pkgformat: 定时任务只接受 name、every、builtin")
		}
	}
	name, err := jobScalar(fields["name"])
	if err != nil {
		return Job{}, err
	}
	if name == "" {
		return Job{}, fmt.Errorf("pkgformat: job name is required")
	}
	builtin, err := jobScalar(fields["builtin"])
	if err != nil {
		return Job{}, err
	}
	if builtin == "" {
		return Job{}, fmt.Errorf("pkgformat: job builtin is required")
	}
	everyText, err := jobScalar(fields["every"])
	if err != nil {
		return Job{}, err
	}
	if everyText == "" {
		return Job{}, errJobInterval
	}
	every, err := time.ParseDuration(everyText)
	if err != nil {
		return Job{}, fmt.Errorf("pkgformat: every: %w", err)
	}
	if every < time.Minute {
		return Job{}, errJobInterval
	}
	return Job{Name: name, Every: every, Builtin: builtin}, nil
}

func jobScalar(n *yaml.Node) (string, error) {
	if n == nil {
		return "", nil
	}
	n = unwrapJobNode(n)
	if n.Kind == 0 || (n.Kind == yaml.ScalarNode && n.Tag == "!!null") {
		return "", nil
	}
	if n.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("pkgformat: job field must be a scalar")
	}
	return n.Value, nil
}
