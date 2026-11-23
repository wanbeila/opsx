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
	"fmt"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// RoleCount is one cluster role and how many members it has.
type RoleCount struct {
	Name  string
	Count int
}

// ParseCluster reads a package cluster block or a topology place.cluster
// mapping. Role counts keep the mapping order. Redis Cluster sharding and
// PostgreSQL automatic failover are rejected; neither shape is placed.
func ParseCluster(node yaml.Node) ([]RoleCount, string, error) {
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return nil, "", fmt.Errorf("pkgformat: cluster is empty")
		}
		node = *node.Content[0]
	}
	if node.Kind != yaml.MappingNode {
		return nil, "", fmt.Errorf("pkgformat: cluster must be a mapping")
	}
	mode := mappingScalar(node, "mode")
	if mode == "redis-cluster" {
		return nil, "", fmt.Errorf("不支持 Redis Cluster 分片")
	}
	if mappingScalar(node, "failover") == "automatic" && mappingScalar(node, "engine") == "postgres" {
		return nil, "", fmt.Errorf("不支持 PostgreSQL 自动故障切换")
	}
	initBuiltin := nestedScalar(node, "init", "run", "builtin")
	if rolesNode := mappingChild(node, "roles"); rolesNode != nil {
		roles, err := parseRoleMapping(*rolesNode)
		return roles, initBuiltin, err
	}
	roles, err := parseRoleMapping(node)
	return roles, initBuiltin, err
}

func parseRoleMapping(node yaml.Node) ([]RoleCount, error) {
	if node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("pkgformat: cluster roles must be a mapping")
	}
	skip := map[string]bool{
		"mode": true, "engine": true, "failover": true,
		"placement": true, "init": true, "outputs": true,
	}
	var roles []RoleCount
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || skip[key.Value] {
			continue
		}
		count, ok := parseRoleCount(*node.Content[i+1])
		if !ok {
			continue
		}
		roles = append(roles, RoleCount{Name: key.Value, Count: count})
	}
	return roles, nil
}

func parseRoleCount(node yaml.Node) (int, bool) {
	if node.Kind == yaml.MappingNode {
		child := mappingChild(node, "count")
		if child == nil {
			return 0, false
		}
		node = *child
	}
	if node.Kind != yaml.ScalarNode {
		return 0, false
	}
	n, err := strconv.Atoi(node.Value)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

func mappingChild(node yaml.Node, key string) *yaml.Node {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Kind == yaml.ScalarNode && node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func mappingScalar(node yaml.Node, key string) string {
	child := mappingChild(node, key)
	if child == nil || child.Kind != yaml.ScalarNode {
		return ""
	}
	return child.Value
}

func nestedScalar(node yaml.Node, path ...string) string {
	cur := node
	for _, key := range path {
		child := mappingChild(cur, key)
		if child == nil {
			return ""
		}
		cur = *child
	}
	if cur.Kind != yaml.ScalarNode {
		return ""
	}
	return cur.Value
}
