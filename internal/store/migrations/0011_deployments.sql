-- Copyright 2026 The opsx Authors
--
-- Licensed under the Apache License, Version 2.0 (the "License");
-- you may not use this file except in compliance with the License.
-- You may obtain a copy of the License at
--
--     https://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing, software
-- distributed under the License is distributed on an "AS IS" BASIS,
-- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
-- See the License for the specific language governing permissions and
-- limitations under the License.

-- Deployment instances and per-node rollout state (M3-P1). A deployment
-- binds one package to a set of target nodes; targets/values/bind/rollout
-- keep the JSON sections of the Deployment manifest. deployment_nodes
-- tracks each node's current/previous release and rollout status.
-- Times are stored as Unix milliseconds.

CREATE TABLE deployments (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    package_id TEXT NOT NULL,
    runtime TEXT NOT NULL,              -- systemd|compose
    targets TEXT NOT NULL,              -- JSON {"group":...,"nodes":[...]}
    "values" TEXT NOT NULL,             -- JSON template values (quoted: reserved word)
    bind TEXT NOT NULL,                 -- JSON port bindings
    rollout TEXT NOT NULL,              -- JSON {"batch":...,"max_failures":...}
    replicas INTEGER NOT NULL,
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    updated_at INTEGER NOT NULL
);

CREATE TABLE deployment_nodes (
    deployment_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    current_version TEXT NOT NULL DEFAULT '',
    previous_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,               -- pending|deploying|running|failed|rolled_back
    release_dir TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,        -- Unix milliseconds
    PRIMARY KEY (deployment_id, node_id)
);
