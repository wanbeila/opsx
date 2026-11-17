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

-- Tasks dispatched to agents and the events they report back.
-- At most one pending/running task per (node_id, instance); an empty
-- instance locks the whole node. Events are deduplicated by (task_id, seq).
-- Times are stored as Unix milliseconds.

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    instance TEXT NOT NULL DEFAULT '',  -- empty = node-level task
    status TEXT NOT NULL,               -- pending|running|succeeded|failed|cancelled|unknown
    spec BLOB,                          -- JSON-serialized step list
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    updated_at INTEGER NOT NULL
);

CREATE INDEX idx_tasks_node_status ON tasks(node_id, status);

CREATE TABLE task_events (
    task_id TEXT NOT NULL,
    seq INTEGER NOT NULL,               -- monotonic from 1 within a task
    step_id TEXT NOT NULL DEFAULT '',   -- empty for task-level events
    type TEXT NOT NULL,                 -- task_started|step_started|log|...
    timestamp INTEGER NOT NULL,         -- Unix milliseconds
    message TEXT NOT NULL DEFAULT '',
    exit_code INTEGER NOT NULL DEFAULT 0,
    result BLOB,                        -- JSON step result (idempotent replay)
    PRIMARY KEY (task_id, seq)
);
