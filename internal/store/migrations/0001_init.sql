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

-- Initial control-plane schema.
-- Times are stored as Unix milliseconds; no foreign keys are used.

CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);

CREATE TABLE secrets (name TEXT PRIMARY KEY, blob BLOB, created_at INTEGER);

CREATE TABLE settings (name TEXT PRIMARY KEY, value TEXT);

CREATE TABLE join_tokens (
    id TEXT PRIMARY KEY,
    secret_hash BLOB,
    group_name TEXT,
    expires_at INTEGER,
    used_at INTEGER,
    used_by TEXT,
    created_at INTEGER
);

CREATE TABLE nodes (
    id TEXT PRIMARY KEY,
    hostname TEXT,
    role TEXT,
    group_name TEXT,
    identity TEXT,  -- JSON
    cert_serial TEXT,
    cert_not_after INTEGER,
    status TEXT,
    last_addr TEXT,
    last_seen INTEGER,
    clock_skew INTEGER,  -- nanoseconds
    suspected_copy INTEGER,
    agent_version TEXT,
    outdated INTEGER,
    created_at INTEGER
);

CREATE TABLE node_denylist (
    node_id TEXT PRIMARY KEY,
    reason TEXT,
    created_at INTEGER
);

CREATE TABLE node_facts (
    node_id TEXT PRIMARY KEY,
    facts BLOB,
    hash BLOB,
    updated_at INTEGER
);

CREATE TABLE node_facts_history (
    node_id TEXT,
    facts BLOB,
    changed_at INTEGER
);
