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

-- Configuration drift detection and accepted patches (M3-P4, spec 07
-- section 7, decision D-29). expected_files records the rendered file
-- hashes written at deploy/upgrade time (paths use the stable "current"
-- symlink so they survive upgrades); drift_records holds detected
-- mismatches with the actual content (size-capped, truncated flag) and
-- their open|accepted|overwritten lifecycle; file_patches stores whole
-- file patches accepted by an operator, applied on subsequent renders.
-- Times are stored as Unix milliseconds.

CREATE TABLE expected_files (
    deployment_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    path TEXT NOT NULL,                 -- stable current-symlink path
    sha256 TEXT NOT NULL,
    updated_at INTEGER NOT NULL,        -- Unix milliseconds
    PRIMARY KEY (deployment_id, node_id, path)
);

CREATE TABLE drift_records (
    id TEXT NOT NULL PRIMARY KEY,
    deployment_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    path TEXT NOT NULL,
    expected_sha TEXT NOT NULL,
    actual_sha TEXT NOT NULL DEFAULT '',        -- empty when the file is missing
    actual_content TEXT NOT NULL DEFAULT '',    -- size-capped file content
    truncated INTEGER NOT NULL DEFAULT 0,       -- 1 when content was cut at the cap
    status TEXT NOT NULL,               -- open|accepted|overwritten
    detected_at INTEGER NOT NULL,       -- Unix milliseconds
    resolved_at INTEGER,                -- Unix milliseconds; NULL until resolved
    resolved_by TEXT NOT NULL DEFAULT ''
);

-- Hot path of UpsertDrift: find the open record of a (deployment, node,
-- path) triple; also serves per-node/per-deployment drift listings.
CREATE INDEX idx_drift_records_lookup ON drift_records (deployment_id, node_id, path, status);
-- Open-drift listings ordered by detection time.
CREATE INDEX idx_drift_records_status ON drift_records (status, detected_at);

CREATE TABLE file_patches (
    deployment_id TEXT NOT NULL,
    path TEXT NOT NULL,                 -- stable current-symlink path
    content TEXT NOT NULL,              -- whole-file patch content
    accepted_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    PRIMARY KEY (deployment_id, path)
);
