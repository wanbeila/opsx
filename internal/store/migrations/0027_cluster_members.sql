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

-- Cluster members (one deployment per member) and the host rendered from
-- the package output template .Members.<role> (M4-P8).

CREATE TABLE cluster_members (
    deployment_id TEXT PRIMARY KEY,
    product_name TEXT NOT NULL,
    component TEXT NOT NULL,
    role TEXT NOT NULL,
    node_id TEXT NOT NULL,
    member_index INTEGER NOT NULL,
    init_builtin TEXT NOT NULL DEFAULT '',
    ready INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE cluster_rendered (
    deployment_id TEXT PRIMARY KEY,
    host TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT ''
);
