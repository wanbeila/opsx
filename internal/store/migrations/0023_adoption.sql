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

-- Adoption plans for an already-registered external service (M4-P2, D-44).
-- One row per external service name. retired marks a service that has
-- finished migrating and must not be bound again.

ALTER TABLE external_services ADD COLUMN retired INTEGER NOT NULL DEFAULT 0;

CREATE TABLE adoption_plans (
    external_name TEXT PRIMARY KEY,
    package_id TEXT NOT NULL,
    runtime TEXT NOT NULL,
    node_ids TEXT NOT NULL,
    deployment_id TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
