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

-- Shared configuration groups (M3-P2, spec 03 section 8). A config group is
-- site-level configuration maintained once by an administrator and referenced
-- by packages via uses. schema holds the JSON Schema subset as YAML; values
-- holds the user-supplied values as JSON. Times are stored as Unix
-- milliseconds.

CREATE TABLE config_groups (
    name TEXT PRIMARY KEY,
    schema TEXT NOT NULL,               -- JSON Schema subset, YAML
    "values" TEXT NOT NULL,             -- JSON values (quoted: reserved word)
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    updated_at INTEGER NOT NULL
);