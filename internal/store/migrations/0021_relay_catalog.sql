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

-- Relay groups and the token/node columns that bind a join to one (M3-P6).
-- Addresses are a JSON array of host:port strings.

CREATE TABLE relay_groups (
    name TEXT NOT NULL PRIMARY KEY,
    addresses TEXT NOT NULL
);

ALTER TABLE join_tokens ADD COLUMN relay_group TEXT NOT NULL DEFAULT '';
ALTER TABLE join_tokens ADD COLUMN role TEXT NOT NULL DEFAULT 'agent';
ALTER TABLE nodes ADD COLUMN relay_group TEXT NOT NULL DEFAULT '';
