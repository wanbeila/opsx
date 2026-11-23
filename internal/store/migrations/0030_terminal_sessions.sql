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

-- Web terminal sessions (M4-P13). Session bytes live in
-- terminal-recordings/<id>/recording, not in this table.
-- Times are Unix milliseconds.

CREATE TABLE terminal_sessions (
    id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    opened_at INTEGER NOT NULL,
    closed_at INTEGER
);
