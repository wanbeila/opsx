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

-- Rendered per-node scrape targets (M3-P5). API tokens and alert
-- tables are later migrations; this file is only the scrape target table.

CREATE TABLE scrape_targets (
    id TEXT NOT NULL PRIMARY KEY,
    deployment_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    job TEXT NOT NULL,
    instance TEXT NOT NULL,
    version TEXT NOT NULL,
    url TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL,
    UNIQUE (deployment_id, node_id, job, url)
);
