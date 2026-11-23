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

-- Environments (M4-P9). Existing deployments land in "default".
-- An empty promote_from does not require a prior successful deploy.
-- Empty window_json and freeze_json mean the site settings still apply.

CREATE TABLE environments (
    name TEXT PRIMARY KEY,
    promote_from TEXT NOT NULL DEFAULT '',
    window_json TEXT NOT NULL DEFAULT '',
    freeze_json TEXT NOT NULL DEFAULT ''
);

INSERT INTO environments (name, promote_from, window_json, freeze_json)
VALUES ('default', '', '', '');

ALTER TABLE deployments ADD COLUMN environment TEXT NOT NULL DEFAULT 'default';
