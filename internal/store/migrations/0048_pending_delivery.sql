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

-- Push-only delivery keeps a candidate bundle separate from the running
-- release. One pending row per deployment node records the candidate
-- package, version, manifest digest, and a protected parameter reference.
CREATE TABLE pending_deliveries (
    deployment_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    package_id TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL DEFAULT '',
    params_ref TEXT NOT NULL DEFAULT '',
    candidate_dir TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (deployment_id, node_id)
);
