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

-- App Store submission and review queue. Teams submit packages via MCP,
-- CLI/CI, or Web UI into pending_review; administrators review the lint
-- report and rendered templates before approving into the catalog.

CREATE TABLE store_submissions (
    id TEXT NOT NULL PRIMARY KEY,
    package_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'app',
    description TEXT NOT NULL DEFAULT '',
    readme TEXT NOT NULL DEFAULT '',
    release_notes TEXT NOT NULL DEFAULT '',
    manifest BLOB NOT NULL,
    lock BLOB NOT NULL,
    templates BLOB NOT NULL,
    status TEXT NOT NULL,
    lint_report TEXT NOT NULL DEFAULT '[]',
    submitted_by TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'web',
    reviewed_by TEXT NOT NULL DEFAULT '',
    review_comment TEXT NOT NULL DEFAULT '',
    reviewed_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE INDEX idx_store_submissions_status ON store_submissions (status, created_at DESC);
