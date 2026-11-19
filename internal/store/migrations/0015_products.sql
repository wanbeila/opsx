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

-- Product bundles, installed products, per-component state and custom
-- gateway routes (M3-P3, spec 03 sections 18-20). product_bundles is the
-- registry of imported bundle versions (manifest kept verbatim);
-- installed_products tracks one installed product's orchestration state
-- with the JSON sections stored as strings; product_components mirrors
-- deployment_nodes per product component; gateway_routes holds customer
-- registered custom routes. Times are stored as Unix milliseconds.

CREATE TABLE product_bundles (
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    manifest TEXT NOT NULL,             -- bundle.yaml verbatim
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    PRIMARY KEY (name, version)
);

CREATE TABLE installed_products (
    name TEXT PRIMARY KEY,
    bundle_version TEXT NOT NULL,
    topology TEXT NOT NULL,             -- single|small|medium
    status TEXT NOT NULL,               -- installing|running|upgrading|awaiting_backup|failed
    current_stage TEXT NOT NULL DEFAULT '',
    "values" TEXT NOT NULL DEFAULT '{}',        -- JSON component values (quoted: reserved word)
    bindings TEXT NOT NULL DEFAULT '{}',        -- JSON binding overrides
    replacements TEXT NOT NULL DEFAULT '{}',    -- JSON component -> external service
    placement TEXT NOT NULL DEFAULT '{}',       -- JSON component -> node ids
    error TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    updated_at INTEGER NOT NULL
);

CREATE TABLE product_components (
    product_name TEXT NOT NULL,
    component TEXT NOT NULL,
    deployment_id TEXT NOT NULL DEFAULT '',
    current_version TEXT NOT NULL DEFAULT '',
    previous_version TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,               -- pending|deploying|running|failed|rolled_back|awaiting_backup
    PRIMARY KEY (product_name, component)
);

CREATE TABLE gateway_routes (
    name TEXT PRIMARY KEY,
    host TEXT NOT NULL DEFAULT '',      -- empty = default (same-machine) gateway
    path TEXT NOT NULL,
    port INTEGER NOT NULL,
    upstream TEXT NOT NULL,             -- component name or upstream address
    created_at INTEGER NOT NULL,        -- Unix milliseconds
    updated_at INTEGER NOT NULL
);
