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

-- External OCI container registries (e.g. Huawei Cloud SWR, Harbor, Docker Hub)
-- used for online docker.pull and cross-arch offline bundle export.
-- opsx never stores container images as a registry; secret_sealed holds the
-- MasterKey-sealed pull password/token.

CREATE TABLE container_registries (
    id TEXT NOT NULL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    server TEXT NOT NULL,
    prefix TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    secret_sealed BLOB NOT NULL DEFAULT X'',
    description TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
