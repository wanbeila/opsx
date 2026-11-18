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

-- Package template contents (M2-P4): the deployment API renders systemd
-- runtime files from the package's templates/ entries, so import stores
-- them alongside the manifest and lock. templates is a JSON object mapping
-- package-relative paths (e.g. "templates/daemon.json.tmpl") to file
-- contents; '{}' means the package ships no templates. Built-in packages
-- keep their templates embedded in the control plane and are not required
-- to store them here.

ALTER TABLE packages ADD COLUMN templates BLOB NOT NULL DEFAULT '{}';
