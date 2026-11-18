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

-- Upgrade/rollback support (M3-P1 Task 8): remember the release directory
-- a node ran before its current one, so a failed upgrade (switch strategy)
-- or a manual rollback can point the current symlink back at it.

ALTER TABLE deployment_nodes ADD COLUMN previous_release_dir TEXT NOT NULL DEFAULT '';
