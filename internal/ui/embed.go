// Copyright 2026 The opsx Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package ui embeds the built management-interface assets so the control
// plane can serve them from the same HTTPS port as the API. The dist/
// directory is produced by "cd web && npm run build" and copied here
// before "go build".
package ui

import "embed"

// Dist holds the frontend build output (index.html plus hashed assets).
//
// all:dist includes hashed files under dist/assets, not only the top level.
//
//go:embed all:dist
var Dist embed.FS
