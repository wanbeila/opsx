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

package ui

import (
	"io/fs"
	"strings"
	"testing"
)

func TestDistIncludesUIFiles(t *testing.T) {
	var html, icon, script bool
	err := fs.WalkDir(Dist, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch {
		case strings.HasSuffix(path, "index.html"):
			html = true
		case strings.HasSuffix(path, "favicon.svg"):
			icon = true
		case strings.Contains(path, "assets/") && strings.HasSuffix(path, ".js"):
			script = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !html || !icon || !script {
		t.Fatalf("embedded UI missing files: html=%v icon=%v script=%v", html, icon, script)
	}
}
