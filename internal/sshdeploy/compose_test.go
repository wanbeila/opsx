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

package sshdeploy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSSHComposeLifecycleFailure(t *testing.T) {
	for _, volumes := range []bool{false, true} {
		for _, mode := range []string{"missing", "cd", "down", "cleanup", "success"} {
			t.Run(fmt.Sprintf("%s/volumes=%t", mode, volumes), func(t *testing.T) {
				root := t.TempDir()
				dir := filepath.Join(root, "app dir")
				manifest := filepath.Join(dir, "compose.yml")
				log := filepath.Join(root, "args")
				if mode != "missing" {
					require.NoError(t, os.Mkdir(dir, 0700))
					require.NoError(t, os.WriteFile(manifest, []byte("services: {}"), 0600))
				}
				require.NoError(t, os.WriteFile(filepath.Join(root, "docker"), []byte("#!/bin/sh\necho \"$@\" > \"$LOG\"\n[ \"$MODE\" != down ]\n"), 0700))
				if mode == "cleanup" {
					require.NoError(t, os.WriteFile(filepath.Join(root, "rm"), []byte("#!/bin/sh\nexit 1\n"), 0700))
				}
				cmd, err := composeActionCommand(dir, "uninstall", volumes)
				require.NoError(t, err)
				if mode == "cd" {
					cmd = "cd() { return 1; }; " + cmd
				}
				run := exec.Command("sh", "-c", cmd)
				run.Dir = root
				run.Env = []string{"PATH=" + root + ":/usr/bin:/bin", "LOG=" + log, "MODE=" + mode}
				out, err := run.CombinedOutput()
				if mode != "success" {
					require.Error(t, err, string(out))
					if mode != "missing" {
						require.FileExists(t, manifest)
					}
				} else {
					require.NoError(t, err, string(out))
					require.NoFileExists(t, manifest)
					if volumes {
						require.NoDirExists(t, dir)
					} else {
						require.DirExists(t, dir)
					}
				}
				if mode == "cd" || mode == "missing" {
					require.NoFileExists(t, log)
					return
				}
				args, err := os.ReadFile(log)
				require.NoError(t, err)
				want := "compose down --remove-orphans\n"
				if volumes {
					want = "compose down -v --remove-orphans\n"
				}
				require.Equal(t, want, string(args))
			})
		}
	}
}
