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

package task

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDockerPullWithEphemeralCredentials(t *testing.T) {
	origGOOS := baselineGOOS
	origLogin := dockerLoginFn
	origPull := dockerPullFn
	baselineGOOS = "linux"
	t.Cleanup(func() {
		baselineGOOS = origGOOS
		dockerLoginFn = origLogin
		dockerPullFn = origPull
	})

	var capturedCfgDir, capturedServer, capturedUser, capturedPass, capturedImage string
	dockerLoginFn = func(_ context.Context, configDir, server, username, password string) error {
		capturedCfgDir = configDir
		capturedServer = server
		capturedUser = username
		capturedPass = password
		info, err := os.Stat(configDir)
		require.NoError(t, err)
		require.True(t, info.IsDir())
		return nil
	}
	dockerPullFn = func(_ context.Context, configDir, image string) (string, error) {
		require.Equal(t, capturedCfgDir, configDir)
		capturedImage = image
		return "Status: Downloaded newer image for " + image + "\nsecret-pass-echo", nil
	}

	var emitted []string
	rawArgs := json.RawMessage(`{"image":"swr.cn-north-4.myhuaweicloud.com/team/app:1.0","username":"cn-north-4@ak","password":"secret-pass-echo"}`)
	res, err := NewDockerPull().Execute(context.Background(), rawArgs, func(line string) {
		emitted = append(emitted, line)
	})
	require.NoError(t, err)
	require.Contains(t, string(res), `"pulled":true`)
	require.Equal(t, "swr.cn-north-4.myhuaweicloud.com", capturedServer)
	require.Equal(t, "cn-north-4@ak", capturedUser)
	require.Equal(t, "secret-pass-echo", capturedPass)
	require.Equal(t, "swr.cn-north-4.myhuaweicloud.com/team/app:1.0", capturedImage)

	// Ephemeral DOCKER_CONFIG dir must be cleaned up after pull completes.
	_, statErr := os.Stat(capturedCfgDir)
	require.True(t, os.IsNotExist(statErr), "temp config dir should be removed")

	// Password must never leak to emitted log lines.
	for _, line := range emitted {
		require.NotContains(t, line, "secret-pass-echo")
	}
}

func TestDockerInstallValidatesAndInvokesHook(t *testing.T) {
	origGOOS := baselineGOOS
	origInstall := dockerInstallFn
	baselineGOOS = "linux"
	t.Cleanup(func() {
		baselineGOOS = origGOOS
		dockerInstallFn = origInstall
	})

	_, err := NewDockerInstall().Execute(context.Background(), json.RawMessage(`{"mirror":"badmirror"}`), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported mirror")

	var gotMirror, gotURL, gotRoot string
	dockerInstallFn = func(_ context.Context, mirror, mirrorURL, dataRoot string, mirrors []string, logMaxSize, logMaxFile string, emit func(string)) (string, string, error) {
		gotMirror = mirror
		gotURL = mirrorURL
		gotRoot = dataRoot
		require.Equal(t, []string{"https://mirror.example.com"}, mirrors)
		require.Equal(t, "200m", logMaxSize)
		require.Equal(t, "5", logMaxFile)
		return "27.4.1", "2.31.0", nil
	}

	res, err := NewDockerInstall().Execute(context.Background(), json.RawMessage(`{
		"mirror":"tencent",
		"data_root":"/data/docker",
		"registry_mirrors":["https://mirror.example.com"],
		"log_max_size":"200m",
		"log_max_file":5
	}`), nil)
	require.NoError(t, err)
	require.Equal(t, "tencent", gotMirror)
	require.Equal(t, "https://mirrors.cloud.tencent.com/docker-ce", gotURL)
	require.Equal(t, "/data/docker", gotRoot)
	require.Contains(t, string(res), `"docker_version":"27.4.1"`)
	require.Contains(t, string(res), `"compose_version":"2.31.0"`)
}

func TestWriteDockerDaemonJSONPreservesExtraKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"ipv6":true}`), 0o644))
	require.NoError(t, writeDockerDaemonJSON(path, "/data/docker", []string{"https://m.example.com"}, "100m", "3"))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(raw, &cfg))
	require.Equal(t, true, cfg["ipv6"])
	require.Equal(t, "/data/docker", cfg["data-root"])
}
