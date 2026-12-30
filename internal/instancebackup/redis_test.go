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

package instancebackup

import (
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

// Synthetic boundaries only. The source checker validates the actual RDB body.
const testRDB = "REDIS0012" + "\x00\xff\x00" + "\xff\x00\x02\x03\x04\x05\x06\x07\x00"

func TestRedisRDBEnvelope(t *testing.T) {
	for _, valid := range []string{testRDB, "REDIS0012\xff\x00\x00\x00\x00\x00\x00\x00\x01"} {
		require.NoError(t, CheckRedisRDB(iotest.OneByteReader(strings.NewReader(valid))))
		require.NoError(t, CheckRedisRDB(iotest.DataErrReader(strings.NewReader(valid))))
	}
	// Split the trailer across a large read boundary.
	large := io.MultiReader(strings.NewReader("REDIS0012"), strings.NewReader(strings.Repeat("x", 1<<20-4)+testRDB[len(testRDB)-9:]))
	require.NoError(t, CheckRedisRDB(struct{ io.Reader }{large}))
	for _, bad := range []string{
		"", "REDIS0012", "REDIS0012\xff\x01", testRDB[:len(testRDB)-1],
		"warning\n" + testRDB, testRDB + "\n", testRDB + "warning\n",
		"REDIS0011" + testRDB[9:], testRDB[:len(testRDB)-9] + "\x00abcdefgh",
		testRDB[:len(testRDB)-8] + strings.Repeat("\x00", 8),
	} {
		require.Error(t, CheckRedisRDB(strings.NewReader(bad)))
	}
	require.Error(t, CheckRedisRDB(io.MultiReader(strings.NewReader(testRDB), iotest.ErrReader(io.ErrUnexpectedEOF))))
}
