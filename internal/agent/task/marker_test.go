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

import "testing"

func TestApplyMarkerBlock(t *testing.T) {
	const begin = "# BEGIN opsx-managed sysctl"
	const end = "# END opsx-managed sysctl"
	block := begin + "\nnet.ipv4.ip_forward = 1\n" + end + "\n"

	t.Run("append to empty", func(t *testing.T) {
		if got := ApplyMarkerBlock("", "sysctl", "net.ipv4.ip_forward = 1"); got != block {
			t.Errorf("ApplyMarkerBlock empty = %q, want %q", got, block)
		}
	})

	t.Run("append after existing content", func(t *testing.T) {
		want := "127.0.0.1\tlocalhost\n" + block
		if got := ApplyMarkerBlock("127.0.0.1\tlocalhost\n", "sysctl", "net.ipv4.ip_forward = 1"); got != want {
			t.Errorf("ApplyMarkerBlock append = %q, want %q", got, want)
		}
	})

	t.Run("append adds separator when no trailing newline", func(t *testing.T) {
		want := "a\nb\n" + block
		if got := ApplyMarkerBlock("a\nb", "sysctl", "net.ipv4.ip_forward = 1"); got != want {
			t.Errorf("ApplyMarkerBlock no-newline = %q, want %q", got, want)
		}
	})

	t.Run("replace in place keeps outside lines", func(t *testing.T) {
		content := "head\n" + begin + "\nold = 0\n" + end + "\ntail\n"
		want := "head\n" + block + "tail\n"
		if got := ApplyMarkerBlock(content, "sysctl", "net.ipv4.ip_forward = 1"); got != want {
			t.Errorf("ApplyMarkerBlock replace = %q, want %q", got, want)
		}
	})

	t.Run("multiple keys coexist", func(t *testing.T) {
		limitsBegin := "# BEGIN opsx-managed limits"
		limitsEnd := "# END opsx-managed limits"
		content := "head\n" + begin + "\nold = 0\n" + end + "\n" +
			limitsBegin + "\n* soft nofile 1024\n" + limitsEnd + "\ntail\n"
		want := "head\n" + block + limitsBegin + "\n* soft nofile 1024\n" + limitsEnd + "\ntail\n"
		if got := ApplyMarkerBlock(content, "sysctl", "net.ipv4.ip_forward = 1"); got != want {
			t.Errorf("ApplyMarkerBlock multi-key = %q, want %q", got, want)
		}
	})

	t.Run("idempotent", func(t *testing.T) {
		for _, base := range []string{"", "a\nb\n", "a\nb"} {
			once := ApplyMarkerBlock(base, "sysctl", "net.ipv4.ip_forward = 1")
			twice := ApplyMarkerBlock(once, "sysctl", "net.ipv4.ip_forward = 1")
			if once != twice {
				t.Errorf("ApplyMarkerBlock not idempotent for base %q:\nonce=%q\ntwice=%q", base, once, twice)
			}
		}
	})

	t.Run("empty block", func(t *testing.T) {
		want := "# BEGIN opsx-managed k\n# END opsx-managed k\n"
		if got := ApplyMarkerBlock("", "k", ""); got != want {
			t.Errorf("ApplyMarkerBlock empty block = %q, want %q", got, want)
		}
	})

	t.Run("remove restores original", func(t *testing.T) {
		original := "a\nb\n"
		applied := ApplyMarkerBlock(original, "sysctl", "x = 1")
		if got := RemoveMarkerBlock(applied, "sysctl"); got != original {
			t.Errorf("RemoveMarkerBlock round trip = %q, want %q", got, original)
		}
	})

	t.Run("remove absent key leaves content unchanged", func(t *testing.T) {
		content := "a\n" + block + "b\n"
		if got := RemoveMarkerBlock(content, "limits"); got != content {
			t.Errorf("RemoveMarkerBlock absent = %q, want %q", got, content)
		}
	})

	t.Run("remove one key keeps the other", func(t *testing.T) {
		limitsBegin := "# BEGIN opsx-managed limits"
		limitsEnd := "# END opsx-managed limits"
		limitsBlock := limitsBegin + "\n* soft nofile 1024\n" + limitsEnd + "\n"
		content := "head\n" + block + limitsBlock + "tail\n"
		want := "head\n" + limitsBlock + "tail\n"
		if got := RemoveMarkerBlock(content, "sysctl"); got != want {
			t.Errorf("RemoveMarkerBlock multi-key = %q, want %q", got, want)
		}
	})
}

func TestRemoveMarkerBlockHealsTruncatedBlock(t *testing.T) {
	// A BEGIN marker without END is treated as running to end of file,
	// so Apply replaces the corrupted tail and Remove deletes it.
	content := "keep\n# BEGIN opsx-managed sysctl\nbroken = 1\n"
	want := "keep\n# BEGIN opsx-managed sysctl\nfixed = 2\n# END opsx-managed sysctl\n"
	if got := ApplyMarkerBlock(content, "sysctl", "fixed = 2"); got != want {
		t.Errorf("ApplyMarkerBlock truncated = %q, want %q", got, want)
	}
	if got := RemoveMarkerBlock(content, "sysctl"); got != "keep\n" {
		t.Errorf("RemoveMarkerBlock truncated = %q, want %q", got, "keep\n")
	}
}
