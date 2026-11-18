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

import "strings"

// Marker blocks delimit the opsx-managed section of a shared system
// configuration file:
//
//	# BEGIN opsx-managed <key>
//	...managed lines...
//	# END opsx-managed <key>
//
// Everything outside the markers belongs to the operator and is never
// touched. Each key owns an independent block, so several modules can
// share one file.

func markerBegin(key string) string { return "# BEGIN opsx-managed " + key }
func markerEnd(key string) string   { return "# END opsx-managed " + key }

// markerRange locates the block for key in lines. It returns the index
// of the BEGIN line and the index of the END line. When the BEGIN line
// exists but the END line is missing (a truncated block), stop is the
// last line index so callers can heal the block to end of file. When
// no BEGIN line exists both indices are -1.
func markerRange(lines []string, key string) (start, stop int) {
	begin, end := markerBegin(key), markerEnd(key)
	start = -1
	for i, ln := range lines {
		if strings.TrimSpace(ln) == begin {
			start = i
			break
		}
	}
	if start < 0 {
		return -1, -1
	}
	for i := start + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == end {
			return start, i
		}
	}
	stop = len(lines) - 1
	// Keep a trailing newline (the empty final element from Split)
	// outside the healed block.
	if stop > start && lines[stop] == "" {
		stop--
	}
	return start, stop
}

// ApplyMarkerBlock returns content with the opsx-managed block for key
// set to block. An existing block (BEGIN through END inclusive) is
// replaced in place; when absent, the block is appended at the end.
// Lines outside the block are preserved verbatim. The operation is
// idempotent: applying the same block twice yields identical content.
func ApplyMarkerBlock(content, key, block string) string {
	body := strings.Trim(block, "\n")
	replacement := markerBegin(key) + "\n"
	if body != "" {
		replacement += body + "\n"
	}
	replacement += markerEnd(key)

	lines := strings.Split(content, "\n")
	start, stop := markerRange(lines, key)
	if start >= 0 {
		out := make([]string, 0, len(lines))
		out = append(out, lines[:start]...)
		out = append(out, strings.Split(replacement, "\n")...)
		out = append(out, lines[stop+1:]...)
		return strings.Join(out, "\n")
	}
	prefix := content
	if prefix != "" && !strings.HasSuffix(prefix, "\n") {
		prefix += "\n"
	}
	return prefix + replacement + "\n"
}

// RemoveMarkerBlock returns content with the opsx-managed block for
// key (BEGIN through END inclusive) deleted. Content without the block
// is returned unchanged; other keys' blocks are preserved.
func RemoveMarkerBlock(content, key string) string {
	lines := strings.Split(content, "\n")
	start, stop := markerRange(lines, key)
	if start < 0 {
		return content
	}
	out := make([]string, 0, len(lines))
	out = append(out, lines[:start]...)
	out = append(out, lines[stop+1:]...)
	return strings.Join(out, "\n")
}

// markerBlockBody returns the lines between the markers for key and
// whether a BEGIN line was found. A truncated block (no END line)
// yields its remaining lines so callers keep existing entries while
// ApplyMarkerBlock heals the missing END marker.
func markerBlockBody(content, key string) (string, bool) {
	lines := strings.Split(content, "\n")
	start, stop := markerRange(lines, key)
	if start < 0 {
		return "", false
	}
	// stop is the END line index for a closed block (exclusive bound),
	// or the last content line for a truncated one (inclusive bound).
	end := stop
	if strings.TrimSpace(lines[stop]) != markerEnd(key) {
		end = stop + 1
	}
	return strings.Join(lines[start+1:end], "\n"), true
}
