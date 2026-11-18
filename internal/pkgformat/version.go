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

package pkgformat

import (
	"fmt"
	"strconv"
	"strings"
)

// CheckVersion reports whether version satisfies constraint. A constraint is
// a space-separated AND list of terms, each an operator (>=, >, <=, <, =)
// followed by a dotted numeric version, e.g. ">=15" (spec 03 section 9.1) or
// ">=1.2.0 <1.4.0" (spec 03 section 15). Versions are compared segment by
// segment, with missing trailing segments treated as zero (1.2 == 1.2.0).
// An empty constraint accepts any valid version. No third-party semver
// semantics (prereleases, build metadata) are supported.
func CheckVersion(constraint, version string) error {
	v, err := parseDottedVersion(version)
	if err != nil {
		return err
	}
	for _, term := range strings.Fields(constraint) {
		op, want, err := parseVersionTerm(term)
		if err != nil {
			return err
		}
		cmp := compareDottedVersions(v, want)
		var ok bool
		switch op {
		case ">=":
			ok = cmp >= 0
		case ">":
			ok = cmp > 0
		case "<=":
			ok = cmp <= 0
		case "<":
			ok = cmp < 0
		case "=":
			ok = cmp == 0
		}
		if !ok {
			return fmt.Errorf("pkgformat: version %s does not satisfy constraint %q", version, term)
		}
	}
	return nil
}

// parseVersionTerm splits one constraint term into its operator and version.
func parseVersionTerm(term string) (string, []int, error) {
	var op, rest string
	switch {
	case strings.HasPrefix(term, ">="):
		op, rest = ">=", term[2:]
	case strings.HasPrefix(term, "<="):
		op, rest = "<=", term[2:]
	case strings.HasPrefix(term, ">"):
		op, rest = ">", term[1:]
	case strings.HasPrefix(term, "<"):
		op, rest = "<", term[1:]
	case strings.HasPrefix(term, "="):
		op, rest = "=", term[1:]
	default:
		return "", nil, fmt.Errorf("pkgformat: constraint term %q: must start with >=, >, <=, < or =", term)
	}
	v, err := parseDottedVersion(rest)
	if err != nil {
		return "", nil, fmt.Errorf("pkgformat: constraint term %q: %w", term, err)
	}
	return op, v, nil
}

// parseDottedVersion parses a dotted numeric version such as "16.4" into its
// segments. Every segment must be a non-empty run of decimal digits.
func parseDottedVersion(s string) ([]int, error) {
	if s == "" {
		return nil, fmt.Errorf("pkgformat: invalid version %q: empty", s)
	}
	parts := strings.Split(s, ".")
	segs := make([]int, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, fmt.Errorf("pkgformat: invalid version %q: empty segment", s)
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return nil, fmt.Errorf("pkgformat: invalid version %q: segments must be decimal digits", s)
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("pkgformat: invalid version %q: segment %q out of range", s, part)
		}
		segs[i] = n
	}
	return segs, nil
}

// compareDottedVersions compares two parsed versions segment by segment,
// treating missing trailing segments as zero. It returns -1, 0 or 1.
func compareDottedVersions(a, b []int) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var av, bv int
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			if av < bv {
				return -1
			}
			return 1
		}
	}
	return 0
}
