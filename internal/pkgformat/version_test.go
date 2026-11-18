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
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckVersion(t *testing.T) {
	for _, tc := range []struct {
		constraint string
		version    string
		wantOK     bool
	}{
		// spec 03 section 9.1: requires.db.version ">=15".
		{">=15", "16.4", true},
		{">=15", "15", true},
		{">=15", "15.0", true},
		{">=15", "14", false},
		{">=15", "14.9", false},
		// spec 03 section 15: upgrade.from ">=1.2.0 <1.4.0" boundaries.
		{">=1.2.0 <1.4.0", "1.2.0", true},
		{">=1.2.0 <1.4.0", "1.3.9", true},
		{">=1.2.0 <1.4.0", "1.3", true},
		{">=1.2.0 <1.4.0", "1.4.0", false},
		{">=1.2.0 <1.4.0", "1.1.9", false},
		{">=1.2.0 <1.4.0", "1.4", false},
		// Empty constraint accepts any valid version.
		{"", "1.2.3", true},
		{"   ", "0.1", true},
		// Strict and inclusive operators, zero-padding of shorter versions.
		{">1.2", "1.2.0", false},
		{">1.2", "1.2.1", true},
		{"<=2", "2.0.0", true},
		{"<=2", "2.0.1", false},
		{"<2", "1.9.9", true},
		{"<2", "2", false},
		{"=1.2.3", "1.2.3", true},
		{"=1.2.3", "1.2.4", false},
		{"=1.2", "1.2.0", true},
		{">=1.2.0 <1.4.0 =1.3.9", "1.3.9", true},
		{">=1.2.0 <1.4.0 =1.3.9", "1.3.8", false},
	} {
		t.Run(tc.constraint+"_"+tc.version, func(t *testing.T) {
			err := CheckVersion(tc.constraint, tc.version)
			if tc.wantOK {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestCheckVersionRejectsInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name       string
		constraint string
		version    string
	}{
		{"non numeric constraint", ">=abc", "1.0"},
		{"missing operator", "1.2.0", "1.2.0"},
		{"empty operand", ">=", "1.0"},
		{"unknown operator", ">>1", "1.0"},
		{"double equals", "==1", "1.0"},
		{"space inside term", ">= 1.2", "1.2"},
		{"empty version", ">=1", ""},
		{"empty segment", ">=1", "1..2"},
		{"trailing dot", ">=1", "1.2."},
		{"non numeric version", ">=1", "1.2.x"},
		{"negative version", ">=1", "-1"},
		{"prerelease suffix", ">=1", "1.2.3-beta"},
		{"v prefix", ">=1", "v1.2.3"},
		{"invalid version with empty constraint", "", "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, CheckVersion(tc.constraint, tc.version))
		})
	}
}
