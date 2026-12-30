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
	"errors"
	"regexp"

	"github.com/suaniao-tech/opsx/internal/apparchive"
)

var appTargetName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// AppRestoreTarget derives the isolated destination solely from the archive
// scope and the approved short name. A bind restore has no volume.
func AppRestoreTarget(scope, target string) (dir, volume string, err error) {
	if !appTargetName.MatchString(target) || (scope != apparchive.ScopeBind && scope != apparchive.ScopeVolume) {
		return "", "", errors.New("Nginx 恢复范围或副本短名无效")
	}
	if scope == apparchive.ScopeVolume {
		volume = "opsx-app-restore-" + target
	}
	return "/var/lib/opsx-app-restores/" + target, volume, nil
}
