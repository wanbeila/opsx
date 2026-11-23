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

package env

import (
	"context"
	"fmt"
	"strings"

	"github.com/suaniao-tech/opsx/internal/store"
)

// CheckPromotion reports whether product version may be installed or
// upgraded into envName. An empty PromoteFrom does not check. Otherwise
// the source environment must already have a successful install record
// for the same product and version.
func CheckPromotion(ctx context.Context, st *store.Store, envName, product, version string) error {
	envName = strings.TrimSpace(envName)
	if envName == "" {
		envName = "default"
	}
	e, err := st.GetEnvironment(ctx, envName)
	if err != nil {
		return err
	}
	source := strings.TrimSpace(e.PromoteFrom)
	if source == "" {
		return nil
	}
	ok, err := st.HasEnvironmentRelease(ctx, source, product, version)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("版本尚未在 %s 成功部署", source)
	}
	return nil
}
