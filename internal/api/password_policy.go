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

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/suaniao-tech/opsx/internal/store"
)

// settingPasswordPolicy is the settings-table key for the password rule
// applied when an account password is chosen.
const settingPasswordPolicy = "password_policy"

// defaultPasswordPolicyJSON is the rule shipped before an administrator
// saves a different one: 12 characters with each character class.
const defaultPasswordPolicyJSON = `{"min_length":12,"upper":true,"lower":true,"digit":true,"special":true}`

// passwordPolicy is the stored password rule. MinLength is inclusive.
// A class flag requires that class; turning every flag off leaves only
// the length check.
type passwordPolicy struct {
	MinLength int  `json:"min_length"`
	Upper     bool `json:"upper"`
	Lower     bool `json:"lower"`
	Digit     bool `json:"digit"`
	Special   bool `json:"special"`
}

func defaultPasswordPolicy() passwordPolicy {
	return passwordPolicy{MinLength: 12, Upper: true, Lower: true, Digit: true, Special: true}
}

// parsePasswordPolicy checks a settings value. Length stays between 8 and
// 128 so a saved rule cannot become a single character.
func parsePasswordPolicy(raw string) (passwordPolicy, error) {
	var p passwordPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return passwordPolicy{}, errors.New("密码复杂度必须是 JSON 对象")
	}
	if p.MinLength < 8 || p.MinLength > 128 {
		return passwordPolicy{}, errors.New("密码最少长度需在 8 到 128 之间")
	}
	return p, nil
}

func loadPasswordPolicy(ctx context.Context, st *store.Store) passwordPolicy {
	raw, err := st.GetSetting(ctx, settingPasswordPolicy)
	if err != nil || strings.TrimSpace(raw) == "" {
		return defaultPasswordPolicy()
	}
	p, err := parsePasswordPolicy(raw)
	if err != nil {
		return defaultPasswordPolicy()
	}
	return p
}

// validateAdminPassword checks password against the saved rule. A missing
// setting uses the default 12-character rule.
func validateAdminPassword(ctx context.Context, st *store.Store, password string) error {
	return loadPasswordPolicy(ctx, st).check(password)
}

func (p passwordPolicy) check(password string) error {
	msg := p.describe()
	if len([]rune(password)) < p.MinLength {
		return errors.New(msg)
	}
	var upper, lower, digit, special bool
	for _, c := range password {
		switch {
		case unicode.IsUpper(c):
			upper = true
		case unicode.IsLower(c):
			lower = true
		case unicode.IsDigit(c):
			digit = true
		default:
			special = true
		}
	}
	if (p.Upper && !upper) || (p.Lower && !lower) || (p.Digit && !digit) || (p.Special && !special) {
		return errors.New(msg)
	}
	return nil
}

// describe is the rejection text. The default rule keeps the original
// sentence so existing clients see the same words.
func (p passwordPolicy) describe() string {
	var need []string
	switch {
	case p.Upper && p.Lower:
		need = append(need, "大小写字母")
	case p.Upper:
		need = append(need, "大写字母")
	case p.Lower:
		need = append(need, "小写字母")
	}
	if p.Digit {
		need = append(need, "数字")
	}
	if p.Special {
		need = append(need, "特殊字符")
	}
	if len(need) == 0 {
		return fmt.Sprintf("密码至少 %d 位", p.MinLength)
	}
	return fmt.Sprintf("密码至少 %d 位，且需包含%s", p.MinLength, strings.Join(need, "、"))
}
