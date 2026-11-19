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

package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/sitesecret"
	"github.com/suaniao-tech/opsx/internal/store"
)

// secretMask replaces every secret plaintext in previews and API output
// (spec 03 section 5 write-only params, spec 04 section 8 日志打码).
const secretMask = "******"

// maskSecretStrings replaces every non-empty secret plaintext in s with
// secretMask, in list order. An empty list returns s unchanged.
func maskSecretStrings(s string, secrets []string) string {
	for _, v := range secrets {
		if v == "" {
			continue
		}
		s = strings.ReplaceAll(s, v, secretMask)
	}
	return s
}

// maskAny recursively masks every string leaf of a decoded JSON value.
func maskAny(v any, secrets []string) any {
	switch t := v.(type) {
	case string:
		return maskSecretStrings(t, secrets)
	case map[string]any:
		for k, val := range t {
			t[k] = maskAny(val, secrets)
		}
		return t
	case []any:
		for i, val := range t {
			t[i] = maskAny(val, secrets)
		}
		return t
	default:
		return v
	}
}

// maskStepArgs masks secret plaintexts out of a step's JSON args (the
// file.write content field and any other string value), keeping the result
// valid JSON. With no secrets the args pass through verbatim; an unparseable
// or unmarshalable blob is returned unchanged.
func maskStepArgs(args json.RawMessage, secrets []string) json.RawMessage {
	if len(secrets) == 0 || len(args) == 0 {
		return args
	}
	var v any
	if err := json.Unmarshal(args, &v); err != nil {
		return args
	}
	blob, err := json.Marshal(maskAny(v, secrets))
	if err != nil {
		return args
	}
	return blob
}

// MaskKnownSecrets replaces known secret plaintexts inside content with
// secretMask. The plaintexts are user values, generated and site secrets,
// and external secretRef outputs (spec 03 section 5). An empty content is
// returned as-is. When the secret list cannot be built the content is
// withheld: the returned string is empty and err is non-nil.
func (s *Service) MaskKnownSecrets(ctx context.Context, depID, content string) (string, error) {
	if content == "" {
		return content, nil
	}
	secrets, err := s.knownSecretPlaintexts(ctx, depID)
	if err != nil {
		return "", err
	}
	return maskSecretStrings(content, secrets), nil
}

// knownSecretPlaintexts collects every secret plaintext this deployment
// can put into a rendered file, without creating or rotating secrets.
func (s *Service) knownSecretPlaintexts(ctx context.Context, depID string) ([]string, error) {
	rec, err := s.store.GetDeployment(ctx, depID)
	if err != nil {
		return nil, err
	}
	prec, err := s.store.GetPackage(ctx, rec.PackageID)
	if err != nil {
		return nil, err
	}
	pkg, err := pkgformat.ParsePackage(prec.Manifest)
	if err != nil {
		return nil, err
	}
	specs, err := pkgformat.ParseParamSpecs(pkg.Params)
	if err != nil {
		return nil, err
	}
	var values map[string]any
	if strings.TrimSpace(rec.Values) != "" {
		if err := json.Unmarshal([]byte(rec.Values), &values); err != nil {
			return nil, fmt.Errorf("deployment %s: decode values: %w", rec.Name, err)
		}
	}
	var secrets []string
	for _, name := range sortedMapKeys(specs) {
		spec := specs[name]
		if !spec.Secret {
			continue
		}
		if raw, ok := values[name]; ok {
			collectSecretStrings(raw, &secrets)
		}
		if spec.Generate == "" && spec.Scope != "site" {
			continue
		}
		if s.secrets == nil {
			return nil, fmt.Errorf("deployment %s: secret param %q is generated or site-scoped but the sitesecret service is not configured", rec.Name, name)
		}
		scope := sitesecret.Scope{DeploymentID: rec.ID, Param: name}
		if spec.Scope == "site" {
			scope = sitesecret.Scope{SiteKey: spec.SiteKey}
		}
		value, err := s.secrets.Get(ctx, scope)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		collectSecretStrings(value, &secrets)
	}
	extSecrets, err := s.externalSecretPlaintexts(ctx, rec, pkg)
	if err != nil {
		return nil, err
	}
	return dedupStrings(append(secrets, extSecrets...)), nil
}

// externalSecretPlaintexts returns decrypted secretRef outputs of external
// services this deployment binds. A binding that is not an external service
// is skipped: resolving a deployment dependency renders through
// providerContext, which can create secrets, and a read of a drift diff
// must not do that.
func (s *Service) externalSecretPlaintexts(ctx context.Context, rec store.DeploymentRecord, pkg *pkgformat.Package) ([]string, error) {
	if len(pkg.Requires) == 0 {
		return nil, nil
	}
	if s.ext == nil {
		return nil, fmt.Errorf("deployment %s: requires are set but the external service is not configured", rec.Name)
	}
	bind, err := parseBind(rec.Bind)
	if err != nil {
		return nil, fmt.Errorf("deployment %s: %w", rec.Name, err)
	}
	var secrets []string
	for _, name := range sortedMapKeys(pkg.Requires) {
		target := strings.TrimSpace(bind[name])
		if target == "" {
			continue
		}
		es, err := s.ext.Get(ctx, target)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		outputs, err := s.ext.Outputs(ctx, target)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, externalSecretStrings(es.Outputs, outputs)...)
	}
	return secrets, nil
}

// MaskSecrets returns a copy of rec with every secret parameter value in
// Values replaced by secretMask. Secret params are write-only (spec 03
// section 5): the API never echoes their plaintext. Non-secret values pass
// through unchanged. When the package's secret params cannot be determined
// (missing/corrupt package) every value is masked — fail closed rather than
// risk leaking a secret.
func (s *Service) MaskSecrets(ctx context.Context, rec store.DeploymentRecord) store.DeploymentRecord {
	rec.Values = s.maskedValuesJSON(ctx, rec)
	return rec
}

// maskedValuesJSON masks the secret keys of rec.Values, returning the
// original string when there is nothing to mask.
func (s *Service) maskedValuesJSON(ctx context.Context, rec store.DeploymentRecord) string {
	trimmed := strings.TrimSpace(rec.Values)
	if trimmed == "" {
		return rec.Values
	}
	var values map[string]any
	if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
		return rec.Values // not a JSON object; the view falls back to {}
	}
	if len(values) == 0 {
		return rec.Values
	}
	secretKeys, err := s.secretParamNames(ctx, rec.PackageID)
	maskAll := err != nil
	if maskAll {
		s.log.Warn("deployment: secret params unavailable, masking all values",
			"deployment", rec.Name, "package_id", rec.PackageID, "err", err)
	}
	changed := false
	for k := range values {
		if maskAll || secretKeys[k] {
			values[k] = secretMask
			changed = true
		}
	}
	if !changed {
		return rec.Values
	}
	blob, err := json.Marshal(values)
	if err != nil {
		return rec.Values
	}
	return string(blob)
}

// secretParamNames loads the package of a deployment and returns the names
// of its secret parameters.
func (s *Service) secretParamNames(ctx context.Context, packageID string) (map[string]bool, error) {
	prec, err := s.store.GetPackage(ctx, packageID)
	if err != nil {
		return nil, err
	}
	pkg, err := pkgformat.ParsePackage(prec.Manifest)
	if err != nil {
		return nil, err
	}
	specs, err := pkgformat.ParseParamSpecs(pkg.Params)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool)
	for name, spec := range specs {
		if spec.Secret {
			out[name] = true
		}
	}
	return out, nil
}
