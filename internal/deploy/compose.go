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

package deploy

import (
	"fmt"
	"path"
	"strings"

	agentv1 "github.com/suaniao-tech/opsx/gen/opsx/agent/v1"
	"github.com/suaniao-tech/opsx/internal/pkgformat"
	"github.com/suaniao-tech/opsx/internal/render"
	"go.yaml.in/yaml/v3"
)

// composeFileNames are the recognized compose file base names; exactly
// one file of the runtime must use one of them (spec 03 section 7.2
// convention: docker-compose.yml).
var composeFileNames = map[string]bool{
	"docker-compose.yml":  true,
	"docker-compose.yaml": true,
	"compose.yml":         true,
	"compose.yaml":        true,
}

// BuildComposeSteps builds the task step sequence deploying pkg's
// compose runtime on a node of opts.Arch (spec 03 section 7.2):
//
//  1. artifact.fetch + docker.load per image (lock matched by rendered
//     artifact name, falling back to the raw template key); image tars
//     land in Release/images/<basename> and are imported with docker
//     load — deployments never docker pull
//  2. file.write per rendered file (shared/ prefix → Shared dir); the
//     compose file gets resources.memory.limit/cpu.limit injected into
//     every service's deploy.resources.limits (spec 03 section 7.3)
//  3. release.switch — current → Release, before compose.up so the
//     Current-referencing compose file path resolves (first install too)
//  4. compose.up — project = instance name, file = Current/<compose dest>
//  5. health.wait from pkg.Health["readiness"], skipped when absent
//
// templates holds the package's template contents keyed by package-
// relative path; every template is rendered exactly once and its output
// is used verbatim (same rule as BuildSystemdSteps). The returned
// RenderedFile slice mirrors the file.write steps for preview.
func BuildComposeSteps(pkg *pkgformat.Package, lock *pkgformat.Lock, templates map[string]string, opts BuildOptions) ([]*agentv1.Step, []RenderedFile, error) {
	if pkg == nil {
		return nil, nil, fmt.Errorf("deploy: nil package")
	}
	node, ok := pkg.Runtimes["compose"]
	if !ok {
		return nil, nil, fmt.Errorf("deploy: package %s has no compose runtime", pkg.ID())
	}
	rt, err := pkgformat.ParseCompose(node)
	if err != nil {
		return nil, nil, fmt.Errorf("deploy: parse runtimes.compose: %w", err)
	}
	var res resourcesSpec
	if pkg.Resources.Kind != 0 {
		if err := pkg.Resources.Decode(&res); err != nil {
			return nil, nil, fmt.Errorf("deploy: parse resources: %w", err)
		}
	}

	// The compose file is the one compose.up references through Current;
	// it must live in the release directory (not shared/).
	composeDest := ""
	for _, f := range rt.Files {
		if !composeFileNames[path.Base(f.Dest)] {
			continue
		}
		if composeDest != "" {
			return nil, nil, fmt.Errorf("deploy: compose runtime declares more than one compose file (%q and %q)", composeDest, f.Dest)
		}
		if strings.HasPrefix(f.Dest, "shared/") {
			return nil, nil, fmt.Errorf("deploy: compose file %q must not live in the shared directory", f.Dest)
		}
		composeDest = f.Dest
	}
	if composeDest == "" {
		return nil, nil, fmt.Errorf("deploy: compose runtime declares no compose file (docker-compose.yml)")
	}

	layout := NewLayout(pkg, opts.Instance)
	ctx := buildContext(pkg, layout, opts)

	rendered, err := renderTemplates(templates, ctx)
	if err != nil {
		return nil, nil, err
	}
	sb := &stepSet{}

	// 1. Images: prefer offline artifact.fetch + docker.load when the image
	// tarball is present in lock; otherwise, when AllowOnlinePull is enabled,
	// emit docker.pull with longest-prefix-matched registry credentials.
	var entries map[string]pkgformat.LockEntry
	if lock != nil {
		entries = lock.Artifacts
	}
	for i, img := range rt.Images {
		ref, err := render.Render(img.Ref, ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("deploy: images[%d].ref: %w", i, err)
		}
		var artifact string
		if strings.TrimSpace(img.Artifact) != "" {
			artifact, err = render.Render(img.Artifact, ctx)
			if err != nil {
				return nil, nil, fmt.Errorf("deploy: images[%d].artifact: %w", i, err)
			}
		}
		var (
			entry pkgformat.LockEntry
			ok    bool
		)
		if artifact != "" {
			entry, ok = entries[artifact]
			if !ok {
				entry, ok = entries[img.Artifact] // lock may key the raw template string
			}
		}
		if ok && artifact != "" {
			dest := path.Join(layout.Release, "images", path.Base(artifact))
			if err := sb.add("artifact.fetch:"+artifact, "artifact.fetch", map[string]any{
				"sha256": entry.SHA256, "size": entry.Size, "dest": dest,
			}); err != nil {
				return nil, nil, err
			}
			if err := sb.add("docker.load:"+artifact, "docker.load", map[string]any{
				"path": dest,
			}); err != nil {
				return nil, nil, err
			}
			continue
		}
		if opts.AllowOnlinePull && strings.TrimSpace(ref) != "" {
			pullArgs := map[string]any{"image": strings.TrimSpace(ref)}
			if cred, matched := matchRegistryCredential(ref, opts.Registries); matched {
				pullArgs["registry_server"] = cred.Server
				if cred.Username != "" {
					pullArgs["username"] = cred.Username
					pullArgs["password"] = cred.Password
				}
			}
			if err := sb.add("docker.pull:"+strings.TrimSpace(ref), "docker.pull", pullArgs); err != nil {
				return nil, nil, err
			}
			continue
		}
		return nil, nil, fmt.Errorf("deploy: artifact %q not found in lock", artifact)
	}

	// 2. Rendered files; the compose file carries the resource limits.
	for i, f := range rt.Files {
		content, ok := rendered[f.Template]
		if !ok {
			return nil, nil, fmt.Errorf("deploy: files[%d]: template %q not provided", i, f.Template)
		}
		mode := "0644"
		if f.Dest == composeDest {
			mode = "0600"
			content, err = injectComposeLimits(content, res)
			if err != nil {
				return nil, nil, err
			}
		}
		if err := sb.writeFile("file.write:"+f.Dest, resolveDest(layout, f.Dest), content, mode); err != nil {
			return nil, nil, err
		}
	}

	// 3. Point current at this release before compose.up reads through it.
	if err := sb.add("release.switch", "release.switch", map[string]any{
		"release": layout.Release, "current": layout.Current,
	}); err != nil {
		return nil, nil, err
	}

	// 4. Bring the project up; the project name is the instance name.
	if err := sb.add("compose.up", "compose.up", map[string]any{
		"project": layout.Instance, "file": path.Join(layout.Current, composeDest),
	}); err != nil {
		return nil, nil, err
	}

	// 5. Readiness probe, when declared.
	if rn, ok := pkg.Health["readiness"]; ok {
		args, err := readinessArgs(&rn, ctx)
		if err != nil {
			return nil, nil, err
		}
		if err := sb.add("health.wait", "health.wait", args); err != nil {
			return nil, nil, err
		}
	}
	return sb.steps, sb.files, nil
}

// injectComposeLimits parses the rendered compose YAML and sets
// deploy.resources.limits.memory/cpus on every service from the package
// resources declaration (spec 03 section 7.3), then serializes it back.
// Without limits the content passes through verbatim; existing sibling
// keys (e.g. reservations) are preserved.
func injectComposeLimits(content string, res resourcesSpec) (string, error) {
	if res.Memory.Limit == "" && res.CPU.Limit == "" {
		return content, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", fmt.Errorf("deploy: parse compose file for resource limits: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", fmt.Errorf("deploy: compose file must be a YAML mapping")
	}
	root := doc.Content[0]
	services := composeMappingValue(root, "services")
	if services == nil || services.Kind != yaml.MappingNode || len(services.Content) == 0 {
		return "", fmt.Errorf("deploy: compose file declares no services")
	}
	for i := 1; i < len(services.Content); i += 2 {
		svc := services.Content[i]
		if svc.Kind != yaml.MappingNode {
			return "", fmt.Errorf("deploy: compose service %q must be a mapping", services.Content[i-1].Value)
		}
		if res.Memory.Limit != "" {
			setComposeValue(svc, []string{"deploy", "resources", "limits", "memory"}, res.Memory.Limit)
		}
		if res.CPU.Limit != "" {
			setComposeValue(svc, []string{"deploy", "resources", "limits", "cpus"}, res.CPU.Limit)
		}
	}
	out, err := yaml.Marshal(root)
	if err != nil {
		return "", fmt.Errorf("deploy: serialize compose file: %w", err)
	}
	return string(out), nil
}

// matchRegistryCredential picks the credential whose normalized Prefix (or
// Server when Prefix is empty) is the longest boundary-aligned prefix of ref.
func matchRegistryCredential(ref string, creds []RegistryCredential) (RegistryCredential, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || len(creds) == 0 {
		return RegistryCredential{}, false
	}
	var (
		best    RegistryCredential
		bestLen int
		found   bool
	)
	for _, c := range creds {
		p := normalizeRegistryMatch(c.Prefix)
		if p == "" {
			p = normalizeRegistryMatch(c.Server)
		}
		if p == "" {
			continue
		}
		if ref == p || strings.HasPrefix(ref, p+"/") {
			if len(p) > bestLen {
				best = c
				bestLen = len(p)
				found = true
			}
		}
	}
	return best, found
}

func normalizeRegistryMatch(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	return strings.TrimRight(s, "/")
}

// composeMappingValue returns the value node for key in a mapping node,
// or nil when absent.
func composeMappingValue(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// setComposeValue sets a string scalar at the nested mapping path keys,
// creating intermediate mappings as needed and replacing non-mapping
// nodes along the way.
func setComposeValue(n *yaml.Node, keys []string, value string) {
	for i, key := range keys {
		child := composeMappingValue(n, key)
		if i == len(keys)-1 {
			if child == nil {
				n.Content = append(n.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
			} else {
				*child = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
			}
			return
		}
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			n.Content = append(n.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
		} else if child.Kind != yaml.MappingNode {
			*child = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		}
		n = child
	}
}
