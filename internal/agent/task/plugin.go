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

import "errors"

// errRefuseDisk is the only result of LoadFromDisk. It does not wrap
// a path error: missing files and real files are refused the same way.
var errRefuseDisk = errors.New("不从磁盘加载代码")

// LoadFromDisk refuses to load task code from path. The path is not
// opened, whether or not a file is there. This process does not call
// plugin.Open and does not scan directories.
func LoadFromDisk(path string) error {
	_ = path
	return errRefuseDisk
}

// Names returns the names registered in this process. The caller may
// sort the result; map iteration order is not stable.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.modules))
	for name := range r.modules {
		names = append(names, name)
	}
	return names
}

// Must returns the module registered under name. A name that was not
// registered in this process returns an error containing 未知模块.
// Nothing is executed for that name.
func (r *Registry) Must(name string) (Module, error) {
	m, err := r.Get(name)
	if err != nil {
		return nil, errors.Join(errors.New("未知模块"), err)
	}
	return m, nil
}
