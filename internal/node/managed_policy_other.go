// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !unix && !windows

package node

import (
	"fmt"
	"io"
	"os"
)

const maxManagedPolicyBytes = 1 << 20

func defaultManagedPolicyPath() string {
	return "/etc/agentmesh/managed-policy.yaml"
}

func readManagedPolicyFile(path string) ([]byte, bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("inspecting managed policy %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("managed policy %s must be a regular non-symlink file", path)
	}
	f, err := os.Open(path) // #nosec G304 -- managed policy path supplied by OS/operator
	if err != nil {
		return nil, false, fmt.Errorf("opening managed policy %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxManagedPolicyBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("reading managed policy %s: %w", path, err)
	}
	if len(data) > maxManagedPolicyBytes {
		return nil, false, fmt.Errorf("managed policy %s exceeds %d bytes", path, maxManagedPolicyBytes)
	}
	return data, true, nil
}
