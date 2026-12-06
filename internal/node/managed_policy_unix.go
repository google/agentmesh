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

//go:build unix

package node

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxManagedPolicyBytes = 1 << 20

func defaultManagedPolicyPath() string {
	return "/etc/agentmesh/managed-policy.yaml"
}

// readManagedPolicyFile opens path without following symlinks and, when the
// file exists, verifies that both the file and its containing directory are
// root-owned, non-symlinks, and not group/world-writable. A missing file
// returns (nil, false, nil) without inspecting the directory, so container
// mounts such as Kubernetes ConfigMap volumes at /etc/agentmesh (mode 0777)
// without a managed-policy.yaml do not fail startup.
func readManagedPolicyFile(path string) ([]byte, bool, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return nil, false, nil
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, false, fmt.Errorf("managed policy %s must not be a symlink", path)
		}
		return nil, false, fmt.Errorf("opening managed policy %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, false, fmt.Errorf("inspecting managed policy directory %s: %w", dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, false, fmt.Errorf("managed policy directory %s must not be a symlink", dir)
	}
	if !dirInfo.IsDir() {
		return nil, false, fmt.Errorf("managed policy directory %s is not a directory", dir)
	}
	if dirInfo.Mode().Perm()&0o022 != 0 {
		return nil, false, fmt.Errorf("managed policy directory %s must not be group/world-writable (mode %04o)", dir, dirInfo.Mode().Perm())
	}
	if st, ok := dirInfo.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return nil, false, fmt.Errorf("managed policy directory %s must be owned by root (uid %d)", dir, st.Uid)
	}

	fi, err := f.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat managed policy %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("managed policy %s must be a regular file", path)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return nil, false, fmt.Errorf("managed policy %s must not be group/world-writable (mode %04o)", path, fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
		return nil, false, fmt.Errorf("managed policy %s must be owned by root (uid %d)", path, st.Uid)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxManagedPolicyBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("reading managed policy %s: %w", path, err)
	}
	if len(data) > maxManagedPolicyBytes {
		return nil, false, fmt.Errorf("managed policy %s exceeds %d bytes", path, maxManagedPolicyBytes)
	}
	return data, true, nil
}
