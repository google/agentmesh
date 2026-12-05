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

package acp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrWorkspaceDenied indicates a requested working directory is outside the
// supervisor's allowed workspace roots or escapes via symlinks.
var ErrWorkspaceDenied = errors.New("workspace directory denied")

const defaultWorkspaceDiscoveryLimit = 64

// expandHome replaces a leading "~" or "~/" with homeDir.
func expandHome(raw, homeDir string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || homeDir == "" {
		return trimmed
	}
	if trimmed == "~" {
		return homeDir
	}
	if strings.HasPrefix(trimmed, "~/") {
		return filepath.Join(homeDir, trimmed[2:])
	}
	return trimmed
}

// CanonicalAllowedRoots expands and resolves existing allowed workspace roots
// so both validation and client discovery use canonical real paths.
func CanonicalAllowedRoots(homeDir string, allowedRoots []string) []string {
	out := make([]string, 0, len(allowedRoots))
	seen := make(map[string]bool, len(allowedRoots))
	for _, raw := range allowedRoots {
		expanded := expandHome(raw, homeDir)
		if expanded == "" {
			continue
		}
		abs, err := filepath.Abs(expanded)
		if err != nil {
			continue
		}
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		fi, err := os.Stat(realPath)
		if err != nil || !fi.IsDir() {
			continue
		}
		if !seen[realPath] {
			seen[realPath] = true
			out = append(out, realPath)
		}
	}
	return out
}

// ValidateWorkspaceCWD verifies that cwd is an absolute path, exists, is a
// directory, and resolves (after EvalSymlinks) inside at least one of
// allowedRoots. Deny by default: an empty allowedRoots list rejects every path.
// Returned errors intentionally omit resolved paths outside allowedRoots to
// avoid filesystem-existence / symlink-target oracles.
func ValidateWorkspaceCWD(cwd, homeDir string, allowedRoots []string) (string, error) {
	if len(allowedRoots) == 0 {
		return "", ErrWorkspaceDenied
	}
	roots := CanonicalAllowedRoots(homeDir, allowedRoots)
	return ValidateWorkspaceCWDWithPinnedRoots(cwd, homeDir, roots)
}

// ValidateWorkspaceCWDWithPinnedRoots validates cwd against canonical roots
// that were resolved and pinned at supervisor startup.
func ValidateWorkspaceCWDWithPinnedRoots(cwd, homeDir string, pinnedRoots []string) (string, error) {
	if len(pinnedRoots) == 0 {
		return "", ErrWorkspaceDenied
	}
	expandedCWD := expandHome(cwd, homeDir)
	if expandedCWD == "" || !filepath.IsAbs(expandedCWD) {
		return "", ErrWorkspaceDenied
	}
	cleanCWD := filepath.Clean(expandedCWD)
	realCWD, err := filepath.EvalSymlinks(cleanCWD)
	if err != nil {
		return "", ErrWorkspaceDenied
	}
	fi, err := os.Stat(realCWD)
	if err != nil || !fi.IsDir() {
		return "", ErrWorkspaceDenied
	}
	for _, root := range pinnedRoots {
		if isWithinRoot(realCWD, root) {
			return realCWD, nil
		}
	}
	return "", ErrWorkspaceDenied
}

// DiscoverWorkspaces enumerates bounded, symlink-safe workspace folders under
// pinnedRoots so mobile clients can tap a repository folder instead of typing
// an absolute Linux path by hand.
func DiscoverWorkspaces(pinnedRoots []string, limit int) []string {
	if limit <= 0 {
		limit = defaultWorkspaceDiscoveryLimit
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(pinnedRoots))

	add := func(p string) bool {
		if seen[p] {
			return true
		}
		if len(out) >= limit {
			return false
		}
		seen[p] = true
		out = append(out, p)
		return true
	}

	for _, root := range pinnedRoots {
		// Always offer a root that is itself a git repository.
		if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
			if !add(root) {
				return out
			}
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		var subdirs []string
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, ".") {
				continue
			}
			full := filepath.Join(root, name)
			realChild, err := filepath.EvalSymlinks(full)
			if err != nil {
				continue
			}
			if !isWithinRoot(realChild, root) {
				continue
			}
			fi, err := os.Stat(realChild)
			if err != nil || !fi.IsDir() {
				continue
			}
			subdirs = append(subdirs, realChild)
		}
		sort.Strings(subdirs)
		for _, sd := range subdirs {
			if !add(sd) {
				return out
			}
		}
		// If a root had neither .git nor visible subdirectories, include the root itself.
		if len(subdirs) == 0 {
			if !add(root) {
				return out
			}
		}
	}
	return out
}

func isWithinRoot(candidate, root string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

// formatWorkspaceDeniedForLog returns an internal-only diagnostic reason for logs.
func formatWorkspaceDeniedForLog(cwd string) string {
	return fmt.Sprintf("requested cwd %q failed workspace root validation", cwd)
}
