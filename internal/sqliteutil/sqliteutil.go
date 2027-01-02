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

// Package sqliteutil provides shared SQLite file URI formatting (RFC 8089,
// including Windows drive paths and special characters) and 0600 file/sidecar
// permission hardening across Agent Mesh's SQLite stores.
package sqliteutil

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// FileDSN formats a local filesystem path as an RFC 8089 SQLite file: URI with
// rawQuery attached.
func FileDSN(dbPath, rawQuery string) string {
	return FormatFileURI(filepath.ToSlash(dbPath), rawQuery)
}

// FormatFileURI formats a forward-slash filesystem path as an RFC 8089 /
// SQLite file: URI so Windows drive paths ("C:/...") and relative paths are not
// misinterpreted by SQLite as a URI authority.
func FormatFileURI(slashPath, rawQuery string) string {
	u := &url.URL{
		Scheme:   "file",
		RawQuery: rawQuery,
	}
	switch {
	case isWindowsDrivePath(slashPath):
		u.Path = "/" + slashPath
	case strings.HasPrefix(slashPath, "/"):
		u.Path = slashPath
	default:
		u.OmitHost = true
		u.Path = slashPath
	}
	return u.String()
}

func isWindowsDrivePath(slashPath string) bool {
	return len(slashPath) >= 2 &&
		((slashPath[0] >= 'a' && slashPath[0] <= 'z') || (slashPath[0] >= 'A' && slashPath[0] <= 'Z')) &&
		slashPath[1] == ':'
}

// FilePathFromDSN extracts the local filesystem path from a SQLite DSN or
// file: URI, returning "" for in-memory databases.
func FilePathFromDSN(dsn string) string {
	if dsn == "" || strings.Contains(dsn, ":memory:") {
		return ""
	}
	if strings.HasPrefix(dsn, "file:") {
		if u, err := url.Parse(dsn); err == nil {
			if strings.EqualFold(u.Query().Get("mode"), "memory") {
				return ""
			}
			p := u.Path
			if p == "" && u.Opaque != "" {
				if unescaped, uErr := url.PathUnescape(u.Opaque); uErr == nil {
					p = unescaped
				} else {
					p = u.Opaque
				}
			}
			if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
				p = "//" + u.Host + p
			}
			// Strip leading slash from RFC 8089 Windows drive URIs ("/C:/...").
			if len(p) >= 3 && p[0] == '/' && isWindowsDrivePath(p[1:]) {
				p = p[1:]
			}
			if p == "" || strings.Contains(p, ":memory:") {
				return ""
			}
			return filepath.FromSlash(p)
		}
		dsn = strings.TrimPrefix(dsn, "file:")
	}
	if i := strings.IndexByte(dsn, '?'); i >= 0 {
		dsn = dsn[:i]
	}
	if dsn == "" || strings.Contains(dsn, ":memory:") {
		return ""
	}
	return dsn
}

// EnsureRestrictedFile pre-creates dbPath (if absent) with mode 0600 and
// enforces 0600 permissions so SQLite derives restrictive permissions for its
// -wal and -shm sidecars from the first byte.
func EnsureRestrictedFile(dbPath string) error {
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- data dir chosen by operator
	if err != nil {
		return fmt.Errorf("create sqlite database file %s: %w", dbPath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close sqlite database file %s: %w", dbPath, err)
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		return fmt.Errorf("restrict permissions on %s: %w", dbPath, err)
	}
	return nil
}

// TightenSidecarPerms enforces 0600 permissions on any existing SQLite -wal
// and -shm sidecar files alongside dbPath.
func TightenSidecarPerms(dbPath string) error {
	var errs []error
	for _, suffix := range []string{"-wal", "-shm"} {
		p := dbPath + suffix
		if err := os.Chmod(p, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("restrict permissions on %s: %w", p, err))
		}
	}
	return errors.Join(errs...)
}
