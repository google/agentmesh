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

//go:build windows

package node

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	maxManagedPolicyBytes = 1 << 20

	// FILE_DELETE_CHILD (WinNT.h): permits deleting child files/directories
	// even if DELETE is absent on the child object itself.
	windowsFileDeleteChild = 0x00000040

	// Any write, append, child-delete, attribute/ACL modification, or delete permission bit.
	windowsWriteAccessMask = windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA |
		windowsFileDeleteChild |
		windows.FILE_WRITE_ATTRIBUTES |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.DELETE |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL
)

var (
	trustedAdminSIDsOnce sync.Once
	trustedAdminSIDs     []*windows.SID
)

func initTrustedAdminSIDs() {
	trustedAdminSIDsOnce.Do(func() {
		for _, wellKnown := range []windows.WELL_KNOWN_SID_TYPE{
			windows.WinBuiltinAdministratorsSid,
			windows.WinLocalSystemSid,
		} {
			if sid, err := windows.CreateWellKnownSid(wellKnown); err == nil {
				trustedAdminSIDs = append(trustedAdminSIDs, sid)
			}
		}
		// NT SERVICE\TrustedInstaller (Windows component servicing owner).
		if ti, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"); err == nil {
			trustedAdminSIDs = append(trustedAdminSIDs, ti)
		}
	})
}

func isTrustedWindowsAdminSID(sid *windows.SID) bool {
	if sid == nil {
		return false
	}
	initTrustedAdminSIDs()
	for _, allowed := range trustedAdminSIDs {
		if windows.EqualSid(sid, allowed) {
			return true
		}
	}
	return false
}

func defaultManagedPolicyPath() string {
	// Resolve ProgramData via the Windows Known Folder API rather than
	// os.Getenv("ProgramData") so an unprivileged user cannot redirect or
	// disable MDM managed policy by overriding the environment variable.
	pd, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	pd = strings.TrimSpace(pd)
	if err != nil || pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "agentmesh", "managed-policy.yaml")
}

// readManagedPolicyFile opens path without following reparse points (symlinks
// or junctions), verifies that both the file and its containing directory are
// owned by Administrators/SYSTEM and have no non-admin write ACEs in their
// DACLs, and reads at most maxManagedPolicyBytes (1 MiB). A missing file
// returns (nil, false, nil).
func readManagedPolicyFile(path string) ([]byte, bool, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, fmt.Errorf("invalid managed policy path %s: %w", path, err)
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("opening managed policy %s: %w", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	defer func() { _ = f.Close() }()

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, false, fmt.Errorf("inspecting managed policy %s: %w", path, err)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, false, fmt.Errorf("managed policy %s must not be a symlink or reparse point", path)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return nil, false, fmt.Errorf("managed policy %s must be a regular file", path)
	}

	if err := verifyWindowsManagedPolicyDir(filepath.Dir(path)); err != nil {
		return nil, false, err
	}
	if err := verifyWindowsHandleSecurity(h, "managed policy "+path); err != nil {
		return nil, false, err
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

func verifyWindowsManagedPolicyDir(dir string) error {
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return fmt.Errorf("invalid managed policy directory %s: %w", dir, err)
	}
	dirH, err := windows.CreateFile(
		dirPtr,
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("inspecting managed policy directory %s: %w", dir, err)
	}
	defer func() { _ = windows.CloseHandle(dirH) }()

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dirH, &fi); err != nil {
		return fmt.Errorf("inspecting managed policy directory %s: %w", dir, err)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("managed policy directory %s must not be a symlink or junction", dir)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("managed policy directory %s is not a directory", dir)
	}
	return verifyWindowsHandleSecurity(dirH, "managed policy directory "+dir)
}

func verifyWindowsHandleSecurity(h windows.Handle, label string) error {
	// windows.GetSecurityInfo frees the Win32 heap descriptor internally via
	// defer LocalFree and returns a Go-heap copy (*windows.SECURITY_DESCRIPTOR).
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("reading security descriptor for %s: %w", label, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("reading owner SID for %s: %w", label, err)
	}
	if !isTrustedWindowsAdminSID(owner) {
		return fmt.Errorf("%s must be owned by Administrators or SYSTEM (got %s)", label, owner.String())
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("reading DACL for %s: %w", label, err)
	}
	if dacl == nil {
		return fmt.Errorf("%s has a NULL DACL (world-writable)", label)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("reading ACE %d for %s: %w", i, label, err)
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Mask&windowsWriteAccessMask == 0 {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !isTrustedWindowsAdminSID(aceSID) {
			return fmt.Errorf("%s grants write access to non-administrator principal %s", label, aceSID.String())
		}
	}
	return nil
}
