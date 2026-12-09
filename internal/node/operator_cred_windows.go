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
	"math"
	"net"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioAFUnixGetPeerPID is Winsock's SIO_AF_UNIX_GETPEERPID ioctl code from
// afunix.h: _WSAIOR(IOC_VENDOR, 256) = IOC_OUT(0x40000000) | IOC_VENDOR(0x18000000) | 256.
const sioAFUnixGetPeerPID = 0x58000100

var (
	windowsSelfSIDOnce sync.Once
	windowsSelfSID     *windows.SID
	windowsSystemSID   *windows.SID
	windowsSelfSIDErr  error
)

func initWindowsSIDs() {
	windowsSelfSIDOnce.Do(func() {
		tu, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			windowsSelfSIDErr = fmt.Errorf("GetCurrentProcessToken().GetTokenUser(): %w", err)
		} else if tu == nil || tu.User.Sid == nil {
			windowsSelfSIDErr = fmt.Errorf("GetCurrentProcessToken().GetTokenUser() returned nil SID")
		} else {
			copied, cErr := tu.User.Sid.Copy()
			if cErr != nil {
				windowsSelfSIDErr = fmt.Errorf("copying current user SID: %w", cErr)
			} else {
				windowsSelfSID = copied
			}
		}
		if sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid); err == nil {
			windowsSystemSID = sysSID
		}
	})
}

// queryWindowsAFUnixPeerPID invokes SIO_AF_UNIX_GETPEERPID on an accepted
// AF_UNIX socket handle. Windows builds/drivers vary between ULONG (4 bytes)
// and ULONG_PTR (8 bytes on 64-bit), so we try 4 bytes first and fall back to
// 8 bytes if the driver rejects the smaller output buffer.
func queryWindowsAFUnixPeerPID(fd uintptr) (uint32, error) {
	var pid32 uint32
	var br32 uint32
	err32 := windows.WSAIoctl(
		windows.Handle(fd),
		sioAFUnixGetPeerPID,
		nil,
		0,
		(*byte)(unsafe.Pointer(&pid32)),
		uint32(unsafe.Sizeof(pid32)),
		&br32,
		nil,
		0,
	)
	if err32 == nil && pid32 != 0 && (br32 == 0 || br32 == uint32(unsafe.Sizeof(pid32))) {
		return pid32, nil
	}

	var pid64 uint64
	var br64 uint32
	err64 := windows.WSAIoctl(
		windows.Handle(fd),
		sioAFUnixGetPeerPID,
		nil,
		0,
		(*byte)(unsafe.Pointer(&pid64)),
		uint32(unsafe.Sizeof(pid64)),
		&br64,
		nil,
		0,
	)
	if err64 == nil && pid64 != 0 && pid64 <= math.MaxUint32 && (br64 == 0 || br64 == 4 || br64 == 8) {
		return uint32(pid64), nil
	}
	return 0, fmt.Errorf("SIO_AF_UNIX_GETPEERPID failed (4B: pid=%d br=%d err=%v; 8B: pid=%d br=%d err=%v)",
		pid32, br32, err32, pid64, br64, err64)
}

// EnableChildSubreaper is a no-op on Windows (PR_SET_CHILD_SUBREAPER is Linux-only).
func EnableChildSubreaper() error { return nil }

// peerCredsFromConn extracts the Windows AF_UNIX peer PID via
// SIO_AF_UNIX_GETPEERPID and verifies that the peer process token belongs to
// the same Windows user SID as the current process (or LocalSystem). Fails
// closed if peer PID or SID verification fails.
func peerCredsFromConn(c net.Conn) (uid int, pid int, ok bool) {
	if _, isUnix := c.(*net.UnixConn); !isUnix {
		return 0, 0, false
	}
	peerPID, err := windowsPeerPIDFromConn(c)
	if err != nil {
		logger.Warnw("Windows operator socket peer PID lookup failed", "error", err.Error())
		return 0, 0, false
	}
	if err := verifySameWindowsUserAsCurrentProcess(peerPID); err != nil {
		logger.Warnw("Windows operator socket peer SID verification failed", "peer_pid", peerPID, "error", err.Error())
		return 0, 0, false
	}
	return -1, int(peerPID), true
}

func windowsPeerPIDFromConn(c net.Conn) (uint32, error) {
	uc, isUnix := c.(*net.UnixConn)
	if !isUnix {
		return 0, fmt.Errorf("expected *net.UnixConn, got %T", c)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("SyscallConn: %w", err)
	}
	var peerPID uint32
	var queryErr error
	if err := raw.Control(func(fd uintptr) {
		peerPID, queryErr = queryWindowsAFUnixPeerPID(fd)
	}); err != nil {
		return 0, fmt.Errorf("raw.Control: %w", err)
	}
	if queryErr != nil {
		return 0, queryErr
	}
	return peerPID, nil
}

func verifySameWindowsUserAsCurrentProcess(peerPID uint32) error {
	initWindowsSIDs()
	if windowsSelfSID == nil {
		return fmt.Errorf("current process SID unavailable: %v", windowsSelfSIDErr)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, peerPID)
	if err != nil {
		return fmt.Errorf("OpenProcess(%d): %w", peerPID, err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()

	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("OpenProcessToken(%d): %w", peerPID, err)
	}
	defer func() { _ = tok.Close() }()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("GetTokenUser(%d): %w", peerPID, err)
	}
	if tu == nil || tu.User.Sid == nil {
		return fmt.Errorf("GetTokenUser(%d) returned nil SID", peerPID)
	}
	if windows.EqualSid(tu.User.Sid, windowsSelfSID) {
		return nil
	}
	if windowsSystemSID != nil && windows.EqualSid(tu.User.Sid, windowsSystemSID) {
		return nil
	}
	return fmt.Errorf("peer SID %s does not match current user SID %s", tu.User.Sid.String(), windowsSelfSID.String())
}

// isDescendantOfAny walks Windows process ancestry via CreateToolhelp32Snapshot
// to report whether pid is equal to or descended from any tracked wrapped
// coding-agent PID, or is a strict descendant of any active wrapper PID
// (bounded depth 64). Fails closed when blocked/wrapper PIDs exist and the
// snapshot cannot be read or pid cannot be located.
func isDescendantOfAny(pid int, blocked, wrapperPIDs map[int]bool) bool {
	if len(blocked) == 0 && len(wrapperPIDs) == 0 {
		return false
	}
	if pid <= 0 {
		return true
	}
	parentOf, err := snapshotWindowsParentPIDs()
	if err != nil {
		logger.Warnw("failed to snapshot Windows parent PIDs; failing closed", "pid", pid, "error", err.Error())
		return true
	}
	return isDescendantInWindowsSnapshot(uint32(pid), blocked, wrapperPIDs, parentOf)
}

func snapshotWindowsParentPIDs() (map[uint32]uint32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, fmt.Errorf("Process32First: %w", err)
	}
	parentOf := make(map[uint32]uint32, 128)
	for {
		parentOf[pe.ProcessID] = pe.ParentProcessID
		if err := windows.Process32Next(snap, &pe); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				break
			}
			return nil, fmt.Errorf("Process32Next: %w", err)
		}
	}
	return parentOf, nil
}

func isDescendantInWindowsSnapshot(pid uint32, blocked, wrapperPIDs map[int]bool, parentOf map[uint32]uint32) bool {
	if len(blocked) == 0 && len(wrapperPIDs) == 0 {
		return false
	}
	if pid == 0 {
		return true
	}
	seen := make(map[uint32]bool, 8)
	cur := pid
	for hop := range 64 {
		if blocked[int(cur)] {
			return true
		}
		if hop > 0 && wrapperPIDs[int(cur)] {
			return true
		}
		if seen[cur] {
			return false
		}
		seen[cur] = true

		ppid, ok := parentOf[cur]
		if !ok {
			// Caller itself missing from snapshot -> fail closed.
			// An already-exited non-blocked ancestor (e.g. userinit.exe above
			// explorer.exe) terminates the ancestry walk cleanly on Windows.
			return hop == 0
		}
		if blocked[int(ppid)] || wrapperPIDs[int(ppid)] {
			return true
		}
		if ppid == 0 || ppid == cur {
			return false
		}
		cur = ppid
	}
	return true
}
