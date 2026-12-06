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

//go:build darwin

package node

import (
	"net"

	"golang.org/x/sys/unix"
)

func peerCredsFromConn(c net.Conn) (uid int, pid int, ok bool) {
	uc, isUnix := c.(*net.UnixConn)
	if !isUnix {
		return 0, 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var xucred *unix.Xucred
	var uErr error
	var peerPID int
	var pErr error
	if err := raw.Control(func(fd uintptr) {
		xucred, uErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		peerPID, pErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); err != nil || uErr != nil || xucred == nil || pErr != nil || peerPID <= 0 {
		return 0, 0, false
	}
	return int(xucred.Uid), peerPID, true
}

// EnableChildSubreaper is a no-op on macOS, which has no PR_SET_CHILD_SUBREAPER
// equivalent. See security-architecture.md §3.1 for same-UID macOS boundaries.
func EnableChildSubreaper() error { return nil }

// isDescendantOfAny walks kern.proc.pid parent PIDs and process groups on macOS
// to report whether pid is equal to or descended from any tracked wrapped
// coding-agent PID, belongs to a tracked wrapped process group, or is a strict
// descendant of an active wrapper PID. Fails closed (returns true) when tracked
// PIDs exist and ancestry cannot be verified.
func isDescendantOfAny(pid int, blocked, wrapperPIDs map[int]bool) bool {
	if len(blocked) == 0 && len(wrapperPIDs) == 0 {
		return false
	}
	if pid <= 1 {
		return true
	}
	cur := pid
	for hop := range 64 {
		if blocked[cur] {
			return true
		}
		if hop > 0 && wrapperPIDs[cur] {
			return true
		}
		ppid, pgid, ok := procAncestryDarwin(cur)
		if !ok {
			return true
		}
		if blocked[pgid] {
			return true
		}
		if ppid <= 1 || ppid == cur {
			return false
		}
		cur = ppid
	}
	return true
}

func procAncestryDarwin(pid int) (ppid, pgid int, ok bool) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || kp == nil {
		return 0, 0, false
	}
	return int(kp.Eproc.Ppid), int(kp.Eproc.Pgid), true
}
