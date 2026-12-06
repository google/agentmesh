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

//go:build linux

package node

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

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
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil || cred == nil || cred.Pid <= 0 {
		return 0, 0, false
	}
	return int(cred.Uid), int(cred.Pid), true
}

// EnableChildSubreaper marks the current process as a Linux child subreaper
// (PR_SET_CHILD_SUBREAPER) so orphaned descendants of wrapped coding agents or
// ACP subprocesses reparent to this process instead of PID 1.
func EnableChildSubreaper() error {
	return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}

// isDescendantOfAny walks /proc/<pid>/stat to report whether pid is equal to or
// descended from any tracked wrapped coding-agent PID, belongs to a tracked
// wrapped process group or session, or is a strict descendant of an active
// wrapper/subreaper PID (bounded depth 64). Fails closed (returns true) when
// tracked PIDs exist and ancestry cannot be verified (e.g. hidepid=2 or chain
// deeper than 64 hops).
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
		ppid, pgrp, sid, ok := procAncestryLinux(cur)
		if !ok {
			return true
		}
		if blocked[pgrp] || blocked[sid] {
			return true
		}
		if ppid <= 1 || ppid == cur {
			return false
		}
		cur = ppid
	}
	return true
}

func procAncestryLinux(pid int) (ppid, pgrp, sid int, ok bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, 0, false
	}
	return parseProcStatAncestry(data)
}

func parseProcStatAncestry(data []byte) (ppid, pgrp, sid int, ok bool) {
	s := string(data)
	// comm field is wrapped in parentheses and may contain spaces/parens; find last ')'.
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return 0, 0, 0, false
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0] is state, fields[1] is ppid, fields[2] is pgrp, fields[3] is session.
	if len(fields) < 4 {
		return 0, 0, 0, false
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, 0, 0, false
	}
	pgrp, err = strconv.Atoi(fields[2])
	if err != nil {
		return 0, 0, 0, false
	}
	sid, err = strconv.Atoi(fields[3])
	if err != nil {
		return 0, 0, 0, false
	}
	return ppid, pgrp, sid, true
}
