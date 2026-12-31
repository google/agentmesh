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
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// linuxSOPeerPIDFD is Linux's SO_PEERPIDFD socket option (Linux >= 6.5,
// asm-generic/socket.h = 77) returning a race-free pidfd for the peer process
// connected on a Unix domain socket.
const linuxSOPeerPIDFD = 77

// CallerAttribution identifies a local Unix-socket caller process and its
// OS confinement domain (cgroup v2 inode), anchored via SO_PEERPIDFD to prevent
// PID-recycling TOCTOU and fork()-based taint-washing.
type CallerAttribution struct {
	PID             int
	UID             uint32
	GID             uint32
	CgroupPath      string
	CgroupDev       uint64
	CgroupInode     uint64
	TaintDomainID   uint64
	VerifiedByPIDFD bool
}

type callerAttributionContextKey struct{}

// CallerAttributionFromContext returns the Unix-socket caller attribution
// extracted at connection accept time, if present.
func CallerAttributionFromContext(ctx context.Context) (CallerAttribution, bool) {
	attr, ok := ctx.Value(callerAttributionContextKey{}).(CallerAttribution)
	return attr, ok
}

// extractUnixCallerAttribution extracts race-free process and cgroup v2 inode
// attribution from an accepted Unix domain socket connection using SO_PEERPIDFD
// + SO_PEERCRED -> /proc/<pid>/cgroup -> stat(/sys/fs/cgroup/<relpath>).
func extractUnixCallerAttribution(conn net.Conn) (CallerAttribution, error) {
	uc, ok := unwrapUnixConn(conn)
	if !ok {
		return CallerAttribution{}, errors.New("connection is not a Unix domain socket")
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return CallerAttribution{}, fmt.Errorf("unix SyscallConn: %w", err)
	}

	var ucred *unix.Ucred
	var ucredErr error
	pidfd := -1
	var pidfdErr error

	ctrlErr := rawConn.Control(func(fd uintptr) {
		ucred, ucredErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		pidfd, pidfdErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, linuxSOPeerPIDFD)
	})
	if pidfd >= 0 {
		defer func() { _ = unix.Close(pidfd) }()
	}
	if ctrlErr != nil {
		return CallerAttribution{}, fmt.Errorf("unix Control: %w", ctrlErr)
	}
	if ucredErr != nil {
		return CallerAttribution{}, fmt.Errorf("SO_PEERCRED: %w", ucredErr)
	}

	attr := CallerAttribution{
		PID: int(ucred.Pid),
		UID: ucred.Uid,
		GID: ucred.Gid,
	}

	// Verify pidfd points to the exact same PID before AND after reading
	// /proc/<pid>/cgroup so a recycled PID can never spoof another cgroup.
	// Fail closed on any SO_PEERPIDFD error other than explicit unsupported
	// kernel (ENOPROTOOPT/EOPNOTSUPP), preventing PID-recycling fallback on
	// ESRCH (exited peer) or EMFILE/ENFILE fd exhaustion.
	if pidfdErr != nil {
		if !errors.Is(pidfdErr, unix.ENOPROTOOPT) && !errors.Is(pidfdErr, unix.EOPNOTSUPP) {
			return CallerAttribution{}, fmt.Errorf("SO_PEERPIDFD failed: %w", pidfdErr)
		}
	} else if pidfd >= 0 {
		fdPID, err := pidFromPIDFD(pidfd)
		if err != nil {
			return CallerAttribution{}, fmt.Errorf("resolve SO_PEERPIDFD fdinfo: %w", err)
		}
		if fdPID != int(ucred.Pid) {
			return CallerAttribution{}, fmt.Errorf("SO_PEERPIDFD pid %d disagrees with SO_PEERCRED pid %d", fdPID, ucred.Pid)
		}
		attr.VerifiedByPIDFD = true
	}

	cgRel, err := readProcCgroupV2Path(attr.PID)
	if err != nil {
		return attr, err
	}
	dev, ino, err := statCgroupV2Inode(cgRel)
	if err != nil {
		return attr, err
	}

	// Post-stat pidfd liveness/identity barrier: holding pidfd open across
	// /proc/<pid>/cgroup + stat guarantees the kernel did not recycle the PID
	// slot until after the cgroup inode was observed; re-verify fdinfo matches.
	if attr.VerifiedByPIDFD {
		fdPID, err := pidFromPIDFD(pidfd)
		if err != nil || fdPID != attr.PID {
			return CallerAttribution{}, fmt.Errorf("SO_PEERPIDFD pid changed during cgroup lookup")
		}
	}

	attr.CgroupPath = cgRel
	attr.CgroupDev = dev
	attr.CgroupInode = ino
	attr.TaintDomainID = deriveCgroupTaintDomainID(dev, ino)
	return attr, nil
}

func unwrapUnixConn(c net.Conn) (*net.UnixConn, bool) {
	for c != nil {
		if uc, ok := c.(*net.UnixConn); ok {
			return uc, true
		}
		if wrapper, ok := c.(interface{ Unwrap() net.Conn }); ok {
			c = wrapper.Unwrap()
			continue
		}
		return nil, false
	}
	return nil, false
}

func pidFromPIDFD(pidfd int) (int, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", pidfd))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Pid:") {
			pidStr := strings.TrimSpace(strings.TrimPrefix(line, "Pid:"))
			pid, err := strconv.Atoi(pidStr)
			if err != nil || pid <= 0 {
				return 0, fmt.Errorf("invalid Pid line %q in pidfd fdinfo", line)
			}
			return pid, nil
		}
	}
	return 0, errors.New("pidfd fdinfo missing Pid field")
}

func readProcCgroupV2Path(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("invalid pid %d", pid)
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", fmt.Errorf("read /proc/%d/cgroup: %w", pid, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			rel := strings.TrimPrefix(line, "0::")
			if rel == "" {
				rel = "/"
			}
			if !strings.HasPrefix(rel, "/") {
				return "", fmt.Errorf("invalid cgroup v2 relative path %q", rel)
			}
			for _, seg := range strings.Split(rel, "/") {
				if seg == ".." {
					return "", fmt.Errorf("invalid parent traversal segment in cgroup v2 path %q", rel)
				}
			}
			cleaned := filepath.Clean(rel)
			if !strings.HasPrefix(cleaned, "/") {
				return "", fmt.Errorf("invalid cgroup v2 relative path %q", rel)
			}
			return cleaned, nil
		}
	}
	return "", fmt.Errorf("process %d has no cgroup v2 unified hierarchy entry (0::)", pid)
}

func statCgroupV2Inode(cgRel string) (dev uint64, ino uint64, err error) {
	fullPath := filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(cgRel, "/"))
	var st unix.Stat_t
	if err := unix.Stat(fullPath, &st); err != nil {
		return 0, 0, fmt.Errorf("stat cgroup v2 path %q: %w", fullPath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return 0, 0, fmt.Errorf("cgroup v2 path %q is not a directory", fullPath)
	}
	var sfs unix.Statfs_t
	if err := unix.Statfs(fullPath, &sfs); err != nil {
		return 0, 0, fmt.Errorf("statfs cgroup v2 path %q: %w", fullPath, err)
	}
	if uint64(sfs.Type) != unix.CGROUP2_SUPER_MAGIC {
		return 0, 0, fmt.Errorf("cgroup path %q filesystem magic 0x%x is not cgroup2 (0x%x)", fullPath, uint64(sfs.Type), uint64(unix.CGROUP2_SUPER_MAGIC))
	}
	return uint64(st.Dev), uint64(st.Ino), nil
}

func deriveCgroupTaintDomainID(dev, ino uint64) uint64 {
	var buf [16]byte
	binary.BigEndian.PutUint64(buf[0:8], dev)
	binary.BigEndian.PutUint64(buf[8:16], ino)
	h := sha256.New()
	h.Write([]byte("agentmesh:cgroup-domain:v1:"))
	h.Write(buf[:])
	sum := h.Sum(nil)
	id := binary.BigEndian.Uint64(sum[:8])
	if id == 0 {
		return 1
	}
	return id
}
