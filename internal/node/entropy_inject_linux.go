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
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	maxKernelEntropySeedBytes = 4096
	// Cap credited entropy bits at the 256-bit SHA-256 PRK_1 security level so
	// expanding to 64 bytes never over-credits pre-5.17 kernels.
	maxCreditedEntropyBits = 256
)

// injectKernelEntropy mixes seed into the Linux kernel input pool via
// ioctl(RNDADDENTROPY) (crediting at most 256 bits) and then forces an
// immediate crng_reseed() via ioctl(RNDRESEEDCRNG) so Linux 5.18+/6.x rekeys
// already-initialized CRNG and per-CPU batched_entropy pools immediately on
// snapshot-cloned microVMs. Errors (such as EPERM without CAP_SYS_ADMIN) are
// returned explicitly so callers fail closed.
func injectKernelEntropy(seed []byte) error {
	if len(seed) == 0 || len(seed) > maxKernelEntropySeedBytes {
		return fmt.Errorf("kernel entropy seed length %d out of range [1, %d]", len(seed), maxKernelEntropySeedBytes)
	}
	creditBits := min(len(seed)*8, maxCreditedEntropyBits)

	// struct rand_pool_info { int entropy_count; int buf_size; __u32 buf[]; }
	words := 2 + (len(seed)+3)/4
	buf := make([]uint32, words)
	buf[0] = uint32(creditBits)
	buf[1] = uint32(len(seed))
	payload := unsafe.Slice((*byte)(unsafe.Pointer(&buf[2])), len(seed))
	copy(payload, seed)
	defer func() {
		clear(buf)
		runtime.KeepAlive(buf)
	}()

	f, err := os.OpenFile("/dev/urandom", os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		f, err = os.OpenFile("/dev/random", os.O_RDWR|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return fmt.Errorf("open kernel random device: %w", err)
		}
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat kernel random device: %w", err)
	}
	if fi.Mode()&os.ModeCharDevice == 0 {
		return errors.New("kernel random path is not a character device")
	}

	rawConn, err := f.SyscallConn()
	if err != nil {
		return fmt.Errorf("obtain raw conn for kernel random device: %w", err)
	}
	var ioctlErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		for {
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, unix.RNDADDENTROPY, uintptr(unsafe.Pointer(&buf[0])))
			if errno == unix.EINTR {
				continue
			}
			if errno != 0 {
				ioctlErr = fmt.Errorf("ioctl RNDADDENTROPY: %w", errno)
				return
			}
			break
		}
		for {
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, unix.RNDRESEEDCRNG, 0)
			if errno == unix.EINTR {
				continue
			}
			if errno != 0 {
				ioctlErr = fmt.Errorf("ioctl RNDRESEEDCRNG: %w", errno)
				return
			}
			break
		}
	})
	runtime.KeepAlive(buf)
	if ctrlErr != nil {
		return fmt.Errorf("control kernel random device: %w", ctrlErr)
	}
	return ioctlErr
}
