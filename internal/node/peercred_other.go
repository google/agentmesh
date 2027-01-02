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

//go:build !linux

package node

import (
	"context"
	"net"
)

// CallerAttribution identifies a local Unix-socket caller process and its
// OS confinement domain (cgroup v2 inode on Linux).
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

func extractUnixCallerAttribution(_ net.Conn) (CallerAttribution, error) {
	return CallerAttribution{}, nil
}
