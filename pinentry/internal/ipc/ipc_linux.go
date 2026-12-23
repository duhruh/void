//go:build linux

package ipc

import (
	"fmt"
	"syscall"
)

func extractPeerCred(fd uintptr) (PeerInfo, error) {
	ucred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return PeerInfo{}, fmt.Errorf("SO_PEERCRED: %w", err)
	}
	return PeerInfo{
		PID:       int(ucred.Pid),
		UID:       int(ucred.Uid),
		GID:       int(ucred.Gid),
		HasUID:    true,
		HasGID:    true,
		Verified:  true,
		Transport: TransportUnixSocket,
	}, nil
}
