//go:build darwin

package ipc

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	solLocal     = 0x000
	localPeerPID = 0x002
	localPeerCred = 0x001
	xucredVersion = 0
)

// darwinXucred matches XNU struct xucred from <sys/ucred.h>.
type darwinXucred struct {
	Version uint32
	UID     uint32
	Ngroups int16
	_       uint16 // alignment padding before uint32 array
	Groups  [16]uint32
}

func extractPeerCred(fd uintptr) (PeerInfo, error) {
	pid, err := syscall.GetsockoptInt(int(fd), solLocal, localPeerPID)
	if err != nil {
		return PeerInfo{}, fmt.Errorf("LOCAL_PEERPID: %w", err)
	}

	var cred darwinXucred
	credLen := uint32(unsafe.Sizeof(cred))
	_, _, errno := syscall.Syscall6(
		syscall.SYS_GETSOCKOPT,
		fd,
		uintptr(solLocal),
		uintptr(localPeerCred),
		uintptr(unsafe.Pointer(&cred)),
		uintptr(unsafe.Pointer(&credLen)),
		0,
	)
	if errno != 0 {
		return PeerInfo{}, fmt.Errorf("LOCAL_PEERCRED: %w", errno)
	}
	if cred.Version != xucredVersion {
		return PeerInfo{}, fmt.Errorf("unexpected xucred version %d", cred.Version)
	}

	peer := PeerInfo{
		PID:       pid,
		UID:       int(cred.UID),
		HasUID:    true,
		Verified:  true,
		Transport: TransportUnixSocket,
	}
	if cred.Ngroups > 0 {
		peer.GID = int(cred.Groups[0])
		peer.HasGID = true
	}
	return peer, nil
}
