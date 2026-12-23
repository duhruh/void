//go:build windows

package ipc

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

// Dial connects to the Windows Named Pipe at endpoint and verifies the server process SID
// matches the current user SID to prevent named-pipe squatting.
func Dial(endpoint string, timeout time.Duration) (Conn, error) {
	if endpoint == "" {
		var err error
		endpoint, err = DefaultEndpoint()
		if err != nil {
			return nil, err
		}
	}
	if timeout <= 0 {
		timeout = 1 * time.Second
	}

	mySID, err := CurrentUserSID()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve current user SID: %w", err)
	}

	pipeNamePtr, err := syscall.UTF16PtrFromString(endpoint)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	for {
		h, _, callErr := procCreateFileW.Call(
			uintptr(unsafe.Pointer(pipeNamePtr)),
			genericRead|genericWrite,
			0,
			0,
			openExisting,
			fileFlagOverlapped,
			0,
		)
		if syscall.Handle(h) != invalidHandleValue {
			peer, verr := verifyPipeServer(syscall.Handle(h), mySID)
			if verr != nil {
				procCloseHandle.Call(h)
				return nil, verr
			}
			conn, cerr := newPipeConn(syscall.Handle(h), peer, false)
			if cerr != nil {
				procCloseHandle.Call(h)
				return nil, cerr
			}
			return conn, nil
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, fmt.Errorf("dial named pipe %s timed out: %w", endpoint, callErr)
		}

		if callErr == errorPipeBusy {
			waitMs := uint32(remaining.Milliseconds())
			if waitMs == 0 {
				waitMs = 1
			}
			procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(pipeNamePtr)), uintptr(waitMs))
			continue
		}
		if callErr == errorFileNotFound {
			return nil, fmt.Errorf("named pipe %s not found: %w", endpoint, callErr)
		}
		return nil, fmt.Errorf("CreateFileW(%s): %w", endpoint, callErr)
	}
}

func verifyPipeServer(h syscall.Handle, expectedSID string) (PeerInfo, error) {
	var serverPID uint32
	r1, _, err := procGetNamedPipeServerProcessId.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&serverPID)),
	)
	if r1 == 0 {
		return PeerInfo{}, fmt.Errorf("GetNamedPipeServerProcessId: %w", err)
	}
	serverSID, err := ProcessUserSID(serverPID)
	if err != nil {
		return PeerInfo{}, err
	}
	peer := PeerInfo{
		PID:       int(serverPID),
		SID:       serverSID,
		Verified:  true,
		Transport: TransportNamedPipe,
	}
	if err := ValidatePeer(peer, ExpectedIdentity{
		SID:      expectedSID,
		CheckSID: true,
	}); err != nil {
		return PeerInfo{}, err
	}
	return peer, nil
}
