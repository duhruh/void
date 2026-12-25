//go:build windows

package ipc

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"syscall"
	"unsafe"
)

type pipeConn struct {
	handle  syscall.Handle
	peer    PeerInfo
	readMu  sync.Mutex
	writeMu sync.Mutex
	closeMu sync.Mutex
	closed  bool
	isSrv   bool
	rEvent  syscall.Handle
	wEvent  syscall.Handle
}

func newPipeConn(handle syscall.Handle, peer PeerInfo, isServer bool) (*pipeConn, error) {
	rEvt, _, err := procCreateEventW.Call(0, 1, 0, 0)
	if rEvt == 0 {
		return nil, fmt.Errorf("CreateEventW(read): %w", err)
	}
	wEvt, _, err := procCreateEventW.Call(0, 1, 0, 0)
	if wEvt == 0 {
		procCloseHandle.Call(rEvt)
		return nil, fmt.Errorf("CreateEventW(write): %w", err)
	}
	return &pipeConn{
		handle: handle,
		peer:   peer,
		isSrv:  isServer,
		rEvent: syscall.Handle(rEvt),
		wEvent: syscall.Handle(wEvt),
	}, nil
}

func (c *pipeConn) Peer() PeerInfo {
	return c.peer
}

func (c *pipeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return 0, io.EOF
	}
	h := c.handle
	evt := c.rEvent
	c.closeMu.Unlock()

	procResetEvent.Call(uintptr(evt))
	var ov syscall.Overlapped
	ov.HEvent = evt

	var n uint32
	r1, _, err := procReadFile.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&p[0])),
		uintptr(len(p)),
		uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(&ov)),
	)
	if r1 != 0 {
		return int(n), nil
	}
	if err == errorBrokenPipe || err == errorNoData || err == errorOperationAborted {
		return int(n), io.EOF
	}
	if err != errorIOPending {
		return int(n), err
	}

	r2, _, waitErr := procGetOverlappedResult.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&ov)),
		uintptr(unsafe.Pointer(&n)),
		1, // bWait = TRUE
	)
	if r2 == 0 {
		if waitErr == errorBrokenPipe || waitErr == errorNoData || waitErr == errorOperationAborted {
			return int(n), io.EOF
		}
		return int(n), waitErr
	}
	return int(n), nil
}

func (c *pipeConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return 0, syscall.ERROR_BROKEN_PIPE
	}
	h := c.handle
	evt := c.wEvent
	c.closeMu.Unlock()

	total := 0
	for total < len(p) {
		procResetEvent.Call(uintptr(evt))
		var ov syscall.Overlapped
		ov.HEvent = evt

		var n uint32
		r1, _, err := procWriteFile.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&p[total])),
			uintptr(len(p)-total),
			uintptr(unsafe.Pointer(&n)),
			uintptr(unsafe.Pointer(&ov)),
		)
		if r1 != 0 {
			total += int(n)
			continue
		}
		if err != errorIOPending {
			return total + int(n), err
		}
		r2, _, waitErr := procGetOverlappedResult.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&ov)),
			uintptr(unsafe.Pointer(&n)),
			1,
		)
		if r2 == 0 {
			return total + int(n), waitErr
		}
		total += int(n)
	}
	return total, nil
}

func (c *pipeConn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return nil
	}
	c.closed = true
	h := c.handle
	rEvt := c.rEvent
	wEvt := c.wEvent
	c.closeMu.Unlock()

	procCancelIoEx.Call(uintptr(h), 0)
	// Do NOT call DisconnectNamedPipe on server pipeConn handles.
	// Pipe handles are never reused, and DisconnectNamedPipe without FlushFileBuffers
	// discards unread bytes in the server's outbound buffer, causing clients to fail
	// with ERROR_BROKEN_PIPE ("read EPIPE") before they can read the response.
	// CloseHandle leaves unread bytes in the kernel pipe buffer until the client drains them.
	// DisconnectNamedPipe is only used in Accept() when rejecting unauthorized peers.
	procCloseHandle.Call(uintptr(h))
	procCloseHandle.Call(uintptr(rEvt))
	procCloseHandle.Call(uintptr(wEvt))
	return nil
}

type pipeListener struct {
	endpoint    string
	serverSID   string
	sdPtr       uintptr
	pipeNamePtr *uint16
	closeEvent  syscall.Handle
	firstInst   bool
	closed      bool
	mu          sync.Mutex
	activePipe  syscall.Handle
}

// Listen creates a Windows Named Pipe server secured with an explicit current-user-only DACL
// and PIPE_REJECT_REMOTE_CLIENTS. Every accepted client's PID and token SID are verified.
func Listen(endpoint string) (Listener, error) {
	if endpoint == "" {
		var err error
		endpoint, err = DefaultEndpoint()
		if err != nil {
			return nil, err
		}
	}

	serverSID, err := CurrentUserSID()
	if err != nil {
		return nil, fmt.Errorf("failed to resolve current user SID: %w", err)
	}

	// Protected explicit DACL granting GENERIC_ALL only to the current user SID.
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)", serverSID)
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, err
	}
	var sdPtr uintptr
	r1, _, callErr := procConvertStringSecurityDescriptorToSecurityDescriptorW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sdPtr)),
		0,
	)
	if r1 == 0 {
		return nil, fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callErr)
	}

	pipeNamePtr, err := syscall.UTF16PtrFromString(endpoint)
	if err != nil {
		procLocalFree.Call(sdPtr)
		return nil, err
	}

	closeEvt, _, callErr := procCreateEventW.Call(0, 1, 0, 0)
	if closeEvt == 0 {
		procLocalFree.Call(sdPtr)
		return nil, fmt.Errorf("CreateEventW(close): %w", callErr)
	}

	l := &pipeListener{
		endpoint:    endpoint,
		serverSID:   serverSID,
		sdPtr:       sdPtr,
		pipeNamePtr: pipeNamePtr,
		closeEvent:  syscall.Handle(closeEvt),
		firstInst:   true,
	}

	// Create the first pipe instance eagerly with FILE_FLAG_FIRST_PIPE_INSTANCE
	// to fail fast against pipe squatting.
	firstHandle, err := l.createInstance(true)
	if err != nil {
		l.Close()
		return nil, err
	}
	l.activePipe = firstHandle
	l.firstInst = false
	return l, nil
}

func (l *pipeListener) createInstance(first bool) (syscall.Handle, error) {
	openMode := uint32(pipeAccessDuplex | fileFlagOverlapped)
	if first {
		openMode |= fileFlagFirstPipeInstance
	}
	pipeMode := uint32(pipeTypeByte | pipeReadModeByte | pipeWait | pipeRejectRemoteClients)
	sa := securityAttributes{
		Length:             uint32(unsafe.Sizeof(securityAttributes{})),
		SecurityDescriptor: l.sdPtr,
		InheritHandle:      0,
	}
	h, _, err := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(l.pipeNamePtr)),
		uintptr(openMode),
		uintptr(pipeMode),
		pipeUnlimitedInstances,
		MaxFrameSize,
		MaxFrameSize,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	if syscall.Handle(h) == invalidHandleValue {
		return invalidHandleValue, fmt.Errorf("CreateNamedPipeW(%s): %w", l.endpoint, err)
	}
	return syscall.Handle(h), nil
}

func (l *pipeListener) Endpoint() string {
	return l.endpoint
}

func (l *pipeListener) Accept() (Conn, error) {
	for {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, errors.New("listener closed")
		}
		h := l.activePipe
		l.activePipe = invalidHandleValue
		l.mu.Unlock()

		var err error
		if h == invalidHandleValue || h == 0 {
			h, err = l.createInstance(false)
			if err != nil {
				return nil, err
			}
		}

		evt, _, callErr := procCreateEventW.Call(0, 1, 0, 0)
		if evt == 0 {
			procCloseHandle.Call(uintptr(h))
			return nil, fmt.Errorf("CreateEventW(connect): %w", callErr)
		}
		var ov syscall.Overlapped
		ov.HEvent = syscall.Handle(evt)

		r1, _, connErr := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
		connected := false
		if r1 != 0 {
			connected = true
		} else if connErr == errorPipeConnected {
			connected = true
		} else if connErr == errorIOPending {
			handles := [2]syscall.Handle{syscall.Handle(evt), l.closeEvent}
			res, _, waitErr := procWaitForMultipleObjects.Call(
				2,
				uintptr(unsafe.Pointer(&handles[0])),
				0,
				waitInfinite,
			)
			if res == waitObject0 {
				var dummy uint32
				r2, _, ovErr := procGetOverlappedResult.Call(
					uintptr(h),
					uintptr(unsafe.Pointer(&ov)),
					uintptr(unsafe.Pointer(&dummy)),
					0,
				)
				if r2 != 0 {
					connected = true
				} else {
					connErr = ovErr
				}
			} else if res == waitObject0+1 {
				procCancelIoEx.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
				procCloseHandle.Call(evt)
				procCloseHandle.Call(uintptr(h))
				return nil, errors.New("listener closed")
			} else {
				connErr = waitErr
			}
		}
		procCloseHandle.Call(evt)

		if !connected {
			procCloseHandle.Call(uintptr(h))
			l.mu.Lock()
			closed := l.closed
			l.mu.Unlock()
			if closed {
				return nil, errors.New("listener closed")
			}
			return nil, fmt.Errorf("ConnectNamedPipe: %w", connErr)
		}

		// Verify peer client PID and token SID immediately.
		peer, err := verifyPipeClient(h, l.serverSID)
		if err != nil {
			procDisconnectNamedPipe.Call(uintptr(h))
			procCloseHandle.Call(uintptr(h))
			continue
		}

		conn, err := newPipeConn(h, peer, true)
		if err != nil {
			procDisconnectNamedPipe.Call(uintptr(h))
			procCloseHandle.Call(uintptr(h))
			return nil, err
		}
		return conn, nil
	}
}

func verifyPipeClient(h syscall.Handle, expectedSID string) (PeerInfo, error) {
	var clientPID uint32
	r1, _, err := procGetNamedPipeClientProcessId.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&clientPID)),
	)
	if r1 == 0 {
		return PeerInfo{}, fmt.Errorf("GetNamedPipeClientProcessId: %w", err)
	}
	clientSID, err := ProcessUserSID(clientPID)
	if err != nil {
		return PeerInfo{}, err
	}
	peer := PeerInfo{
		PID:       int(clientPID),
		SID:       clientSID,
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

func (l *pipeListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	active := l.activePipe
	l.activePipe = invalidHandleValue
	sd := l.sdPtr
	l.sdPtr = 0
	closeEvt := l.closeEvent
	l.mu.Unlock()

	if closeEvt != 0 {
		procSetEvent.Call(uintptr(closeEvt))
	}
	if active != 0 && active != invalidHandleValue {
		procCloseHandle.Call(uintptr(active))
	}
	if closeEvt != 0 {
		procCloseHandle.Call(uintptr(closeEvt))
	}
	if sd != 0 {
		procLocalFree.Call(sd)
	}
	return nil
}
