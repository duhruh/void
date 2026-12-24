//go:build windows

package ptyrun

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	extStartupInfoPresent         = 0x00080000
	createNoWindow                = 0x08000000
	procThreadAttributePseudoCons = 0x00020016
	infiniteWait                  = 0xFFFFFFFF
	handleFlagInherit             = 0x00000001
)

var (
	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procCreatePseudoConsole        = kernel32.NewProc("CreatePseudoConsole")
	procClosePseudoConsole         = kernel32.NewProc("ClosePseudoConsole")
	procInitializeProcThreadAttr   = kernel32.NewProc("InitializeProcThreadAttributeList")
	procUpdateProcThreadAttr       = kernel32.NewProc("UpdateProcThreadAttribute")
	procDeleteProcThreadAttr       = kernel32.NewProc("DeleteProcThreadAttributeList")
	procCreateProcessW             = kernel32.NewProc("CreateProcessW")
	procGetExitCodeProcess         = kernel32.NewProc("GetExitCodeProcess")
	procTerminateProcess           = kernel32.NewProc("TerminateProcess")
	procSetHandleInformation       = kernel32.NewProc("SetHandleInformation")
)

type coord struct {
	X int16
	Y int16
}

type startupInfoEx struct {
	StartupInfo   syscall.StartupInfo
	AttributeList unsafe.Pointer
}

type winPtySession struct {
	hpc      syscall.Handle
	inWrite  syscall.Handle
	outRead  syscall.Handle
	process  syscall.Handle
	thread   syscall.Handle
	closeMu  sync.Mutex
	closed   bool
}

func quoteWindowsArg(arg string) string {
	return syscall.EscapeArg(arg)
}

func buildCommandLine(name string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, quoteWindowsArg(name))
	for _, a := range args {
		parts = append(parts, quoteWindowsArg(a))
	}
	return strings.Join(parts, " ")
}

func startSession(name string, args []string, cols, rows int16) (Session, error) {
	resolved, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("executable not found: %s: %w", name, err)
	}

	if err := procCreatePseudoConsole.Find(); err != nil {
		return nil, fmt.Errorf("Windows ConPTY is unavailable on this OS version: %w", err)
	}

	var inRead, inWrite syscall.Handle
	if err := syscall.CreatePipe(&inRead, &inWrite, nil, 0); err != nil {
		return nil, fmt.Errorf("CreatePipe(stdin) failed: %w", err)
	}
	var outRead, outWrite syscall.Handle
	if err := syscall.CreatePipe(&outRead, &outWrite, nil, 0); err != nil {
		_ = syscall.CloseHandle(inRead)
		_ = syscall.CloseHandle(inWrite)
		return nil, fmt.Errorf("CreatePipe(stdout) failed: %w", err)
	}

	// Ensure parent pipe ends are not inherited.
	_, _, _ = procSetHandleInformation.Call(uintptr(inWrite), handleFlagInherit, 0)
	_, _, _ = procSetHandleInformation.Call(uintptr(outRead), handleFlagInherit, 0)

	size := coord{X: cols, Y: rows}
	packedSize := uintptr(uint32(uint16(size.X)) | (uint32(uint16(size.Y)) << 16))
	var hpc syscall.Handle
	hr, _, callErr := procCreatePseudoConsole.Call(
		packedSize,
		uintptr(inRead),
		uintptr(outWrite),
		0,
		uintptr(unsafe.Pointer(&hpc)),
	)
	// ConPTY duplicates these handles internally; close our copies now.
	_ = syscall.CloseHandle(inRead)
	_ = syscall.CloseHandle(outWrite)

	if hr != 0 {
		_ = syscall.CloseHandle(inWrite)
		_ = syscall.CloseHandle(outRead)
		return nil, fmt.Errorf("CreatePseudoConsole failed (HRESULT 0x%x): %v", hr, callErr)
	}

	var attrListSize uintptr
	_, _, _ = procInitializeProcThreadAttr.Call(0, 1, 0, uintptr(unsafe.Pointer(&attrListSize)))
	attrListBuf := make([]byte, attrListSize)
	attrListPtr := unsafe.Pointer(&attrListBuf[0])

	r1, _, e1 := procInitializeProcThreadAttr.Call(
		uintptr(attrListPtr),
		1,
		0,
		uintptr(unsafe.Pointer(&attrListSize)),
	)
	if r1 == 0 {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hpc))
		_ = syscall.CloseHandle(inWrite)
		_ = syscall.CloseHandle(outRead)
		return nil, fmt.Errorf("InitializeProcThreadAttributeList failed: %w", e1)
	}
	defer func() {
		_, _, _ = procDeleteProcThreadAttr.Call(uintptr(attrListPtr))
	}()

	r2, _, e2 := procUpdateProcThreadAttr.Call(
		uintptr(attrListPtr),
		0,
		procThreadAttributePseudoCons,
		uintptr(hpc),
		unsafe.Sizeof(hpc),
		0,
		0,
	)
	if r2 == 0 {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hpc))
		_ = syscall.CloseHandle(inWrite)
		_ = syscall.CloseHandle(outRead)
		return nil, fmt.Errorf("UpdateProcThreadAttribute failed: %w", e2)
	}

	var siEx startupInfoEx
	siEx.StartupInfo.Cb = uint32(unsafe.Sizeof(siEx))
	// Setting STARTF_USESTDHANDLES with zero handles prevents inheriting a parent pipe's
	// stdout/stderr (e.g. from Electron or `go test`) so the child writes to ConPTY instead.
	siEx.StartupInfo.Flags = syscall.STARTF_USESTDHANDLES
	siEx.AttributeList = attrListPtr

	cmdLinePtr, err := syscall.UTF16PtrFromString(buildCommandLine(resolved, args))
	if err != nil {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hpc))
		_ = syscall.CloseHandle(inWrite)
		_ = syscall.CloseHandle(outRead)
		return nil, err
	}
	appNamePtr, err := syscall.UTF16PtrFromString(resolved)
	if err != nil {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hpc))
		_ = syscall.CloseHandle(inWrite)
		_ = syscall.CloseHandle(outRead)
		return nil, err
	}

	var pi syscall.ProcessInformation
	r3, _, e3 := procCreateProcessW.Call(
		uintptr(unsafe.Pointer(appNamePtr)),
		uintptr(unsafe.Pointer(cmdLinePtr)),
		0,
		0,
		0,
		extStartupInfoPresent,
		0,
		0,
		uintptr(unsafe.Pointer(&siEx)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r3 == 0 {
		_, _, _ = procClosePseudoConsole.Call(uintptr(hpc))
		_ = syscall.CloseHandle(inWrite)
		_ = syscall.CloseHandle(outRead)
		return nil, fmt.Errorf("CreateProcessW failed: %w", e3)
	}

	return &winPtySession{
		hpc:     hpc,
		inWrite: inWrite,
		outRead: outRead,
		process: pi.Process,
		thread:  pi.Thread,
	}, nil
}

func (s *winPtySession) Read(p []byte) (int, error) {
	var n uint32
	err := syscall.ReadFile(s.outRead, p, &n, nil)
	return int(n), err
}

func (s *winPtySession) Write(p []byte) (int, error) {
	var n uint32
	err := syscall.WriteFile(s.inWrite, p, &n, nil)
	return int(n), err
}

func (s *winPtySession) Wait() (int, error) {
	_, err := syscall.WaitForSingleObject(s.process, infiniteWait)
	if err != nil {
		return 1, err
	}
	var code uint32
	r1, _, e1 := procGetExitCodeProcess.Call(uintptr(s.process), uintptr(unsafe.Pointer(&code)))
	if r1 == 0 {
		return 1, e1
	}
	return int(code), nil
}

func (s *winPtySession) Kill() error {
	r1, _, e1 := procTerminateProcess.Call(uintptr(s.process), 1)
	if r1 == 0 {
		return e1
	}
	return nil
}

func (s *winPtySession) ClosePseudo() {
	s.closeMu.Lock()
	hpc := s.hpc
	s.hpc = 0
	s.closeMu.Unlock()
	if hpc != 0 {
		// Closing ConPTY flushes any pending screen output to outRead and closes its write end (EOF).
		_, _, _ = procClosePseudoConsole.Call(uintptr(hpc))
	}
}

func (s *winPtySession) Close() error {
	s.ClosePseudo()
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.inWrite != 0 {
		_ = syscall.CloseHandle(s.inWrite)
		s.inWrite = 0
	}
	if s.outRead != 0 {
		_ = syscall.CloseHandle(s.outRead)
		s.outRead = 0
	}
	if s.thread != 0 {
		_ = syscall.CloseHandle(s.thread)
		s.thread = 0
	}
	if s.process != 0 {
		_ = syscall.CloseHandle(s.process)
		s.process = 0
	}
	return nil
}
