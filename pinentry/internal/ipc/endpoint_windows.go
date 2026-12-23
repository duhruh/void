//go:build windows

package ipc

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var (
	modKernel32                                           = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32                                           = syscall.NewLazyDLL("advapi32.dll")
	procCreateNamedPipeW                                  = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe                                  = modKernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe                               = modKernel32.NewProc("DisconnectNamedPipe")
	procWaitNamedPipeW                                    = modKernel32.NewProc("WaitNamedPipeW")
	procGetNamedPipeClientProcessId                       = modKernel32.NewProc("GetNamedPipeClientProcessId")
	procGetNamedPipeServerProcessId                       = modKernel32.NewProc("GetNamedPipeServerProcessId")
	procCreateFileW                                       = modKernel32.NewProc("CreateFileW")
	procReadFile                                          = modKernel32.NewProc("ReadFile")
	procWriteFile                                         = modKernel32.NewProc("WriteFile")
	procCloseHandle                                       = modKernel32.NewProc("CloseHandle")
	procCreateEventW                                      = modKernel32.NewProc("CreateEventW")
	procSetEvent                                          = modKernel32.NewProc("SetEvent")
	procResetEvent                                        = modKernel32.NewProc("ResetEvent")
	procWaitForSingleObject                               = modKernel32.NewProc("WaitForSingleObject")
	procWaitForMultipleObjects                            = modKernel32.NewProc("WaitForMultipleObjects")
	procGetOverlappedResult                               = modKernel32.NewProc("GetOverlappedResult")
	procCancelIoEx                                        = modKernel32.NewProc("CancelIoEx")
	procOpenProcess                                       = modKernel32.NewProc("OpenProcess")
	procGetCurrentProcess                                 = modKernel32.NewProc("GetCurrentProcess")
	procLocalFree                                         = modKernel32.NewProc("LocalFree")
	procOpenProcessToken                                  = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation                               = modAdvapi32.NewProc("GetTokenInformation")
	procConvertSidToStringSidW                            = modAdvapi32.NewProc("ConvertSidToStringSidW")
	procConvertStringSecurityDescriptorToSecurityDescriptorW = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

const (
	pipeAccessDuplex          = 0x00000003
	fileFlagOverlapped        = 0x40000000
	fileFlagFirstPipeInstance = 0x00080000
	pipeTypeByte              = 0x00000000
	pipeReadModeByte          = 0x00000000
	pipeWait                  = 0x00000000
	pipeRejectRemoteClients   = 0x00000008
	pipeUnlimitedInstances    = 255

	errorPipeConnected       = syscall.Errno(535)
	errorIOPending           = syscall.Errno(997)
	errorPipeBusy            = syscall.Errno(231)
	errorFileNotFound        = syscall.Errno(2)
	errorBrokenPipe          = syscall.Errno(109)
	errorNoData              = syscall.Errno(232)
	errorOperationAborted    = syscall.Errno(995)
	errorInsufficientBuffer  = syscall.Errno(122)

	processQueryLimitedInformation = 0x1000
	tokenQuery                     = 0x0008
	tokenUserClass                 = 1
	sddlRevision1                  = 1

	waitObject0  = 0x00000000
	waitInfinite = 0xFFFFFFFF

	genericRead  = 0x80000000
	genericWrite = 0x40000000
	openExisting = 3

	invalidHandleValue = ^syscall.Handle(0)
)

type securityAttributes struct {
	Length             uint32
	SecurityDescriptor uintptr
	InheritHandle      uint32
}

type tokenUser struct {
	User sidAndAttributes
}

type sidAndAttributes struct {
	Sid        uintptr
	Attributes uint32
}

// CurrentUserSID returns the Windows SID string (e.g., S-1-5-21-...) of the current process user.
func CurrentUserSID() (string, error) {
	hProc, _, _ := procGetCurrentProcess.Call()
	return tokenUserSIDForProcess(syscall.Handle(hProc))
}

// ProcessUserSID returns the Windows SID string of the given process ID using PROCESS_QUERY_LIMITED_INFORMATION.
func ProcessUserSID(pid uint32) (string, error) {
	if pid == 0 {
		return "", fmt.Errorf("invalid pid 0")
	}
	hProc, _, err := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if hProc == 0 {
		return "", fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer procCloseHandle.Call(hProc)
	return tokenUserSIDForProcess(syscall.Handle(hProc))
}

func tokenUserSIDForProcess(hProc syscall.Handle) (string, error) {
	var hToken syscall.Handle
	r1, _, err := procOpenProcessToken.Call(
		uintptr(hProc),
		tokenQuery,
		uintptr(unsafe.Pointer(&hToken)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer procCloseHandle.Call(uintptr(hToken))

	var needed uint32
	_, _, callErr := procGetTokenInformation.Call(
		uintptr(hToken),
		tokenUserClass,
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
	)
	if callErr != errorInsufficientBuffer && needed == 0 {
		return "", fmt.Errorf("GetTokenInformation(size): %w", callErr)
	}

	buf := make([]byte, needed)
	r1, _, err = procGetTokenInformation.Call(
		uintptr(hToken),
		tokenUserClass,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("GetTokenInformation: %w", err)
	}

	tu := (*tokenUser)(unsafe.Pointer(&buf[0]))
	var strPtr *uint16
	r1, _, err = procConvertSidToStringSidW.Call(
		tu.User.Sid,
		uintptr(unsafe.Pointer(&strPtr)),
	)
	if r1 == 0 || strPtr == nil {
		return "", fmt.Errorf("ConvertSidToStringSidW: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(strPtr)))

	return syscall.UTF16ToString(utf16PtrToSlice(strPtr)), nil
}

func utf16PtrToSlice(p *uint16) []uint16 {
	if p == nil {
		return nil
	}
	var out []uint16
	for ptr := p; *ptr != 0; ptr = (*uint16)(unsafe.Add(unsafe.Pointer(ptr), 2)) {
		out = append(out, *ptr)
	}
	return out
}

// DefaultEndpoint returns the deterministic current-user Windows Named Pipe endpoint.
func DefaultEndpoint() (string, error) {
	sid, err := CurrentUserSID()
	if err == nil && strings.TrimSpace(sid) != "" {
		return DeriveWindowsPipeName(sid), nil
	}
	username := strings.ToLower(strings.TrimSpace(os.Getenv("USERNAME")))
	if username == "" {
		return "", fmt.Errorf("unable to determine current user identity: %w", err)
	}
	return DeriveWindowsPipeName(username), nil
}

// EphemeralEndpoint returns a unique ephemeral Windows Named Pipe path for --pinentry-only mode.
func EphemeralEndpoint() (string, error) {
	return DeriveWindowsEphemeralPipeName(os.Getpid(), RandomHex(8)), nil
}
