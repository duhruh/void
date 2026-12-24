//go:build darwin

package ptyrun

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

const (
	tiocptygrant = 0x20007454
	tiocptyunlk  = 0x20007452
	tiocptygname = 0x40807453
)

func openPtyPair() (*os.File, *os.File, error) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), tiocptygrant, 0); errno != 0 {
		_ = ptmx.Close()
		return nil, nil, errno
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), tiocptyunlk, 0); errno != 0 {
		_ = ptmx.Close()
		return nil, nil, errno
	}

	var nameBuf [128]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), tiocptygname, uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		_ = ptmx.Close()
		return nil, nil, errno
	}
	if idx := bytes.IndexByte(nameBuf[:], 0); idx >= 0 {
		nameBuf[idx] = 0
	}
	slavePath := string(bytes.TrimRight(nameBuf[:], "\x00"))
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = ptmx.Close()
		return nil, nil, err
	}

	return ptmx, slave, nil
}
