//go:build unix

package ptyrun

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

type unixWinsize struct {
	Rows uint16
	Cols uint16
	X    uint16
	Y    uint16
}

type unixPtySession struct {
	ptmx    *os.File
	cmd     *exec.Cmd
	closeMu sync.Mutex
	closed  bool
}

func startSession(name string, args []string, cols, rows int16) (Session, error) {
	ptmx, slave, err := openPtyPair()
	if err != nil {
		return nil, err
	}

	ws := unixWinsize{Rows: uint16(rows), Cols: uint16(cols)}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, slave.Fd(), syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))

	cmd := exec.Command(name, args...)
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
	}

	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		_ = ptmx.Close()
		return nil, err
	}
	_ = slave.Close()

	return &unixPtySession{ptmx: ptmx, cmd: cmd}, nil
}

func (s *unixPtySession) Read(p []byte) (int, error) {
	return s.ptmx.Read(p)
}

func (s *unixPtySession) Write(p []byte) (int, error) {
	return s.ptmx.Write(p)
}

func (s *unixPtySession) Wait() (int, error) {
	err := s.cmd.Wait()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func (s *unixPtySession) Kill() error {
	if s.cmd.Process != nil {
		return s.cmd.Process.Kill()
	}
	return nil
}

func (s *unixPtySession) ClosePseudo() {
	// On Unix, closing ptmx triggers EOF on the reader.
}

func (s *unixPtySession) Close() error {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.ptmx.Close()
}
