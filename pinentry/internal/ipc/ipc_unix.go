//go:build !windows

package ipc

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// DefaultEndpoint returns the deterministic Unix domain socket path for the current user.
func DefaultEndpoint() (string, error) {
	_, sock := DeriveUnixSocketPath(os.Getenv("XDG_RUNTIME_DIR"), os.TempDir(), os.Geteuid())
	return sock, nil
}

// EphemeralEndpoint returns a unique ephemeral Unix domain socket path inside the secure runtime dir.
func EphemeralEndpoint() (string, error) {
	dir := DeriveUnixSocketDir(os.Getenv("XDG_RUNTIME_DIR"), os.TempDir(), os.Geteuid())
	return filepath.Join(dir, fmt.Sprintf("gatekeeper-%d-%s.sock", os.Getpid(), RandomHex(8))), nil
}

// VerifySecureSocketDir verifies that an existing socket directory is not a symlink,
// is owned by the current effective UID, and has no group/world permissions.
func VerifySecureSocketDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("lstat socket dir %s: %w", dir, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unable to inspect ownership of %s", dir)
	}
	return ValidateUnixSocketDirChecks(
		info.Mode()&os.ModeSymlink != 0,
		info.IsDir(),
		info.Mode(),
		st.Uid,
		uint32(os.Geteuid()),
	)
}

// EnsureSecureSocketDir creates dir with 0700 if absent and verifies it is not a symlink,
// is owned by the current effective UID, and has no group/world permissions.
func EnsureSecureSocketDir(dir string) error {
	_, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
			return fmt.Errorf("create socket dir %s: %w", dir, mkErr)
		}
		if chErr := os.Chmod(dir, 0o700); chErr != nil {
			return fmt.Errorf("chmod socket dir %s: %w", dir, chErr)
		}
	}
	return VerifySecureSocketDir(dir)
}

func validateExistingSocketFile(endpoint string) error {
	info, err := os.Lstat(endpoint)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unable to inspect ownership of %s", endpoint)
	}
	return ValidateUnixSocketFileChecks(
		info.Mode()&os.ModeSymlink != 0,
		info.Mode()&os.ModeSocket != 0,
		info.Mode(),
		st.Uid,
		uint32(os.Geteuid()),
	)
}

type unixConn struct {
	*net.UnixConn
	peer PeerInfo
}

func (c *unixConn) Peer() PeerInfo {
	return c.peer
}

type unixListener struct {
	ln       *net.UnixListener
	endpoint string
	euid     int
}

// Listen binds a Unix domain socket inside a verified 0700 directory with 0600 socket permissions.
// Every accepted client is authenticated via kernel peer credentials (SO_PEERCRED / LOCAL_PEERCRED).
func Listen(endpoint string) (Listener, error) {
	if endpoint == "" {
		var err error
		endpoint, err = DefaultEndpoint()
		if err != nil {
			return nil, err
		}
	}

	dir := filepath.Dir(endpoint)
	if err := EnsureSecureSocketDir(dir); err != nil {
		return nil, err
	}

	// Clean up stale socket file only if it is a real socket owned by us (never follow symlinks).
	if info, err := os.Lstat(endpoint); err == nil {
		if vErr := validateExistingSocketFile(endpoint); vErr != nil {
			return nil, vErr
		}
		_ = info
		if rmErr := os.Remove(endpoint); rmErr != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", endpoint, rmErr)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	// Set restrictive umask briefly around bind isn't thread-safe; chmod immediately after bind.
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: endpoint, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", endpoint, err)
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, fmt.Errorf("chmod socket %s: %w", endpoint, err)
	}
	// Ensure listener.Close() removes the socket file automatically.
	ln.SetUnlinkOnClose(true)

	return &unixListener{
		ln:       ln,
		endpoint: endpoint,
		euid:     os.Geteuid(),
	}, nil
}

func (l *unixListener) Endpoint() string {
	return l.endpoint
}

func (l *unixListener) Accept() (Conn, error) {
	for {
		conn, err := l.ln.AcceptUnix()
		if err != nil {
			return nil, err
		}
		peer, perr := extractPeerCredFromConn(conn)
		if perr != nil {
			_ = conn.Close()
			continue
		}
		if verr := ValidatePeer(peer, ExpectedIdentity{
			UID:      l.euid,
			CheckUID: true,
		}); verr != nil {
			_ = conn.Close()
			continue
		}
		return &unixConn{UnixConn: conn, peer: peer}, nil
	}
}

func (l *unixListener) Close() error {
	return l.ln.Close()
}

// Dial connects to the Unix domain socket at endpoint after verifying directory & socket ownership/permissions,
// then verifies the server process UID matches the current effective UID.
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

	dir := filepath.Dir(endpoint)
	if err := VerifySecureSocketDir(dir); err != nil {
		return nil, err
	}
	if err := validateExistingSocketFile(endpoint); err != nil {
		return nil, err
	}

	raw, err := net.DialTimeout("unix", endpoint, timeout)
	if err != nil {
		return nil, err
	}
	uconn, ok := raw.(*net.UnixConn)
	if !ok {
		_ = raw.Close()
		return nil, fmt.Errorf("unexpected connection type for %s", endpoint)
	}

	peer, perr := extractPeerCredFromConn(uconn)
	if perr != nil {
		_ = uconn.Close()
		return nil, perr
	}
	if verr := ValidatePeer(peer, ExpectedIdentity{
		UID:      os.Geteuid(),
		CheckUID: true,
	}); verr != nil {
		_ = uconn.Close()
		return nil, verr
	}
	return &unixConn{UnixConn: uconn, peer: peer}, nil
}

func extractPeerCredFromConn(conn *net.UnixConn) (PeerInfo, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return PeerInfo{}, fmt.Errorf("SyscallConn: %w", err)
	}
	var peer PeerInfo
	var credErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		peer, credErr = extractPeerCred(fd)
	})
	if ctrlErr != nil {
		return PeerInfo{}, ctrlErr
	}
	if credErr != nil {
		return PeerInfo{}, credErr
	}
	return peer, nil
}
