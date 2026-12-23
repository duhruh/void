package ipc

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// MaxFrameSize bounds every NDJSON IPC frame (64 KB).
	MaxFrameSize = 64 * 1024

	// TransportNamedPipe identifies Windows Named Pipe IPC.
	TransportNamedPipe = "named-pipe"
	// TransportUnixSocket identifies Unix Domain Socket IPC.
	TransportUnixSocket = "unix-socket"
)

// PeerInfo contains OS-verified credentials of the connected IPC peer.
type PeerInfo struct {
	PID       int    `json:"pid"`
	UID       int    `json:"uid,omitempty"`
	GID       int    `json:"gid,omitempty"`
	SID       string `json:"sid,omitempty"`
	HasUID    bool   `json:"-"`
	HasGID    bool   `json:"-"`
	Verified  bool   `json:"verified"`
	Transport string `json:"transport"`
}

// ExpectedIdentity describes the required peer identity for authorization.
type ExpectedIdentity struct {
	UID      int
	SID      string
	CheckUID bool
	CheckSID bool
}

// ErrUnauthorizedPeer indicates a peer credential verification failure.
var ErrUnauthorizedPeer = errors.New("unauthorized IPC peer")

// ErrFrameTooLarge indicates an IPC frame exceeded MaxFrameSize.
var ErrFrameTooLarge = errors.New("IPC frame exceeds maximum allowed size")

// Conn is an authenticated bidirectional IPC connection with verified peer info.
type Conn interface {
	io.ReadWriteCloser
	Peer() PeerInfo
}

// Listener accepts authenticated OS-native IPC connections.
type Listener interface {
	Accept() (Conn, error)
	Close() error
	Endpoint() string
}

// ValidatePeer verifies that the peer credentials satisfy expected identity rules.
// It fails closed when a required credential field is missing or unverified.
func ValidatePeer(peer PeerInfo, expected ExpectedIdentity) error {
	if !peer.Verified {
		return fmt.Errorf("%w: peer credentials not verified", ErrUnauthorizedPeer)
	}
	if peer.PID <= 0 {
		return fmt.Errorf("%w: invalid peer pid %d", ErrUnauthorizedPeer, peer.PID)
	}
	if expected.CheckUID {
		if !peer.HasUID {
			return fmt.Errorf("%w: missing peer uid", ErrUnauthorizedPeer)
		}
		if peer.UID != expected.UID {
			return fmt.Errorf("%w: peer uid %d does not match expected uid %d", ErrUnauthorizedPeer, peer.UID, expected.UID)
		}
	}
	if expected.CheckSID {
		if strings.TrimSpace(peer.SID) == "" {
			return fmt.Errorf("%w: missing peer sid", ErrUnauthorizedPeer)
		}
		if !strings.EqualFold(strings.TrimSpace(peer.SID), strings.TrimSpace(expected.SID)) {
			return fmt.Errorf("%w: peer sid %q does not match expected sid %q", ErrUnauthorizedPeer, peer.SID, expected.SID)
		}
	}
	return nil
}

// HashEndpointIdentity returns the first 16 lowercase hex characters of SHA-256(id).
// Must match TypeScript getGatekeeperEndpointPath() identically.
func HashEndpointIdentity(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])[:16]
}

// DeriveWindowsPipeName builds the deterministic Windows Named Pipe path for a user SID or lowercased username.
func DeriveWindowsPipeName(sidOrLowerUsername string) string {
	return `\\.\pipe\void-gatekeeper-` + HashEndpointIdentity(sidOrLowerUsername)
}

// DeriveWindowsEphemeralPipeName builds an ephemeral Windows Named Pipe path for --pinentry-only mode.
func DeriveWindowsEphemeralPipeName(pid int, randHex string) string {
	return fmt.Sprintf(`\\.\pipe\void-gatekeeper-ephemeral-%d-%s`, pid, randHex)
}

// MaxUnixSocketDirLen caps the Unix socket runtime directory length so socket paths
// stay well under macOS's 104-byte sockaddr_un.sun_path limit (103 chars + NUL).
const MaxUnixSocketDirLen = 64

// DeriveUnixSocketDir returns the runtime directory for the Gatekeeper Unix socket.
// When the candidate directory exceeds MaxUnixSocketDirLen (e.g. macOS /var/folders/.../T),
// it falls back to /tmp/void-gk-<uid>.
func DeriveUnixSocketDir(xdgRuntimeDir string, tempDir string, uid int) string {
	var dir string
	if strings.TrimSpace(xdgRuntimeDir) != "" {
		dir = filepath.Join(strings.TrimSpace(xdgRuntimeDir), "void-gatekeeper")
	} else {
		dir = filepath.Join(tempDir, fmt.Sprintf("void-gatekeeper-%d", uid))
	}
	if len(dir) > MaxUnixSocketDirLen {
		return filepath.Join("/tmp", fmt.Sprintf("void-gk-%d", uid))
	}
	return dir
}

// DeriveUnixSocketPath returns the runtime dir and deterministic socket path for Unix systems.
func DeriveUnixSocketPath(xdgRuntimeDir string, tempDir string, uid int) (string, string) {
	dir := DeriveUnixSocketDir(xdgRuntimeDir, tempDir, uid)
	return dir, filepath.Join(dir, "gatekeeper.sock")
}

// DeriveUnixEphemeralSocketPath returns a short ephemeral Unix socket path for --pinentry-only mode.
func DeriveUnixEphemeralSocketPath(xdgRuntimeDir string, tempDir string, uid int, pid int, randHex string) string {
	dir := DeriveUnixSocketDir(xdgRuntimeDir, tempDir, uid)
	return filepath.Join(dir, fmt.Sprintf("gk-%d-%s.sock", pid, randHex))
}

// RandomHex returns n random bytes hex-encoded (2*n characters).
func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ValidateUnixSocketDirChecks validates directory metadata without OS-specific syscalls
// so symlink, ownership, and permission checks are unit-testable on every platform.
func ValidateUnixSocketDirChecks(isSymlink bool, isDir bool, mode os.FileMode, ownerUID uint32, expectedUID uint32) error {
	if isSymlink {
		return fmt.Errorf("%w: socket directory must not be a symlink", ErrUnauthorizedPeer)
	}
	if !isDir {
		return fmt.Errorf("%w: socket path parent is not a directory", ErrUnauthorizedPeer)
	}
	if ownerUID != expectedUID {
		return fmt.Errorf("%w: socket directory owner uid %d does not match expected uid %d", ErrUnauthorizedPeer, ownerUID, expectedUID)
	}
	if mode.Perm()&0o077 != 0 {
		return fmt.Errorf("%w: socket directory permissions %04o are too permissive (must be 0700)", ErrUnauthorizedPeer, mode.Perm())
	}
	return nil
}

// ValidateUnixSocketFileChecks validates socket file metadata (no symlinks, socket type, owner, 0600 perms).
func ValidateUnixSocketFileChecks(isSymlink bool, isSocket bool, mode os.FileMode, ownerUID uint32, expectedUID uint32) error {
	if isSymlink {
		return fmt.Errorf("%w: socket file must not be a symlink", ErrUnauthorizedPeer)
	}
	if !isSocket {
		return fmt.Errorf("%w: endpoint path is not a Unix domain socket", ErrUnauthorizedPeer)
	}
	if ownerUID != expectedUID {
		return fmt.Errorf("%w: socket file owner uid %d does not match expected uid %d", ErrUnauthorizedPeer, ownerUID, expectedUID)
	}
	if mode.Perm()&0o077 != 0 {
		return fmt.Errorf("%w: socket file permissions %04o are too permissive (must be 0600)", ErrUnauthorizedPeer, mode.Perm())
	}
	return nil
}

// ZeroBytes overwrites a byte slice with zeros in place.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// WriteFrame marshals msg as a single newline-delimited JSON frame and writes it to w.
func WriteFrame(w io.Writer, msg any) error {
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	defer ZeroBytes(payload)

	if len(payload) > MaxFrameSize {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(payload))
	}

	frame := make([]byte, len(payload)+1)
	copy(frame, payload)
	frame[len(payload)] = '\n'
	defer ZeroBytes(frame)

	_, err = w.Write(frame)
	return err
}

// ReadFrameBytes reads a single newline-terminated frame up to MaxFrameSize bytes.
func ReadFrameBytes(r *bufio.Reader) ([]byte, error) {
	buf := make([]byte, 0, 256)
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > MaxFrameSize+1 {
			ZeroBytes(buf)
			return nil, ErrFrameTooLarge
		}
		buf = append(buf, chunk...)
		if err == nil {
			// Trim trailing CR/LF
			for len(buf) > 0 && (buf[len(buf)-1] == '\n' || buf[len(buf)-1] == '\r') {
				buf = buf[:len(buf)-1]
			}
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			for len(buf) > 0 && (buf[len(buf)-1] == '\n' || buf[len(buf)-1] == '\r') {
				buf = buf[:len(buf)-1]
			}
			return buf, nil
		}
		ZeroBytes(buf)
		return nil, err
	}
}

// ReadFrame reads a single NDJSON frame bounded by MaxFrameSize and unmarshals it into out.
func ReadFrame(r *bufio.Reader, out any) error {
	line, err := ReadFrameBytes(r)
	if err != nil {
		return err
	}
	defer ZeroBytes(line)
	if len(line) == 0 {
		return errors.New("empty IPC frame")
	}
	return json.Unmarshal(line, out)
}

// RoundTrip dials endpoint, sends req as NDJSON, reads one NDJSON frame into resp, and closes the connection.
func RoundTrip(endpoint string, timeout time.Duration, req any, resp any) error {
	conn, err := Dial(endpoint, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := WriteFrame(conn, req); err != nil {
		return err
	}
	if resp == nil {
		return nil
	}
	reader := bufio.NewReaderSize(conn, 4096)
	return ReadFrame(reader, resp)
}
