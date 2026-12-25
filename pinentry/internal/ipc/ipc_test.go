package ipc

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEndpointDerivation(t *testing.T) {
	sid := "S-1-5-21-3623811015-3361044348-30300820-1013"
	pipe := DeriveWindowsPipeName(sid)
	if !strings.HasPrefix(pipe, `\\.\pipe\void-gatekeeper-`) {
		t.Fatalf("unexpected pipe name: %s", pipe)
	}
	suffix := strings.TrimPrefix(pipe, `\\.\pipe\void-gatekeeper-`)
	if len(suffix) != 16 {
		t.Fatalf("expected 16-char hash suffix, got %d (%q)", len(suffix), suffix)
	}
	if got := DeriveWindowsPipeName(sid); got != pipe {
		t.Fatalf("expected deterministic pipe name, got %q vs %q", got, pipe)
	}

	eph := DeriveWindowsEphemeralPipeName(1234, "abcdef01")
	if eph != `\\.\pipe\void-gatekeeper-ephemeral-1234-abcdef01` {
		t.Fatalf("unexpected ephemeral pipe: %s", eph)
	}

	dir1, sock1 := DeriveUnixSocketPath("/run/user/1000", "/tmp", 1000)
	if dir1 != filepath.Join("/run/user/1000", "void-gatekeeper") {
		t.Fatalf("unexpected XDG socket dir: %s", dir1)
	}
	if sock1 != filepath.Join(dir1, "gatekeeper.sock") {
		t.Fatalf("unexpected XDG socket path: %s", sock1)
	}

	dir2, sock2 := DeriveUnixSocketPath("", "/tmp", 1000)
	if dir2 != filepath.Join("/tmp", "void-gatekeeper-1000") {
		t.Fatalf("unexpected fallback socket dir: %s", dir2)
	}
	if sock2 != filepath.Join(dir2, "gatekeeper.sock") {
		t.Fatalf("unexpected fallback socket path: %s", sock2)
	}

	// Long macOS /var/folders/.../T temp dirs must fall back to /tmp/void-gk-<uid>
	// so socket paths stay well below macOS's 104-byte sockaddr_un.sun_path limit.
	macTmp := "/var/folders/kl/lhh6k5f533nfshpqxfwsbm7r0000gn/T"
	macDir, macSock := DeriveUnixSocketPath("", macTmp, 501)
	if macDir != filepath.Join("/tmp", "void-gk-501") {
		t.Fatalf("expected short macOS fallback dir, got %s", macDir)
	}
	if len(macSock) > 100 {
		t.Fatalf("expected macOS default socket path <= 100 bytes, got %d (%s)", len(macSock), macSock)
	}
	macEph := DeriveUnixEphemeralSocketPath("", macTmp, 501, 123456, "abcdef01")
	if !strings.HasPrefix(macEph, macDir) || len(macEph) > 100 {
		t.Fatalf("expected macOS ephemeral socket path in %s with len <= 100, got %d (%s)", macDir, len(macEph), macEph)
	}
}

func TestFramingAndOversizedRejection(t *testing.T) {
	var buf bytes.Buffer
	in := map[string]any{"action": "getpin", "title": "Void"}
	if err := WriteFrame(&buf, in); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	var out map[string]any
	if err := ReadFrame(bufio.NewReader(&buf), &out); err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if out["action"] != "getpin" || out["title"] != "Void" {
		t.Fatalf("unexpected decoded frame: %+v", out)
	}

	// Oversized write must fail.
	huge := map[string]string{"data": strings.Repeat("A", MaxFrameSize+100)}
	var hugeBuf bytes.Buffer
	if err := WriteFrame(&hugeBuf, huge); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge on write, got %v", err)
	}

	// Oversized read must fail.
	rawHuge := append([]byte(`{"data":"`+strings.Repeat("B", MaxFrameSize+100)+`"}`), '\n')
	var dummy map[string]any
	if err := ReadFrame(bufio.NewReader(bytes.NewReader(rawHuge)), &dummy); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge on read, got %v", err)
	}
}

func TestValidatePeerAuthRejection(t *testing.T) {
	// Matching UID succeeds.
	okUID := PeerInfo{PID: 42, UID: 1000, HasUID: true, Verified: true, Transport: TransportUnixSocket}
	if err := ValidatePeer(okUID, ExpectedIdentity{UID: 1000, CheckUID: true}); err != nil {
		t.Fatalf("expected matching UID to pass, got %v", err)
	}

	// Mismatched UID rejected.
	badUID := PeerInfo{PID: 42, UID: 1001, HasUID: true, Verified: true, Transport: TransportUnixSocket}
	if err := ValidatePeer(badUID, ExpectedIdentity{UID: 1000, CheckUID: true}); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected ErrUnauthorizedPeer for mismatched UID, got %v", err)
	}

	// Missing UID fails closed.
	missingUID := PeerInfo{PID: 42, HasUID: false, Verified: true, Transport: TransportUnixSocket}
	if err := ValidatePeer(missingUID, ExpectedIdentity{UID: 1000, CheckUID: true}); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected ErrUnauthorizedPeer for missing UID, got %v", err)
	}

	// Matching SID succeeds (case-insensitive).
	okSID := PeerInfo{PID: 99, SID: "S-1-5-21-100", Verified: true, Transport: TransportNamedPipe}
	if err := ValidatePeer(okSID, ExpectedIdentity{SID: "s-1-5-21-100", CheckSID: true}); err != nil {
		t.Fatalf("expected matching SID to pass, got %v", err)
	}

	// Mismatched SID rejected.
	badSID := PeerInfo{PID: 99, SID: "S-1-5-21-999", Verified: true, Transport: TransportNamedPipe}
	if err := ValidatePeer(badSID, ExpectedIdentity{SID: "S-1-5-21-100", CheckSID: true}); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected ErrUnauthorizedPeer for mismatched SID, got %v", err)
	}

	// Unverified peer rejected.
	unverified := PeerInfo{PID: 99, SID: "S-1-5-21-100", Verified: false, Transport: TransportNamedPipe}
	if err := ValidatePeer(unverified, ExpectedIdentity{SID: "S-1-5-21-100", CheckSID: true}); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected ErrUnauthorizedPeer for unverified peer, got %v", err)
	}

	// Invalid PID rejected.
	zeroPID := PeerInfo{PID: 0, UID: 1000, HasUID: true, Verified: true, Transport: TransportUnixSocket}
	if err := ValidatePeer(zeroPID, ExpectedIdentity{UID: 1000, CheckUID: true}); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected ErrUnauthorizedPeer for pid 0, got %v", err)
	}
}

func TestValidateUnixSocketChecks(t *testing.T) {
	if err := ValidateUnixSocketDirChecks(false, true, 0o700, 1000, 1000); err != nil {
		t.Fatalf("expected valid 0700 dir to pass, got %v", err)
	}
	if err := ValidateUnixSocketDirChecks(true, true, 0o700, 1000, 1000); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected symlink dir rejected, got %v", err)
	}
	if err := ValidateUnixSocketDirChecks(false, true, 0o755, 1000, 1000); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected 0755 dir rejected, got %v", err)
	}
	if err := ValidateUnixSocketDirChecks(false, true, 0o700, 0, 1000); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected wrong-owner dir rejected, got %v", err)
	}
	if err := ValidateUnixSocketFileChecks(false, true, 0o600, 1000, 1000); err != nil {
		t.Fatalf("expected valid 0600 socket to pass, got %v", err)
	}
	if err := ValidateUnixSocketFileChecks(true, true, 0o600, 1000, 1000); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected symlink socket rejected, got %v", err)
	}
	if err := ValidateUnixSocketFileChecks(false, true, 0o660, 1000, 1000); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected 0660 socket rejected, got %v", err)
	}
	if err := ValidateUnixSocketFileChecks(false, false, 0o600, 1000, 1000); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("expected non-socket file rejected, got %v", err)
	}
}

func TestEndToEndAuthenticatedIPC(t *testing.T) {
	endpoint, err := EphemeralEndpoint()
	if err != nil {
		t.Fatalf("EphemeralEndpoint failed: %v", err)
	}

	ln, err := Listen(endpoint)
	if err != nil {
		t.Fatalf("Listen(%s) failed: %v", endpoint, err)
	}
	defer ln.Close()

	type testMsg struct {
		Action string `json:"action"`
		Echo   string `json:"echo,omitempty"`
		OK     bool   `json:"ok,omitempty"`
	}

	peerCh := make(chan PeerInfo, 1)
	errCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		defer conn.Close()
		peerCh <- conn.Peer()

		var req testMsg
		if rerr := ReadFrame(bufio.NewReader(conn), &req); rerr != nil {
			errCh <- rerr
			return
		}
		if werr := WriteFrame(conn, testMsg{OK: true, Echo: req.Action}); werr != nil {
			errCh <- werr
			return
		}
		errCh <- nil
	}()

	conn, err := Dial(endpoint, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial(%s) failed: %v", endpoint, err)
	}
	defer conn.Close()

	serverPeer := conn.Peer()
	if !serverPeer.Verified || serverPeer.PID != os.Getpid() {
		t.Fatalf("unexpected server peer: %+v (want pid %d)", serverPeer, os.Getpid())
	}
	if runtime.GOOS == "windows" {
		if serverPeer.Transport != TransportNamedPipe || serverPeer.SID == "" {
			t.Fatalf("expected verified named-pipe SID, got %+v", serverPeer)
		}
	} else {
		if serverPeer.Transport != TransportUnixSocket || !serverPeer.HasUID || serverPeer.UID != os.Geteuid() {
			t.Fatalf("expected verified unix-socket UID, got %+v", serverPeer)
		}
	}

	if err := WriteFrame(conn, testMsg{Action: "ping"}); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	var resp testMsg
	if err := ReadFrame(bufio.NewReader(conn), &resp); err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if !resp.OK || resp.Echo != "ping" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	clientPeer := <-peerCh
	if !clientPeer.Verified || clientPeer.PID != os.Getpid() {
		t.Fatalf("unexpected client peer on server: %+v (want pid %d)", clientPeer, os.Getpid())
	}
	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("server error: %v", srvErr)
	}
}

func TestServerClosePreservesUnreadResponse(t *testing.T) {
	var endpoint string
	if runtime.GOOS == "windows" {
		endpoint = DeriveWindowsEphemeralPipeName(os.Getpid(), "closeflush-"+RandomHex(4))
	} else {
		endpoint = filepath.Join(t.TempDir(), "closeflush.sock")
	}

	ln, err := Listen(endpoint)
	if err != nil {
		t.Fatalf("Listen(%s) failed: %v", endpoint, err)
	}
	defer ln.Close()

	type testMsg struct {
		Action string `json:"action,omitempty"`
		Echo   string `json:"echo,omitempty"`
		OK     bool   `json:"ok,omitempty"`
	}

	srvDone := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			srvDone <- acceptErr
			return
		}
		var req testMsg
		if rerr := ReadFrame(bufio.NewReader(conn), &req); rerr != nil {
			_ = conn.Close()
			srvDone <- rerr
			return
		}
		if werr := WriteFrame(conn, testMsg{OK: true, Echo: req.Action}); werr != nil {
			_ = conn.Close()
			srvDone <- werr
			return
		}
		// Immediately close without flushing/sleeping; client must still read the response.
		_ = conn.Close()
		srvDone <- nil
	}()

	conn, err := Dial(endpoint, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial(%s) failed: %v", endpoint, err)
	}
	defer conn.Close()

	if err := WriteFrame(conn, testMsg{Action: "origin_report"}); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}

	// Wait for the server to write the response and close its handle.
	if srvErr := <-srvDone; srvErr != nil {
		t.Fatalf("server error: %v", srvErr)
	}
	time.Sleep(50 * time.Millisecond)

	var resp testMsg
	if err := ReadFrame(bufio.NewReader(conn), &resp); err != nil {
		t.Fatalf("client ReadFrame after server Close failed: %v", err)
	}
	if !resp.OK || resp.Echo != "origin_report" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
