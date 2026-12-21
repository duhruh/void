package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mockHandler struct {
	getPinFn  func(s *SessionState) PromptResult
	confirmFn func(s *SessionState) PromptResult
	messageFn func(s *SessionState) PromptResult
	closed    bool
}

func (m *mockHandler) GetPin(s *SessionState) PromptResult {
	if m.getPinFn != nil {
		return m.getPinFn(s)
	}
	return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Operation cancelled"}
}

func (m *mockHandler) Confirm(s *SessionState) PromptResult {
	if m.confirmFn != nil {
		return m.confirmFn(s)
	}
	return PromptResult{OK: true}
}

func (m *mockHandler) Message(s *SessionState) PromptResult {
	if m.messageFn != nil {
		return m.messageFn(s)
	}
	return PromptResult{OK: true}
}

func (m *mockHandler) Close() {
	m.closed = true
}

func TestPercentEncodeDecode(t *testing.T) {
	cases := []struct {
		decoded string
		encoded string
	}{
		{"hello world", "hello world"},
		{"line1\nline2", "line1%0Aline2"},
		{"100% pure\r\n", "100%25 pure%0D%0A"},
		{"p@ss%word\x00end", "p@ss%25word%00end"},
		{"café🔑", "café🔑"},
	}

	for _, tc := range cases {
		if got := PercentEncode(tc.decoded); got != tc.encoded {
			t.Errorf("PercentEncode(%q) = %q, want %q", tc.decoded, got, tc.encoded)
		}
		if got := PercentDecode(tc.encoded); got != tc.decoded {
			t.Errorf("PercentDecode(%q) = %q, want %q", tc.encoded, got, tc.decoded)
		}
	}
}

func TestAssuanLoopFullSession(t *testing.T) {
	attempts := 0
	var capturedTitles []string
	var capturedDescs []string
	var capturedErrors []string

	handler := &mockHandler{
		getPinFn: func(s *SessionState) PromptResult {
			attempts++
			capturedTitles = append(capturedTitles, s.Title)
			capturedDescs = append(capturedDescs, s.Desc)
			capturedErrors = append(capturedErrors, s.Error)
			switch attempts {
			case 1:
				return PromptResult{OK: true, Pin: "s3cr%et\npass"}
			case 2:
				return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Operation cancelled"}
			default:
				return PromptResult{OK: true, Pin: "ok"}
			}
		},
		confirmFn: func(s *SessionState) PromptResult {
			if s.NotOkLabel != "" {
				return PromptResult{OK: false, ErrorCode: ErrNotConfirmed, ErrorMessage: "Not confirmed"}
			}
			return PromptResult{OK: true}
		},
		messageFn: func(s *SessionState) PromptResult {
			return PromptResult{OK: true}
		},
	}

	input := strings.Join([]string{
		"OPTION display=:0",
		"GETINFO flavor",
		"GETINFO version",
		"SETTITLE Void Test",
		"SETDESC Enter key%0A\"Alice <alice@example.com>\"",
		"SETPROMPT Passphrase:",
		"GETPIN",
		"SETERROR Bad Passphrase (try 2 of 3)",
		"GETPIN",
		"CONFIRM",
		"SETNOTOK No",
		"CONFIRM",
		"MESSAGE Done",
		"RESET",
		"NOP",
		"GETINFO unknown_key",
		"BYE",
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := RunAssuanLoop(strings.NewReader(input), &out, handler, "1.2.3"); err != nil {
		t.Fatalf("RunAssuanLoop returned error: %v", err)
	}
	if !handler.closed {
		t.Errorf("expected handler.Close() to be called")
	}

	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	joined := strings.Join(lines, "\n")

	wantContains := []string{
		"OK Pleased to meet you",
		"D void",
		"D 1.2.3",
		"D s3cr%25et%0Apass",
		"ERR 83886179 Operation cancelled <Pinentry>",
		"ERR 83886357 Not confirmed <Pinentry>",
		"ERR 536871187 Unknown command <Pinentry>",
		"OK closing connection",
	}
	for _, want := range wantContains {
		if !strings.Contains(joined, want) {
			t.Errorf("output missing %q\nFull output:\n%s", want, joined)
		}
	}

	if attempts != 2 {
		t.Fatalf("expected 2 getpin attempts, got %d", attempts)
	}
	if capturedTitles[0] != "Void Test" {
		t.Errorf("unexpected title: %q", capturedTitles[0])
	}
	if capturedDescs[0] != "Enter key\n\"Alice <alice@example.com>\"" {
		t.Errorf("unexpected desc: %q", capturedDescs[0])
	}
	if capturedErrors[0] != "" || capturedErrors[1] != "Bad Passphrase (try 2 of 3)" {
		t.Errorf("unexpected errors: %+v", capturedErrors)
	}
}

func TestVoidClientConnectsToMockServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	token := "test-secret-token-123"

	receivedCh := make(chan ipcRequest, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadBytes('\n')
		if err != nil {
			return
		}
		var req ipcRequest
		_ = json.Unmarshal(line, &req)
		receivedCh <- req
		resp, _ := json.Marshal(PromptResult{OK: true, Pin: "hunter2"})
		_, _ = conn.Write(append(resp, '\n'))
	}()

	tmpDir := t.TempDir()
	rtBytes, _ := json.Marshal(RuntimeInfo{Port: port, Token: token, PID: os.Getpid()})
	if err := os.WriteFile(filepath.Join(tmpDir, "pinentry-runtime.json"), rtBytes, 0600); err != nil {
		t.Fatalf("write runtime json: %v", err)
	}
	metaBytes, _ := json.Marshal(PinentryMeta{AutoLaunch: false})
	_ = os.WriteFile(filepath.Join(tmpDir, "pinentry-meta.json"), metaBytes, 0600)

	client := NewVoidClient(tmpDir)
	state := newSessionState()
	state.Options["display"] = ":0"
	state.Title = "Unlock"
	state.Desc = "Test Key"
	state.Prompt = "PIN:"
	res := client.GetPin(state)

	if !res.OK || res.Pin != "hunter2" {
		t.Fatalf("unexpected result: %+v", res)
	}
	req := <-receivedCh
	if req.Token != token || req.Action != "getpin" || req.Title != "Unlock" || req.Desc != "Test Key" || req.Prompt != "PIN:" {
		t.Errorf("unexpected IPC request: %+v", req)
	}
}

func TestRunUninstallCleanup(t *testing.T) {
	// Case 1: restores previous pinentry when it exists on disk
	configDir := t.TempDir()
	gnupgDir := t.TempDir()

	prevExe := filepath.Join(t.TempDir(), "old-pinentry.exe")
	if err := os.WriteFile(prevExe, []byte("stub"), 0755); err != nil {
		t.Fatal(err)
	}
	metaBytes, _ := json.Marshal(PinentryMeta{PreviousPinentry: prevExe})
	if err := os.WriteFile(filepath.Join(configDir, "pinentry-meta.json"), metaBytes, 0600); err != nil {
		t.Fatal(err)
	}

	confPath := filepath.Join(gnupgDir, "gpg-agent.conf")
	origWithBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte("default-cache-ttl 600\n# Managed by Void\npinentry-program C:\\Users\\Me\\AppData\\Local\\Void\\pinentry\\pinentry-void.exe\nenable-ssh-support\n")...)
	if err := os.WriteFile(confPath, origWithBOM, 0600); err != nil {
		t.Fatal(err)
	}

	if err := RunUninstallCleanup(configDir, gnupgDir); err != nil {
		t.Fatalf("RunUninstallCleanup failed: %v", err)
	}
	gotBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(gotBytes, []byte{0xEF, 0xBB, 0xBF}) {
		t.Errorf("expected no UTF-8 BOM in rewritten gpg-agent.conf")
	}
	got := string(gotBytes)
	if !strings.Contains(got, "default-cache-ttl 600") || !strings.Contains(got, "enable-ssh-support") {
		t.Errorf("unrelated lines lost: %q", got)
	}
	if !strings.Contains(got, "pinentry-program "+prevExe) {
		t.Errorf("expected previous pinentry restored, got: %q", got)
	}

	// Case 2: removes Void line and comment when no previous pinentry exists
	configDir2 := t.TempDir()
	gnupgDir2 := t.TempDir()
	confPath2 := filepath.Join(gnupgDir2, "gpg-agent.conf")
	orig2 := "default-cache-ttl 600\n# Managed by Void\npinentry-program /home/user/.local/bin/pinentry-void\n"
	if err := os.WriteFile(confPath2, []byte(orig2), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RunUninstallCleanup(configDir2, gnupgDir2); err != nil {
		t.Fatalf("RunUninstallCleanup case 2 failed: %v", err)
	}
	got2, _ := os.ReadFile(confPath2)
	if strings.Contains(string(got2), "pinentry-void") || strings.Contains(string(got2), "Managed by Void") {
		t.Errorf("expected Void pinentry lines removed, got: %q", string(got2))
	}
	if !strings.Contains(string(got2), "default-cache-ttl 600") {
		t.Errorf("expected unrelated line preserved, got: %q", string(got2))
	}
}
