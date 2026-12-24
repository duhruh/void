package ptyrun

import (
	"bytes"
	"encoding/json"
	"io"
	"runtime"
	"strings"
	"testing"
)

func TestRunEchoCommand(t *testing.T) {
	var args []string
	if runtime.GOOS == "windows" {
		args = []string{"cmd.exe", "/c", "echo hello-pty"}
	} else {
		args = []string{"sh", "-c", "echo hello-pty"}
	}

	var stdout bytes.Buffer
	pr, pw := io.Pipe()
	defer pw.Close()
	code := Run(args, pr, &stdout)
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d; output=%s", code, stdout.String())
	}

	var sawHello bool
	var sawExit bool
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		if line == "" {
			continue
		}
		var msg OutMsg
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			t.Fatalf("invalid json line %q: %v", line, err)
		}
		if msg.Type == "output" && strings.Contains(msg.Data, "hello-pty") {
			sawHello = true
		}
		if msg.Type == "exit" {
			sawExit = true
			if msg.Code != 0 {
				t.Fatalf("expected exit msg code 0, got %d (err=%s)", msg.Code, msg.Error)
			}
		}
	}

	if !sawHello {
		t.Fatalf("expected output containing hello-pty, got:\n%s", stdout.String())
	}
	if !sawExit {
		t.Fatalf("expected exit frame, got:\n%s", stdout.String())
	}
}
