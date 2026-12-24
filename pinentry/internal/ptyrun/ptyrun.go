package ptyrun

import (
	"bufio"
	"encoding/json"
	"io"
	"sync"
)

// OutMsg is emitted as a JSON line on stdout.
type OutMsg struct {
	Type  string `json:"type"`
	Data  string `json:"data,omitempty"`
	Code  int    `json:"code"`
	Error string `json:"error,omitempty"`
}

// InMsg is accepted as a JSON line on stdin.
type InMsg struct {
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
}

// Session represents a hidden pseudo-terminal process.
type Session interface {
	io.ReadWriteCloser
	Wait() (int, error)
	Kill() error
	// ClosePseudo flushes/closes the PTY master side so the output reader drains buffered data and sees EOF.
	ClosePseudo()
}

// Run bridges a hidden PTY child process to JSON-line stdin/stdout streams.
func Run(args []string, stdin io.Reader, stdout io.Writer) int {
	var outMu sync.Mutex
	emit := func(msg OutMsg) {
		b, err := json.Marshal(msg)
		if err != nil {
			return
		}
		b = append(b, '\n')
		outMu.Lock()
		_, _ = stdout.Write(b)
		outMu.Unlock()
	}

	if len(args) == 0 {
		emit(OutMsg{Type: "exit", Code: 1, Error: "missing command for --pty"})
		return 1
	}

	sess, err := startSession(args[0], args[1:], 120, 30)
	if err != nil {
		emit(OutMsg{Type: "exit", Code: 1, Error: err.Error()})
		return 1
	}

	done := make(chan struct{})
	var closeOnce sync.Once
	closeDone := func() {
		closeOnce.Do(func() { close(done) })
	}

	// Pump PTY output -> JSON stdout.
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 4096)
		for {
			n, rerr := sess.Read(buf)
			if n > 0 {
				emit(OutMsg{Type: "output", Data: string(buf[:n])})
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Pump JSON stdin -> PTY input / kill.
	go func() {
		scanner := bufio.NewScanner(stdin)
		scanner.Buffer(make([]byte, 1024), 256*1024)
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			var msg InMsg
			if err := json.Unmarshal(line, &msg); err != nil {
				continue
			}
			switch msg.Type {
			case "input":
				if len(msg.Data) > 0 {
					_, _ = sess.Write([]byte(msg.Data))
				}
			case "kill":
				_ = sess.Kill()
				return
			}
		}
		// Parent closed stdin — terminate child so it doesn't leak.
		select {
		case <-done:
			return
		default:
			_ = sess.Kill()
		}
	}()

	exitCode, waitErr := sess.Wait()
	closeDone()
	// Close the pseudo-console first so buffered output flushes to the read pipe and EOF is signaled.
	sess.ClosePseudo()
	<-outDone
	_ = sess.Close()

	exitMsg := OutMsg{Type: "exit", Code: exitCode}
	if waitErr != nil && exitCode == 0 {
		exitMsg.Code = 1
		exitMsg.Error = waitErr.Error()
	} else if waitErr != nil {
		exitMsg.Error = waitErr.Error()
	}
	emit(exitMsg)
	return exitMsg.Code
}
