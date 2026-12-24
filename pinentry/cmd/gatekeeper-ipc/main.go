package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"void-pinentry/internal/ipc"
	"void-pinentry/internal/ptyrun"
)

type bridgeReady struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

type bridgeRequest struct {
	Type    string          `json:"type"`
	ConnID  string          `json:"connId"`
	Peer    ipc.PeerInfo    `json:"peer"`
	Payload json.RawMessage `json:"payload"`
}

type bridgeResponse struct {
	Type    string          `json:"type"`
	ConnID  string          `json:"connId"`
	Payload json.RawMessage `json:"payload"`
}

func randomConnID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "--pty" {
		cmdArgs := os.Args[2:]
		if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
			cmdArgs = cmdArgs[1:]
		}
		os.Exit(ptyrun.Run(cmdArgs, os.Stdin, os.Stdout))
	}

	endpoint := ""
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "--endpoint=") {
			endpoint = strings.TrimSpace(strings.TrimPrefix(arg, "--endpoint="))
		} else if arg == "--version" || arg == "-v" {
			fmt.Println("void-gatekeeper-ipc")
			return
		}
	}

	if endpoint == "" {
		var err error
		endpoint, err = ipc.DefaultEndpoint()
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to derive gatekeeper endpoint: %v\n", err)
			os.Exit(1)
		}
	}

	ln, err := ipc.Listen(endpoint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to listen on %s: %v\n", endpoint, err)
		os.Exit(1)
	}
	defer ln.Close()

	var stdoutMu sync.Mutex
	writeStdout := func(msg any) error {
		stdoutMu.Lock()
		defer stdoutMu.Unlock()
		return ipc.WriteFrame(os.Stdout, msg)
	}

	if err := writeStdout(bridgeReady{Type: "ready", Endpoint: ln.Endpoint()}); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write ready frame: %v\n", err)
		os.Exit(1)
	}

	var pendingMu sync.Mutex
	pending := make(map[string]chan json.RawMessage)

	// Read responses from parent Electron process on stdin.
	go func() {
		reader := bufio.NewReaderSize(os.Stdin, 4096)
		for {
			var resp bridgeResponse
			if err := ipc.ReadFrame(reader, &resp); err != nil {
				if err == io.EOF {
					_ = ln.Close()
					return
				}
				continue
			}
			if resp.Type != "response" || resp.ConnID == "" {
				continue
			}
			pendingMu.Lock()
			ch, ok := pending[resp.ConnID]
			if ok {
				delete(pending, resp.ConnID)
			}
			pendingMu.Unlock()
			if ok {
				ch <- resp.Payload
				close(ch)
			}
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn, writeStdout, &pendingMu, pending)
	}
}

func handleConn(
	conn ipc.Conn,
	writeStdout func(any) error,
	pendingMu *sync.Mutex,
	pending map[string]chan json.RawMessage,
) {
	defer conn.Close()

	reader := bufio.NewReaderSize(conn, 4096)
	rawPayload, err := ipc.ReadFrameBytes(reader)
	if err != nil {
		_ = ipc.WriteFrame(conn, map[string]any{
			"ok":           false,
			"errorCode":    83886179,
			"errorMessage": "Invalid IPC request",
		})
		return
	}
	defer ipc.ZeroBytes(rawPayload)

	if !json.Valid(rawPayload) {
		_ = ipc.WriteFrame(conn, map[string]any{
			"ok":           false,
			"errorCode":    83886179,
			"errorMessage": "Invalid JSON",
		})
		return
	}

	connID := randomConnID()
	respCh := make(chan json.RawMessage, 1)

	pendingMu.Lock()
	pending[connID] = respCh
	pendingMu.Unlock()

	if err := writeStdout(bridgeRequest{
		Type:    "request",
		ConnID:  connID,
		Peer:    conn.Peer(),
		Payload: json.RawMessage(rawPayload),
	}); err != nil {
		pendingMu.Lock()
		delete(pending, connID)
		pendingMu.Unlock()
		return
	}

	respPayload, ok := <-respCh
	if !ok || len(respPayload) == 0 {
		_ = ipc.WriteFrame(conn, map[string]any{
			"ok":           false,
			"errorCode":    83886179,
			"errorMessage": "Bridge closed",
		})
		return
	}
	defer ipc.ZeroBytes(respPayload)

	if len(respPayload) > ipc.MaxFrameSize {
		_ = ipc.WriteFrame(conn, map[string]any{
			"ok":           false,
			"errorCode":    83886179,
			"errorMessage": "Response too large",
		})
		return
	}

	frame := make([]byte, len(respPayload)+1)
	copy(frame, respPayload)
	frame[len(respPayload)] = '\n'
	defer ipc.ZeroBytes(frame)
	_, _ = conn.Write(frame)
}
