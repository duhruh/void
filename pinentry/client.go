package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// RuntimeInfo is written by Void's pinentry IPC server.
type RuntimeInfo struct {
	Port  int    `json:"port"`
	Token string `json:"token"`
	PID   int    `json:"pid"`
}

// PinentryMeta is written by Void so pinentry-void knows how to auto-launch Void or fall back.
type PinentryMeta struct {
	VoidExePath      string   `json:"voidExePath"`
	VoidAppArgs      []string `json:"voidAppArgs"`
	AutoLaunch       bool     `json:"autoLaunch"`
	PreviousPinentry string   `json:"previousPinentry"`
}

type ipcRequest struct {
	Token        string `json:"token"`
	Action       string `json:"action"`
	Title        string `json:"title,omitempty"`
	Desc         string `json:"desc,omitempty"`
	Prompt       string `json:"prompt,omitempty"`
	Error        string `json:"error,omitempty"`
	OkLabel      string `json:"okLabel,omitempty"`
	CancelLabel  string `json:"cancelLabel,omitempty"`
	NotOkLabel   string `json:"notOkLabel,omitempty"`
	RepeatPrompt string `json:"repeatPrompt,omitempty"`
	RepeatError  string `json:"repeatError,omitempty"`
	QualityBar   string `json:"qualityBar,omitempty"`
	KeyInfo      string `json:"keyInfo,omitempty"`
}

// GetVoidConfigDir mirrors src/main/config.ts getConfigPath() directory.
func GetVoidConfigDir() string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "Void")
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		return filepath.Join(appData, "Void")
	default:
		configHome := os.Getenv("XDG_CONFIG_HOME")
		if configHome == "" {
			configHome = filepath.Join(home, ".config")
		}
		return filepath.Join(configHome, "Void")
	}
}

// VoidClient implements Handler by communicating with Void's local TCP IPC server.
type VoidClient struct {
	configDir            string
	ephemeralRuntime     *RuntimeInfo
	ephemeralRuntimePath string
	launchTimeout        time.Duration
}

// NewVoidClient creates a VoidClient for the given Void config directory.
func NewVoidClient(configDir string) *VoidClient {
	return &VoidClient{
		configDir:     configDir,
		launchTimeout: 8 * time.Second,
	}
}

func (c *VoidClient) GetPin(state *SessionState) PromptResult {
	return c.sendPrompt(state, "getpin", "GETPIN")
}

func (c *VoidClient) Confirm(state *SessionState) PromptResult {
	return c.sendPrompt(state, "confirm", "CONFIRM")
}

func (c *VoidClient) Message(state *SessionState) PromptResult {
	return c.sendPrompt(state, "message", "MESSAGE")
}

func (c *VoidClient) Close() {
	if c.ephemeralRuntime != nil {
		_ = sendShutdown(c.ephemeralRuntime)
		c.ephemeralRuntime = nil
	}
	if c.ephemeralRuntimePath != "" {
		_ = os.Remove(c.ephemeralRuntimePath)
		c.ephemeralRuntimePath = ""
	}
}

func isHeadlessLinux(state *SessionState) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		return false
	}
	if state != nil && strings.TrimSpace(state.Options["display"]) != "" {
		return false
	}
	return true
}

func (c *VoidClient) loadMeta() PinentryMeta {
	meta := PinentryMeta{
		AutoLaunch: true,
	}
	data, err := os.ReadFile(filepath.Join(c.configDir, "pinentry-meta.json"))
	if err != nil {
		return meta
	}
	_ = json.Unmarshal(data, &meta)
	return meta
}

func readRuntimeFile(p string) (*RuntimeInfo, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var rt RuntimeInfo
	if err := json.Unmarshal(data, &rt); err != nil {
		return nil, err
	}
	if rt.Port <= 0 || rt.Token == "" {
		return nil, fmt.Errorf("invalid runtime info")
	}
	return &rt, nil
}

func (c *VoidClient) sendPrompt(state *SessionState, action string, assuanCmd string) PromptResult {
	meta := c.loadMeta()

	if isHeadlessLinux(state) {
		return runFallback(meta.PreviousPinentry, state, assuanCmd)
	}

	req := ipcRequest{
		Action:       action,
		Title:        state.Title,
		Desc:         state.Desc,
		Prompt:       state.Prompt,
		Error:        state.Error,
		OkLabel:      state.OkLabel,
		CancelLabel:  state.CancelLabel,
		NotOkLabel:   state.NotOkLabel,
		RepeatPrompt: state.RepeatPrompt,
		RepeatError:  state.RepeatError,
		QualityBar:   state.QualityBar,
		KeyInfo:      state.KeyInfo,
	}

	// 1. Reuse ephemeral Void instance launched in this Assuan session.
	if c.ephemeralRuntime != nil {
		if res, err := doIPCRequest(c.ephemeralRuntime, req); err == nil {
			return res
		}
		c.ephemeralRuntime = nil
	}

	// 2. Try running Void instance via pinentry-runtime.json.
	runtimePath := filepath.Join(c.configDir, "pinentry-runtime.json")
	if rt, err := readRuntimeFile(runtimePath); err == nil {
		if res, reqErr := doIPCRequest(rt, req); reqErr == nil {
			return res
		}
	}

	// 3. Auto-launch Void in --pinentry-only mode if allowed and executable exists.
	if meta.AutoLaunch && meta.VoidExePath != "" {
		if info, err := os.Stat(meta.VoidExePath); err == nil && !info.IsDir() {
			if rt, err := c.launchEphemeralVoid(meta); err == nil {
				c.ephemeralRuntime = rt
				if res, reqErr := doIPCRequest(rt, req); reqErr == nil {
					return res
				}
			}
		}
	}

	// 4. Fallback to previous system pinentry / OS candidate.
	return runFallback(meta.PreviousPinentry, state, assuanCmd)
}

func (c *VoidClient) launchEphemeralVoid(meta PinentryMeta) (*RuntimeInfo, error) {
	randBytes := make([]byte, 8)
	_, _ = rand.Read(randBytes)
	tempRuntime := filepath.Join(os.TempDir(), fmt.Sprintf("void-pinentry-%d-%s.json", os.Getpid(), hex.EncodeToString(randBytes)))

	args := make([]string, 0, len(meta.VoidAppArgs)+2)
	args = append(args, meta.VoidAppArgs...)
	args = append(args, "--pinentry-only", "--pinentry-runtime="+tempRuntime)

	cmd := exec.Command(meta.VoidExePath, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachProcess(cmd)

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	// Release handle so child survives if needed
	_ = cmd.Process.Release()

	c.ephemeralRuntimePath = tempRuntime
	deadline := time.Now().Add(c.launchTimeout)
	for time.Now().Before(deadline) {
		if rt, err := readRuntimeFile(tempRuntime); err == nil {
			conn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rt.Port), 300*time.Millisecond)
			if dialErr == nil {
				_ = conn.Close()
				return rt, nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	_ = os.Remove(tempRuntime)
	c.ephemeralRuntimePath = ""
	return nil, fmt.Errorf("timed out waiting for Void pinentry server")
}

func doIPCRequest(rt *RuntimeInfo, req ipcRequest) (PromptResult, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", rt.Port)
	conn, err := net.DialTimeout("tcp", addr, 1*time.Second)
	if err != nil {
		return PromptResult{}, err
	}
	defer conn.Close()

	req.Token = rt.Token
	payload, err := json.Marshal(req)
	if err != nil {
		return PromptResult{}, err
	}
	payload = append(payload, '\n')
	defer zeroBytes(payload)

	if _, err := conn.Write(payload); err != nil {
		return PromptResult{}, err
	}

	// No short read deadline: user may take minutes to enter passphrase.
	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return PromptResult{}, err
	}
	defer zeroBytes(line)

	var res PromptResult
	if err := json.Unmarshal(line, &res); err != nil {
		return PromptResult{}, err
	}
	return res, nil
}

func sendShutdown(rt *RuntimeInfo) error {
	addr := fmt.Sprintf("127.0.0.1:%d", rt.Port)
	conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err != nil {
		return err
	}
	defer conn.Close()

	payload, err := json.Marshal(ipcRequest{
		Token:  rt.Token,
		Action: "shutdown",
	})
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	_, err = conn.Write(payload)
	return err
}
