package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"void-pinentry/internal/ipc"
)

// PinentryMeta is written by Void so pinentry-void knows how to auto-launch Void or fall back.
type PinentryMeta struct {
	VoidExePath      string   `json:"voidExePath"`
	VoidAppArgs      []string `json:"voidAppArgs"`
	AutoLaunch       bool     `json:"autoLaunch"`
	PreviousPinentry string   `json:"previousPinentry"`
}

type ipcRequest struct {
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

// VoidClient implements Handler by communicating with Void Gatekeeper over OS-native authenticated IPC.
type VoidClient struct {
	configDir         string
	endpoint          string
	ephemeralEndpoint string
	launchTimeout     time.Duration
}

// NewVoidClient creates a VoidClient for the given Void config directory and default OS endpoint.
func NewVoidClient(configDir string) *VoidClient {
	return &VoidClient{
		configDir:     configDir,
		launchTimeout: 8 * time.Second,
	}
}

// NewVoidClientWithEndpoint creates a VoidClient targeting a specific OS-native IPC endpoint.
func NewVoidClientWithEndpoint(configDir string, endpoint string) *VoidClient {
	return &VoidClient{
		configDir:     configDir,
		endpoint:      endpoint,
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
	if c.ephemeralEndpoint != "" {
		_ = sendShutdown(c.ephemeralEndpoint)
		c.ephemeralEndpoint = ""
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

func (c *VoidClient) resolveEndpoint() (string, error) {
	if strings.TrimSpace(c.endpoint) != "" {
		return c.endpoint, nil
	}
	return ipc.DefaultEndpoint()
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
	if c.ephemeralEndpoint != "" {
		if res, err := doIPCRequest(c.ephemeralEndpoint, req); err == nil {
			return res
		}
		c.ephemeralEndpoint = ""
	}

	// 2. Try running Void Gatekeeper via deterministic OS-native authenticated IPC endpoint.
	if endpoint, err := c.resolveEndpoint(); err == nil {
		if res, reqErr := doIPCRequest(endpoint, req); reqErr == nil {
			return res
		}
	}

	// 3. Auto-launch Void in --pinentry-only mode if allowed and executable exists.
	if meta.AutoLaunch && meta.VoidExePath != "" {
		if info, err := os.Stat(meta.VoidExePath); err == nil && !info.IsDir() {
			if ephEndpoint, err := c.launchEphemeralVoid(meta); err == nil {
				c.ephemeralEndpoint = ephEndpoint
				if res, reqErr := doIPCRequest(ephEndpoint, req); reqErr == nil {
					return res
				}
			}
		}
	}

	// 4. Fallback to previous system pinentry / OS candidate.
	return runFallback(meta.PreviousPinentry, state, assuanCmd)
}

func (c *VoidClient) launchEphemeralVoid(meta PinentryMeta) (string, error) {
	ephEndpoint, err := ipc.EphemeralEndpoint()
	if err != nil {
		return "", err
	}

	args := make([]string, 0, len(meta.VoidAppArgs)+2)
	args = append(args, meta.VoidAppArgs...)
	args = append(args, "--pinentry-only", "--gatekeeper-endpoint="+ephEndpoint)

	cmd := exec.Command(meta.VoidExePath, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachProcess(cmd)

	if err := cmd.Start(); err != nil {
		return "", err
	}
	// Release handle so child survives if needed
	_ = cmd.Process.Release()

	deadline := time.Now().Add(c.launchTimeout)
	for time.Now().Before(deadline) {
		conn, dialErr := ipc.Dial(ephEndpoint, 300*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return ephEndpoint, nil
		}
		time.Sleep(50 * time.Millisecond)
	}

	return "", fmt.Errorf("timed out waiting for Void Gatekeeper IPC endpoint %s", ephEndpoint)
}

func doIPCRequest(endpoint string, req ipcRequest) (PromptResult, error) {
	var res PromptResult
	if err := ipc.RoundTrip(endpoint, 1*time.Second, req, &res); err != nil {
		return PromptResult{}, err
	}
	return res, nil
}

func sendShutdown(endpoint string) error {
	return ipc.RoundTrip(endpoint, 500*time.Millisecond, ipcRequest{Action: "shutdown"}, nil)
}
