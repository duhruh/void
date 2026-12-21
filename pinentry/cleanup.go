package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func resolveGpgHomedir() string {
	cmd := exec.Command("gpgconf", "--list-dirs", "homedir")
	hideWindow(cmd)
	out, err := cmd.Output()
	if err == nil {
		dir := strings.TrimSpace(string(out))
		if dir != "" {
			return PercentDecode(dir)
		}
	}
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "gnupg")
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".gnupg")
}

// RunUninstallCleanup reverts gpg-agent.conf if it points to pinentry-void.
func RunUninstallCleanup(configDir string, homedirOverride string) error {
	var meta PinentryMeta
	if data, err := os.ReadFile(filepath.Join(configDir, "pinentry-meta.json")); err == nil {
		_ = json.Unmarshal(data, &meta)
	}

	homedir := homedirOverride
	if homedir == "" {
		homedir = resolveGpgHomedir()
	}
	confPath := filepath.Join(homedir, "gpg-agent.conf")
	raw, err := os.ReadFile(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	// Strip UTF-8 BOM if present
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	content := string(raw)

	// Normalize CRLF -> LF for editing, preserve original line ending style
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
		content = strings.ReplaceAll(content, "\r\n", "\n")
	}
	lines := strings.Split(content, "\n")

	prev := strings.TrimSpace(meta.PreviousPinentry)
	if prev != "" && !isExecutableFile(prev) {
		prev = ""
	}

	changed := false
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "pinentry-program ") || strings.HasPrefix(lower, "pinentry-program\t") {
			val := strings.TrimSpace(trimmed[len("pinentry-program"):])
			if strings.Contains(strings.ToLower(val), "pinentry-void") {
				changed = true
				if prev != "" {
					out = append(out, "pinentry-program "+prev)
				} else {
					// Also drop immediately preceding Void managed comment line if present
					if len(out) > 0 && strings.Contains(strings.ToLower(out[len(out)-1]), "managed by void") {
						out = out[:len(out)-1]
					}
				}
				continue
			}
		}
		out = append(out, line)
	}

	if !changed {
		return nil
	}

	final := strings.Join(out, eol)
	if err := os.WriteFile(confPath, []byte(final), 0600); err != nil {
		return err
	}

	// Best effort reload of gpg-agent when running on live homedir
	if homedirOverride == "" {
		killCmd := exec.Command("gpgconf", "--kill", "gpg-agent")
		hideWindow(killCmd)
		_ = killCmd.Run()
	}
	return nil
}
