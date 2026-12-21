package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func isSelfBinary(candidate string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	selfAbs, err1 := filepath.Abs(self)
	candAbs, err2 := filepath.Abs(candidate)
	if err1 != nil || err2 != nil {
		return false
	}
	if selfReal, err := filepath.EvalSymlinks(selfAbs); err == nil {
		selfAbs = selfReal
	}
	if candReal, err := filepath.EvalSymlinks(candAbs); err == nil {
		candAbs = candReal
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(selfAbs, candAbs)
	}
	return selfAbs == candAbs
}

func isExecutableFile(p string) bool {
	info, err := os.Stat(p)
	if err != nil || info.IsDir() {
		return false
	}
	return true
}

// findFallbackPinentry locates a non-self pinentry executable to fall back to.
func findFallbackPinentry(previousPinentry string) string {
	candidates := make([]string, 0, 8)
	prev := strings.TrimSpace(previousPinentry)
	if prev != "" {
		candidates = append(candidates, prev)
	}

	switch runtime.GOOS {
	case "windows":
		candidates = append(candidates,
			`C:\Program Files\Gpg4win\bin\pinentry.exe`,
			`C:\Program Files\GnuPG\bin\pinentry-basic.exe`,
			`C:\Program Files (x86)\Gpg4win\bin\pinentry.exe`,
		)
	case "darwin":
		candidates = append(candidates,
			"/opt/homebrew/bin/pinentry-mac",
			"/usr/local/bin/pinentry-mac",
			"pinentry-curses",
			"pinentry-tty",
		)
	default:
		candidates = append(candidates,
			"pinentry-curses",
			"pinentry-tty",
			"pinentry-qt",
			"pinentry-gnome3",
			"pinentry-gtk-2",
		)
	}

	for _, cand := range candidates {
		resolved := cand
		if !filepath.IsAbs(cand) {
			found, err := exec.LookPath(cand)
			if err != nil {
				continue
			}
			resolved = found
		}
		if !isExecutableFile(resolved) {
			continue
		}
		if isSelfBinary(resolved) {
			continue
		}
		if strings.Contains(strings.ToLower(filepath.Base(resolved)), "pinentry-void") {
			continue
		}
		return resolved
	}
	return ""
}

func runFallback(previousPinentry string, state *SessionState, action string) PromptResult {
	fallbackPath := findFallbackPinentry(previousPinentry)
	if fallbackPath == "" {
		return PromptResult{
			OK:           false,
			ErrorCode:    ErrCancelled,
			ErrorMessage: "No fallback pinentry available",
		}
	}
	return runFallbackPrompt(fallbackPath, state, action)
}

func runFallbackPrompt(fallbackPath string, state *SessionState, action string) PromptResult {
	cmd := exec.Command(fallbackPath)
	hideWindow(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Fallback failed"}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Fallback failed"}
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Fallback failed"}
	}
	defer func() {
		_, _ = stdin.Write([]byte("BYE\n"))
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	reader := bufio.NewReader(stdout)
	// Consume greeting line
	if _, err := readAssuanStatus(reader); err != nil {
		return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Fallback greeting failed"}
	}

	// Replay buffered setup lines
	for _, setupLine := range state.RawSetupLines {
		if _, err := stdin.Write([]byte(setupLine + "\n")); err != nil {
			break
		}
		_, _ = readAssuanStatus(reader)
	}

	// Send requested prompt command
	if _, err := stdin.Write([]byte(action + "\n")); err != nil {
		return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Fallback write failed"}
	}

	var dataBuf strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return PromptResult{OK: false, ErrorCode: ErrCancelled, ErrorMessage: "Operation cancelled"}
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "D ") {
			dataBuf.WriteString(PercentDecode(line[2:]))
		} else if line == "OK" || strings.HasPrefix(line, "OK ") {
			return PromptResult{
				OK:  true,
				Pin: dataBuf.String(),
			}
		} else if strings.HasPrefix(line, "ERR ") {
			code, msg := parseAssuanErr(line[4:])
			return PromptResult{
				OK:           false,
				ErrorCode:    code,
				ErrorMessage: msg,
			}
		}
	}
}

func readAssuanStatus(r *bufio.Reader) (string, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "OK") || strings.HasPrefix(line, "ERR") {
			return line, nil
		}
	}
}

func parseAssuanErr(rest string) (int, string) {
	parts := strings.SplitN(strings.TrimSpace(rest), " ", 2)
	code := ErrCancelled
	if n, err := strconv.Atoi(parts[0]); err == nil {
		code = n
	}
	msg := "Operation cancelled"
	if len(parts) > 1 {
		m := parts[1]
		if idx := strings.LastIndex(m, " <"); idx > 0 {
			m = m[:idx]
		}
		if strings.TrimSpace(m) != "" {
			msg = strings.TrimSpace(m)
		}
	}
	return code, msg
}
