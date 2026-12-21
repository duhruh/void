package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// ErrCancelled is GPG_ERR_CANCELED | (GPG_ERR_SOURCE_PINENTRY << 24)
	ErrCancelled = 83886179
	// ErrNotConfirmed is GPG_ERR_NOT_CONFIRMED | (GPG_ERR_SOURCE_PINENTRY << 24)
	ErrNotConfirmed = 83886357
	// ErrUnknownCommand is GPG_ERR_ASS_UNKNOWN_CMD
	ErrUnknownCommand = 536871187
)

// SessionState holds the current Assuan pinentry parameters.
type SessionState struct {
	Title         string
	Desc          string
	Prompt        string
	Error         string
	OkLabel       string
	CancelLabel   string
	NotOkLabel    string
	RepeatPrompt  string
	RepeatError   string
	QualityBar    string
	KeyInfo       string
	Options       map[string]string
	RawSetupLines []string
}

func newSessionState() *SessionState {
	return &SessionState{
		Options: make(map[string]string),
	}
}

func (s *SessionState) Reset() {
	s.Title = ""
	s.Desc = ""
	s.Prompt = ""
	s.Error = ""
	s.OkLabel = ""
	s.CancelLabel = ""
	s.NotOkLabel = ""
	s.RepeatPrompt = ""
	s.RepeatError = ""
	s.QualityBar = ""
	s.KeyInfo = ""
	s.Options = make(map[string]string)
	s.RawSetupLines = nil
}

// PromptResult is the outcome of a GETPIN, CONFIRM, or MESSAGE request.
type PromptResult struct {
	OK           bool   `json:"ok"`
	Pin          string `json:"pin,omitempty"`
	ErrorCode    int    `json:"errorCode,omitempty"`
	ErrorMessage string `json:"errorMessage,omitempty"`
}

// Handler handles interactive Assuan prompt commands.
type Handler interface {
	GetPin(state *SessionState) PromptResult
	Confirm(state *SessionState) PromptResult
	Message(state *SessionState) PromptResult
	Close()
}

// PercentDecode decodes Assuan %XX percent-encoded UTF-8 strings.
func PercentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexVal(s[i+1])
			lo, ok2 := hexVal(s[i+2])
			if ok1 && ok2 {
				out = append(out, (hi<<4)|lo)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// PercentEncode escapes %, \r, \n, and \x00 for Assuan D data lines.
func PercentEncode(s string) string {
	b := PercentEncodeBytes([]byte(s))
	res := string(b)
	zeroBytes(b)
	return res
}

// PercentEncodeBytes escapes %, \r, \n, and \x00 into a byte slice.
func PercentEncodeBytes(in []byte) []byte {
	out := make([]byte, 0, len(in))
	const hexDigits = "0123456789ABCDEF"
	for _, c := range in {
		if c == '%' || c == '\r' || c == '\n' || c == 0 {
			out = append(out, '%', hexDigits[c>>4], hexDigits[c&0x0F])
		} else {
			out = append(out, c)
		}
	}
	return out
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func writeLine(w *bufio.Writer, line string) error {
	if _, err := w.WriteString(line); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	return w.Flush()
}

func writeErr(w *bufio.Writer, code int, msg string) error {
	if code == 0 {
		code = ErrCancelled
	}
	if msg == "" {
		msg = "Operation cancelled"
	}
	return writeLine(w, fmt.Sprintf("ERR %d %s <Pinentry>", code, msg))
}

// RunAssuanLoop implements the GPG Assuan pinentry server protocol.
func RunAssuanLoop(in io.Reader, out io.Writer, handler Handler, version string) error {
	r := bufio.NewReader(in)
	w := bufio.NewWriter(out)
	state := newSessionState()
	defer handler.Close()

	if err := writeLine(w, "OK Pleased to meet you"); err != nil {
		return err
	}

	for {
		rawLine, err := r.ReadString('\n')
		if err != nil {
			if err == io.EOF && len(rawLine) == 0 {
				return nil
			}
			if err != io.EOF {
				return err
			}
		}

		line := strings.TrimRight(rawLine, "\r\n")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if err == io.EOF {
				return nil
			}
			continue
		}

		cmd := trimmed
		arg := ""
		if idx := strings.IndexAny(trimmed, " \t"); idx >= 0 {
			cmd = trimmed[:idx]
			arg = strings.TrimLeft(trimmed[idx+1:], " \t")
		}
		upperCmd := strings.ToUpper(cmd)

		switch upperCmd {
		case "OPTION":
			state.RawSetupLines = append(state.RawSetupLines, line)
			if eq := strings.IndexByte(arg, '='); eq >= 0 {
				key := strings.ToLower(strings.TrimSpace(arg[:eq]))
				val := strings.TrimSpace(arg[eq+1:])
				state.Options[key] = val
			} else if arg != "" {
				state.Options[strings.ToLower(strings.TrimSpace(arg))] = "1"
			}
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETTITLE":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.Title = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETDESC":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.Desc = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETPROMPT":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.Prompt = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETERROR":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.Error = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETOK":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.OkLabel = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETCANCEL":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.CancelLabel = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETNOTOK":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.NotOkLabel = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETREPEAT":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.RepeatPrompt = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETREPEATERROR":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.RepeatError = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETQUALITYBAR":
			state.RawSetupLines = append(state.RawSetupLines, line)
			if arg == "" {
				state.QualityBar = "Quality:"
			} else {
				state.QualityBar = PercentDecode(arg)
			}
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETQUALITYBAR_TT":
			state.RawSetupLines = append(state.RawSetupLines, line)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "SETKEYINFO":
			state.RawSetupLines = append(state.RawSetupLines, line)
			state.KeyInfo = PercentDecode(arg)
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "RESET":
			state.Reset()
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "NOP":
			if werr := writeLine(w, "OK"); werr != nil {
				return werr
			}

		case "GETINFO":
			switch strings.ToLower(arg) {
			case "pid":
				if werr := writeLine(w, fmt.Sprintf("D %d", os.Getpid())); werr != nil {
					return werr
				}
				if werr := writeLine(w, "OK"); werr != nil {
					return werr
				}
			case "version":
				if werr := writeLine(w, fmt.Sprintf("D %s", version)); werr != nil {
					return werr
				}
				if werr := writeLine(w, "OK"); werr != nil {
					return werr
				}
			case "flavor":
				if werr := writeLine(w, "D void"); werr != nil {
					return werr
				}
				if werr := writeLine(w, "OK"); werr != nil {
					return werr
				}
			case "ttyinfo":
				if werr := writeLine(w, "D - - - - 0/0 0"); werr != nil {
					return werr
				}
				if werr := writeLine(w, "OK"); werr != nil {
					return werr
				}
			default:
				if werr := writeErr(w, ErrUnknownCommand, "Unknown command"); werr != nil {
					return werr
				}
			}

		case "GETPIN":
			res := handler.GetPin(state)
			// Per Assuan pinentry spec, error is cleared after GETPIN
			state.Error = ""
			state.RawSetupLines = filterOutCommand(state.RawSetupLines, "SETERROR")
			if res.OK {
				rawPin := []byte(res.Pin)
				encoded := PercentEncodeBytes(rawPin)
				zeroBytes(rawPin)
				res.Pin = ""
				if _, werr := w.WriteString("D "); werr != nil {
					zeroBytes(encoded)
					return werr
				}
				if _, werr := w.Write(encoded); werr != nil {
					zeroBytes(encoded)
					return werr
				}
				zeroBytes(encoded)
				if werr := w.WriteByte('\n'); werr != nil {
					return werr
				}
				if werr := w.Flush(); werr != nil {
					return werr
				}
				if werr := writeLine(w, "OK"); werr != nil {
					return werr
				}
			} else {
				code := res.ErrorCode
				if code == 0 {
					code = ErrCancelled
				}
				if werr := writeErr(w, code, res.ErrorMessage); werr != nil {
					return werr
				}
			}

		case "CONFIRM":
			res := handler.Confirm(state)
			state.Error = ""
			if res.OK {
				if werr := writeLine(w, "OK"); werr != nil {
					return werr
				}
			} else {
				code := res.ErrorCode
				if code == 0 {
					code = ErrCancelled
				}
				if werr := writeErr(w, code, res.ErrorMessage); werr != nil {
					return werr
				}
			}

		case "MESSAGE":
			res := handler.Message(state)
			state.Error = ""
			if res.OK {
				if werr := writeLine(w, "OK"); werr != nil {
					return werr
				}
			} else {
				code := res.ErrorCode
				if code == 0 {
					code = ErrCancelled
				}
				if werr := writeErr(w, code, res.ErrorMessage); werr != nil {
					return werr
				}
			}

		case "BYE":
			_ = writeLine(w, "OK closing connection")
			return nil

		default:
			if werr := writeErr(w, ErrUnknownCommand, "Unknown command"); werr != nil {
				return werr
			}
		}

		if err == io.EOF {
			return nil
		}
	}
}

func filterOutCommand(lines []string, cmd string) []string {
	prefix := strings.ToUpper(cmd)
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		upper := strings.ToUpper(strings.TrimSpace(l))
		if upper == prefix || strings.HasPrefix(upper, prefix+" ") || strings.HasPrefix(upper, prefix+"\t") {
			continue
		}
		out = append(out, l)
	}
	return out
}
