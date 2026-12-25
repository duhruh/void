<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../src/assets/products/void-pinentry-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../src/assets/products/void-pinentry-lockup-light.svg">
    <img src="../src/assets/products/void-pinentry-lockup-light.svg" alt="Void Pinentry" height="64">
  </picture>
</p>

<p align="center">
  <strong>Zero-dependency Go Assuan bridge connecting <code>gpg</code>, <code>git</code>, and legacy <code>gopass</code> stores to Void Gatekeeper's screen-capture-protected prompt UI.</strong>
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/binary-pinentry--void-F59E0B?style=flat-square" alt="pinentry-void"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.22+"></a>
  <a href="https://www.gnupg.org/documentation/manuals/assuan/"><img src="https://img.shields.io/badge/protocol-GPG%20Assuan-6750A4?style=flat-square" alt="GPG Assuan Protocol"></a>
  <a href="#"><img src="https://img.shields.io/badge/CGO-disabled-success?style=flat-square" alt="Zero CGO"></a>
  <a href="#"><img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-4F378B?style=flat-square" alt="Cross Platform"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License"></a>
  <a href="../README.md"><img src="https://img.shields.io/badge/part%20of-Void%20Desktop-8F6FD8?style=flat-square" alt="Part of Void Desktop"></a>
</p>

---

**Void Pinentry** (`pinentry-void`) is a lightweight, static Go binary bundled with [Void Desktop](../README.md). It implements the standard GnuPG Assuan pinentry protocol over `stdin`/`stdout` and relays interactive prompts (`GETPIN`, `CONFIRM`, `MESSAGE`) to Void's frameless, glassmorphic popup window—giving every `gopass`, `git commit -S`, and `gpg` command the same polished, secure experience as the desktop app.

No more dated modal dialogs or broken terminal prompts when signing commits, decrypting secrets, or managing GPG keys.

---

## ✨ Features & Security Highlights

- **🎨 Unified Void UI**: Glassmorphism prompt card that inherits your Void theme mode (Light / Dark / System) and dynamic accent colors, centered automatically on whichever monitor holds your cursor.
- **🔒 OS Screen-Capture Protection**: Uses Electron's `setContentProtection` so screen recorders, video calls, and screenshot tools cannot capture your passphrase prompt.
- **⚡ Zero-Config Auto-Provisioning**: Void installs `pinentry-void` to a stable per-user path, records your previous `pinentry-program`, updates `gpg-agent.conf`, and verifies the config with `gpg-agent --gpgconf-test`—rolling back immediately if validation fails.
- **🚀 Ephemeral Auto-Launch (`--pinentry-only`)**: When Void isn't running in the tray, `pinentry-void` spawns a minimal, temporary Void instance just for the prompt, reuses it across commands in the same Assuan session, and shuts it down cleanly on `BYE` (with a 5-minute idle safeguard).
- **🔁 Automatic Smart Fallback**: Detects headless Linux sessions (`DISPLAY`, `WAYLAND_DISPLAY`, and Assuan `OPTION display` all unset) and transparently replays the buffered Assuan session against your previous system pinentry or the platform fallback chain—with self-binary loop protection.
- **🛡️ OS-Native Authenticated IPC**:
  - Windows Named Pipe (`\\.\pipe\void-gatekeeper-<sha256(sid)[:16]>`) secured with an explicit current-user-only DACL (`D:P(A;;GA;;;<USER_SID>)`), `PIPE_REJECT_REMOTE_CLIENTS`, and bidirectional `GetNamedPipeClientProcessId` / `GetNamedPipeServerProcessId` + token SID checks.
  - Unix Domain Socket (`$XDG_RUNTIME_DIR/void-gatekeeper/gatekeeper.sock`, fallback `/tmp/void-gatekeeper-<uid>/gatekeeper.sock`) in a verified non-symlink `0700` directory with `0600` socket permissions and kernel peer credential verification (`SO_PEERCRED` on Linux, `LOCAL_PEERPID` + `LOCAL_PEERCRED` on macOS).
  - Zero loopback TCP ports and zero bearer token files (`pinentry-runtime.json` is retired and cleaned up on startup).
  - 64 KB maximum NDJSON frame size and serialized prompt queue so concurrent `gpg` invocations never clobber one another.
  - Raw and percent-encoded passphrase byte slices are explicitly zeroed in Go memory immediately after writing to `gpg-agent`.
- **⌨️ Thoughtful UX Details**: Passphrase visibility toggle, live Caps Lock warning chip, inline Assuan error banners with shake feedback, repeat-passphrase mismatch validation, live quality meter (`SETQUALITYBAR`), mnemonic-stripped custom button labels, and full `Enter` / `Escape` keyboard support.
- **🧹 Clean Uninstall Restoration**: `pinentry-void --cleanup-uninstall` removes Void's managed entry from `gpg-agent.conf`, restores your previous `pinentry-program` if it still exists, and reloads `gpg-agent` (wired automatically into Velopack's Windows uninstall hook).
- **🪶 Pure Go, Zero Dependencies**: Standard library only (`CGO_ENABLED=0`), producing a fast, self-contained binary with `-trimpath -ldflags="-s -w"` (and `-H=windowsgui` on Windows so no console window flashes).

---

## 💻 Screenshots

### 1. GPG Key Unlock (`GETPIN`)
<p align="center">
  <img src="../docs/assets/pinentry.png" alt="Void Pinentry Unlock GPG Key" width="460">
</p>

### 2. New Passphrase & Quality Meter (`SETREPEAT` / `SETQUALITYBAR`)
<p align="center">
  <img src="../docs/assets/pinentry-create.png" alt="Void Pinentry New Passphrase and Quality Meter" width="460">
</p>

### 3. Confirmation Dialog (`CONFIRM`)
<p align="center">
  <img src="../docs/assets/pinentry-confirm.png" alt="Void Pinentry Confirmation Dialog" width="460">
</p>

### 4. Void Pinentry Settings
<p align="center">
  <img src="../docs/assets/pinentry-settings.png" alt="Void Pinentry Settings Panel" width="520">
</p>

---

## 🏗️ Architecture

```mermaid
flowchart LR
    CLI["gpg / git / gopass"] --> Agent["gpg-agent"]
    Agent <-->|Assuan over stdin/stdout| Shim["pinentry-void (Go)"]
    Shim -->|"Headless Linux?"| Fallback["System Fallback Pinentry"]
    Shim <-->|"Named Pipe / UDS (peer PID + UID/SID)"| Bridge["void-gatekeeper-ipc (Go)"]
    Bridge <-->|"stdio NDJSON"| Server["Void GatekeeperServer"]
    Server <-->|"Electron IPC"| Popup["PinentryPopup (Void UI)"]
    Shim -.->|"If closed & autoLaunch=true"| Spawn["Void --pinentry-only"]
    Spawn -.-> Server
```

### Request Resolution Order

When `gpg-agent` sends `GETPIN`, `CONFIRM`, or `MESSAGE`, `pinentry-void` resolves the prompt in this exact order:

1. **Headless Linux check**: If running on Linux with no `DISPLAY`, `WAYLAND_DISPLAY`, or Assuan `OPTION display`, immediately delegate to the fallback pinentry.
2. **Reuse session instance**: If `pinentry-void` already launched an ephemeral `--pinentry-only` Void instance during this Assuan session, send the prompt there.
3. **Connect to running Void**: Dial the deterministic OS-native endpoint (Named Pipe on Windows, Unix Domain Socket on Linux/macOS) and verify the server's peer UID/SID before sending the JSON request.
4. **Auto-launch Void (optional)**: If `autoLaunch` is enabled in `pinentry-meta.json` and the Void executable exists, spawn Void with `--pinentry-only --gatekeeper-endpoint=<ephemeral-pipe-or-sock>` and wait up to 8 seconds for the OS-native endpoint to accept verified connections.
5. **Fallback**: Replay all buffered Assuan setup lines (`OPTION`, `SETTITLE`, `SETDESC`, `SETKEYINFO`, etc.) to `previousPinentry` or the first valid OS fallback binary.

---

## 📦 Installation, Provisioning Paths & Settings

`pinentry-void` is bundled inside Void Desktop and automatically provisioned when you launch Void (as long as **Use Void Pinentry as default GPG prompt** is enabled).

### Per-OS Paths

| Platform | Stable Binary Path | Config & Runtime IPC Directory |
| :--- | :--- | :--- |
| **Windows** | `%LocalAppData%\Void\pinentry\pinentry-void.exe` | `%APPDATA%\Void\` |
| **macOS** | `~/.local/share/void/pinentry/pinentry-void` | `~/Library/Application Support/Void/` |
| **Linux** | `~/.local/bin/pinentry-void` | `${XDG_CONFIG_HOME:-~/.config}/Void/` |

Files managed inside the config directory:

| File | Purpose |
| :--- | :--- |
| `pinentry-meta.json` | Metadata for `pinentry-void` (`voidExePath`, `voidAppArgs`, `autoLaunch`, `previousPinentry`). |

### Settings (File > Settings > GPG Pinentry)

- **Use Void Pinentry as default GPG prompt**: Enables or disables automatic provisioning. Turning it off restores your previous `pinentry-program` in `gpg-agent.conf`, validates the config, and reloads `gpg-agent`.
- **Auto-launch Void when closed**: Controls whether `pinentry-void` spawns an ephemeral `--pinentry-only` Void window when the main app isn't running, or falls back directly to your previous system pinentry.
- **Status**: Shows live provisioning state (`Active`, `Inactive`, `Not installed`, or `GPG not detected`).
- **Test Prompt**: Triggers a live `gpg-connect-agent` passphrase prompt so you can verify your setup end to end.

---

## 🔁 Fallback Resolution Order

If Void cannot display a GUI prompt, `pinentry-void` checks your saved `previousPinentry` first, then walks the OS candidate list below (skipping itself and any binary named `*pinentry-void*`):

| Platform | Candidate Order |
| :--- | :--- |
| **Windows** | `previousPinentry` → `C:\Program Files\Gpg4win\bin\pinentry.exe` → `C:\Program Files\GnuPG\bin\pinentry-basic.exe` → `C:\Program Files (x86)\Gpg4win\bin\pinentry.exe` |
| **macOS** | `previousPinentry` → `/opt/homebrew/bin/pinentry-mac` → `/usr/local/bin/pinentry-mac` → `pinentry-curses` → `pinentry-tty` |
| **Linux** | `previousPinentry` → `pinentry-curses` → `pinentry-tty` → `pinentry-qt` → `pinentry-gnome3` → `pinentry-gtk-2` |

---

## 🔌 Supported Assuan Protocol Commands

| Command | Support |
| :--- | :--- |
| `OPTION` | Parses `key=value` options (including `display` for headless detection) and buffers for fallback replay |
| `SETTITLE`, `SETDESC`, `SETPROMPT`, `SETERROR` | Percent-decoded UTF-8 strings; `SETERROR` is automatically cleared after `GETPIN` / `CONFIRM` / `MESSAGE` |
| `SETOK`, `SETCANCEL`, `SETNOTOK` | Custom button labels (GTK/Qt `_` mnemonics automatically stripped in the UI) |
| `SETREPEAT`, `SETREPEATERROR` | Second passphrase input with live mismatch validation |
| `SETQUALITYBAR`, `SETQUALITYBAR_TT` | Renders the passphrase strength meter |
| `SETKEYINFO` | Passed through to the prompt request and buffered for fallback replay |
| `GETINFO` | Supports `pid`, `version`, `flavor` (`void`), and `ttyinfo` |
| `GETPIN`, `CONFIRM`, `MESSAGE` | Dispatched to Void's `PinentryPopup` (or fallback) with proper Assuan `ERR` codes (`83886179`, `83886357`) |
| `RESET`, `NOP`, `BYE` | Resets session state, no-op acknowledgement, and clean ephemeral shutdown |

---

## ⚡ CLI Reference & Development

### CLI Flags

```bash
# Print version information
pinentry-void --version

# Revert gpg-agent.conf to the previous pinentry (used during uninstall)
pinentry-void --cleanup-uninstall
```

### Manual Smoke Test via `gpg-connect-agent`

```bash
gpg-connect-agent "GET_PASSPHRASE void_pinentry_test X Passphrase: Test%20Void%20Pinentry" /bye
gpg-connect-agent "CLEAR_PASSPHRASE void_pinentry_test" /bye
```

### Build & Test

Requires **Go 1.22+** (no external Go modules or CGO required).

```bash
# Build pinentry-void for the active OS into dist-pinentry/<os>-<arch>/
npm run build:pinentry

# Run Go unit tests
cd pinentry && go test -v ./...

# Run Void's TypeScript/React pinentry tests from the repo root
npm run test
```

> **Note:** On macOS, `npm run build:pinentry` cross-compiles both `mac-x64` and `mac-arm64` binaries automatically. On Windows, `-H=windowsgui` hides the console window during GPG invocations.

---

## 📄 Related Documentation & License

- [Void Desktop README](../README.md)
- [Release Process](../RELEASE.md)
- [MIT License](../LICENSE)
