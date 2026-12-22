<p align="center">
  <img src="src/assets/light.svg" alt="Void Logo" width="128" height="128">
</p>

<h1 align="center">Void</h1>

<p align="center">
  <strong>A premium, secure, Material Design 3 cross-platform GUI wrapper for the <a href="https://github.com/gopasspw/gopass">gopass</a> CLI.</strong>
</p>

<p align="center">
  <a href="https://github.com/duhruh/void/actions/workflows/build-and-release.yml"><img src="https://github.com/duhruh/void/actions/workflows/build-and-release.yml/badge.svg" alt="Build Status"></a>
  <a href="https://github.com/duhruh/void/releases"><img src="https://img.shields.io/github/v/release/duhruh/void?color=6750A4&style=flat-square&label=release" alt="Latest Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License"></a>
  <a href="https://github.com/gopasspw/gopass"><img src="https://img.shields.io/badge/dependency-gopass-00BCD4?style=flat-square" alt="Gopass Dependency"></a>
</p>

---

Void is a beautiful, secure, frameless desktop client for `gopass`. Written in Electron, React, and TypeScript, it is designed from the ground up to follow modern **Material Design 3** aesthetics, featuring rich dynamic HSL-based color themes, glassmorphism panel overlays, and smooth micro-animations.

Void prioritizes security (enforcing screen capture and recording protection out of the box) while providing a frictionless user experience with global search hotkeys, a custom password generator overlay, and automatic background Git synchronization.

---

## ✨ Features

- **🔍 Quick Access Search Overlay**: Toggle a Raycast/Alfred-like floating bar using `Ctrl+Shift+P` to search and copy passwords, usernames, and TOTP codes instantly.
- **⚡ Fast & Instant Secret Creation**:
  - **Quick Create Popup** (`Ctrl+N` / `Ctrl+Shift+N` in-app): A persistent, draggable floating popup that stays open when clicking back to your browser, with side-by-side domain & username fields matching `gopass new` defaults (`websites/` & `pins/` prefixes handled automatically), 24-char passwords with one-click Special characters / Passphrase / PIN toggles, duplicate warnings, Full Editor handoff, and automatic sync.
  - **Instant Create Command**: Type `/new domain user` directly in Quick Access and hit Enter to generate, save with metadata, copy to clipboard, and sync in the background.
- **🎲 Password Generator Overlay**: Press `Ctrl+Shift+G` to pop up a compact password generator card, Space to re-roll, and Enter to copy and close.
- **🎛️ Three-Pane Dashboard**:
  - **Pane 1**: Live folder/directory tree structure compiled from your secrets.
  - **Pane 2**: Quick lists of secrets in the active folder.
  - **Pane 3**: Rich editor supporting dynamic key-value metadata fields, password strength visualizer, and Markdown-rendered secure notes.
- **🌌 Void Drop (P2P Ephemeral Sharing)**: Stream text notes or binary files directly from your volatile RAM to a recipient's browser using end-to-end encrypted WebRTC channels (zero server persistence). Supports GPG signing/encryption, configurable lifetimes (max 24h), and download access limits.
- **⚡ Fully Custom Shortcuts**: Record key combinations directly in settings to customize all global and inside-Quick-Access hotkeys.
- **🔄 Auto Sync**: Triggers automated Git push/pull syncs with remote repositories on write operations.
- **🔒 Screen-Capture Protection**: Enforces content protection policies preventing other applications, screen recorders, or screenshots from capturing secret details.
- **🚀 Onboarding settings**: Define if the app should open the Dashboard on startup, and easily configure startup on system boot (Login settings).

---

## 💻 Screenshots

### 1. Dashboard View
<p align="center">
  <img src="docs/assets/dashboard.png" alt="Void Dashboard" width="700">
</p>

### 2. Void Drop (P2P Ephemeral Sharing)
<p align="center">
  <img src="docs/assets/void-drop.png" alt="Void Drop P2P Sharing" width="700">
</p>

### 3. Quick Access Overlay
<p align="center">
  <img src="docs/assets/quick-access.png" alt="Void Quick Access Search" width="500">
</p>

### 4. Quick Create Popup (Fast Create)
<p align="center">
  <img src="docs/assets/quick-create.png" alt="Void Quick Create Popup" width="520">
</p>

### 5. Instant Create Command
<p align="center">
  <img src="docs/assets/instant-create.png" alt="Void Instant Create Command" width="500">
</p>

### 6. Password Generator Popup
<p align="center">
  <img src="docs/assets/pwgen.png" alt="Void Password Generator" width="400">
</p>

---

## 📦 Installation

Download the latest installer for your operating system from the [Releases Page](https://github.com/duhruh/void/releases).
Installed builds use **Velopack** for atomic in-place updates and binary delta patches directly from GitHub Releases (no duplicate installs or manual re-downloads).

### Windows
- Download `Void-win-Setup.exe` (Velopack per-user installer — installs to `%LocalAppData%\Void` with no UAC prompt and automatic delta updates).

### macOS
- Download `Void-osx-arm64-Setup.pkg` (Apple Silicon) or `Void-osx-x64-Setup.pkg` (Intel).

### Linux
- Download `Void-linux.AppImage` (supports in-place delta auto-updates via Velopack).

---

## 🛠️ Configuration & Keyboard Shortcuts

Void is highly configurable. Open **Help > Settings** to modify:

| Action | Default Windows/Linux | Default macOS |
|---|---|---|
| **Toggle Quick Access (Global)** | `Ctrl+Shift+P` | `Cmd+Shift+P` |
| **Toggle PW Generator (Global)** | `Ctrl+Shift+G` | `Cmd+Shift+G` |
| **Copy Password (In-App)** | `Ctrl+C` | `Cmd+C` |
| **Copy Username (In-App)** | `Alt+U` | `⌥+U` |
| **Copy TOTP (In-App)** | `Alt+O` | `⌥+O` |
| **Edit Secret (In-App)** | `Alt+E` | `⌥+E` |
| **Quick Create Popup (In-App)** | `Ctrl+N` / `Ctrl+Shift+N` | `Cmd+N` / `Cmd+Shift+N` |
| **Instant Create (In Quick Access)** | `/new domain user` | `/new domain user` |

---

## 🏗️ Development

### Prerequisites
Make sure you have [Node.js](https://nodejs.org) (v20+) and `gopass` CLI installed on your system.

```bash
# Verify gopass CLI is installed
gopass version
```

### Install Dependencies
```bash
npm install
```

### Launch Development Server
```bash
npm run dev
```

### Compile & Build Unpacked App Directories (for Velopack `vpk pack`)
```bash
# Unpacked dir for active OS
npm run pack:dir

# Target specific systems
npm run pack:dir:win
npm run pack:dir:mac
npm run pack:dir:linux
```

### Run Tests
```bash
# Run unit tests
npm run test

# Run Playwright end-to-end tests
npm run test:e2e
```

---

## 📄 License

Distributed under the MIT License. See [LICENSE](LICENSE) for more information.
