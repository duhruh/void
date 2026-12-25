<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="src/assets/lockup-integrated-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="src/assets/lockup-integrated-light.svg">
    <img src="src/assets/lockup-integrated-light.svg" alt="Void Logo" width="260">
  </picture>
</p>

<p align="center">
  <strong>Local-first, post-quantum, AI-native secrets manager &amp; AI agent credential vault.</strong>
</p>

<p align="center">
  <a href="https://github.com/duhruh/void/actions/workflows/build-and-release.yml"><img src="https://github.com/duhruh/void/actions/workflows/build-and-release.yml/badge.svg" alt="Build Status"></a>
  <a href="https://github.com/duhruh/void/releases"><img src="https://img.shields.io/github/v/release/duhruh/void?color=7C3AED&style=flat-square&label=release" alt="Latest Release"></a>
  <a href="docs/void-native-format.md"><img src="https://img.shields.io/badge/crypto-post--quantum%20age-38BDF8?style=flat-square" alt="Post-Quantum age"></a>
  <a href="docs/agent-broker.md"><img src="https://img.shields.io/badge/agents-void--mcp%20%7C%20void--run-3CD3C1?style=flat-square" alt="Agent Credential Broker"></a>
  <a href="pinentry/README.md"><img src="https://img.shields.io/badge/gatekeeper-pinentry--void-8F6FD8?style=flat-square" alt="Void Gatekeeper"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License"></a>
</p>

---

**Void** is a local-first, post-quantum, AI-native secrets manager and AI agent credential vault built with Electron, React, TypeScript, and a zero-dependency Go Gatekeeper bridge. Crafted around the **Obsidian & Spectral Light** design language and the **Silver Core Mist** `[◉]` mark, Void keeps your secrets behind an event horizon—encrypted with hybrid post-quantum `age` (`ML-KEM-768 + X25519`), protected against accidental outbound leaks, and safely usable by AI coding agents without ever exposing raw credentials.

Void supports **Void Native PQ** vaults (`jj`/`git` synced with zero filename leakage) alongside **Age+Git** vaults and optional compatibility/migration for existing [`gopass`](https://github.com/gopasspw/gopass) stores.

---

## ✨ Features

- **🔐 Void Native PQ Vaults (`age` + `jj`/`git`)**: Opaque UUID-named ciphertext entries (`entries/<uuid>.age`, `blobs/<uuid>.age`) and an encrypted index (`index.age`) eliminate plaintext filename, folder, and commit-history leakage while remaining 100% recoverable with standard `age`/`rage` CLIs. Defaults to Jujutsu (`jj`) with automatic Git fallback. See **[Void Native Format Docs](docs/void-native-format.md)**.
- **🧠 Intent Bar, Drop Anything In & RAM-Only Doc Q&A**: Fuzzy search in under 50 ms, paste messy `.env` snippets or unstructured notes to draft structured entries locally, and ask questions over encrypted documents strictly inside volatile RAM—with zero secret bytes sent to cloud models.
- **🛡️ Outbound Privacy Firewall**: Protects against accidental secret pastes into wrong apps or browser origins, backed by local pre-flight PII/secret scanning for Void Drop and the optional **[Void Origin Bridge](extensions/void-origin-bridge/README.md)** browser extension (origin-only, zero DOM permissions).
- **🤖 Agent Credential Broker (`void-run` & `void-mcp`)**: Give AI coding agents scoped access to credentials without exposing plaintext secrets or `.env` files. Features opaque `void://` handles, default-deny per-secret broker policies with exact/wildcard host allowlists, strictly in-memory leases purged on lock/suspend/quit, a scoped HTTPS credential proxy with manual redirect validation and multi-encoding secret scrubbing, an ephemeral subprocess runner (`void-run`), and a zero-dependency JSON-RPC 2.0 MCP stdio server (`void-mcp`) over Void's authenticated Gatekeeper IPC. See **[Agent Credential Broker Docs](docs/agent-broker.md)**.
- **🔒 Void Gatekeeper & OS-Native Authenticated IPC**: Unified screen-capture-protected authorization UI handling `age-plugin` hardware touch prompts, platform biometrics, caller-aware AI agent consent cards, and legacy GPG/Assuan prompts (`pinentry-void`)—over Windows Named Pipes (user-SID DACL + bidirectional PID/SID verification) and `0700` Unix Domain Sockets (`SO_PEERCRED` / `LOCAL_PEERPID`) with zero loopback TCP ports or token files. See **[Void Pinentry README](pinentry/README.md)** for Assuan bridge details.
- **🌌 Void Drop v2 (Crypto-Agnostic P2P Ephemeral Sharing)**: Stream text notes or binary files directly from volatile RAM to a recipient's browser over end-to-end encrypted WebRTC channels (zero server persistence). Built on **Envelope v3** decoupling `AES-256-GCM` + `SHA-256` integrity, optional `age` / `age1pq1...` post-quantum recipient encryption, and browser-verifiable **Ed25519 / SSH-Sig** sender signatures. Includes **inline browser media & PDF previews** (images with zoom lightbox, video, audio, and PDFs rendered directly from browser RAM via magic-byte MIME detection), a **QR handoff popup dialog**, a zero-dependency **self-hostable signaling relay** (`contrib/signaling/`), Quick 5-Min Preset, custom STUN/TURN settings, and secret-free lifecycle audit logging.
- **⏱️ Native TOTP & Google Authenticator QR Transfer**: Backend-agnostic RFC 6238 TOTP (SHA-1/256/512/MD5, 4–10 digits, custom periods, and Steam Guard) across Void Native, Age+Git, and `gopass` vaults. Includes a live ticking TOTP card with countdown ring, Quick Access (`Alt+O`) auto-purged code copy, offline QR upload/paste/drag-and-drop/webcam decoding powered by local ZXing-C++ WebAssembly, and two-way chunked `otpauth-migration://` Google Authenticator import & export.
- **📜 Tamper-Evident Access Audit Log**: Append-only, SHA-256 hash-chained local JSONL log recording every vault read/write, secret clipboard copy, Gatekeeper prompt, firewall intercept, and broker event with zero plaintext secrets—paired with a filterable **Activity Log** view, chain-integrity badge, export, and rotation controls inside the Dashboard.
- **🔍 Quick Access Search Overlay**: Toggle a Raycast/Alfred-like floating bar using `Ctrl+Shift+P` (`Cmd+Shift+P`) to fuzzy-search and copy passwords, usernames, and TOTP codes instantly.
- **⚡ Fast & Instant Secret Creation**:
  - **Quick Create Popup** (`Ctrl+N` / `Ctrl+Shift+N` in-app): A persistent, draggable floating popup that stays open when clicking back to your browser, with side-by-side domain & username fields, 24-char passwords with one-click Special characters / Passphrase / PIN toggles, duplicate warnings, Full Editor handoff, and automatic sync.
  - **Instant Create Command**: Type `/new domain user` directly in Quick Access and hit Enter to generate, save with metadata, copy to clipboard, and sync in the background.
- **🎲 Password Generator Overlay**: Press `Ctrl+Shift+G` (`Cmd+Shift+G`) to pop up a compact password generator card, `Space` to re-roll, and `Enter` to copy and close.
- **🎛️ Three-Pane Dashboard**:
  - **Pane 1**: Collapsible and expandable folder/directory tree with per-folder chevrons, double-click and context-menu toggles, **Collapse all / Expand all**, search/breadcrumb auto-reveal, spring-loaded drag hover, per-store persistence, and multi-vault switching.
  - **Pane 2**: Searchable list of secrets in the active folder with full in-app secret and directory rename/move (`F2`, Move button, context menus, multi-select bulk move, and drag-and-drop onto folders across Void Native, Age+Git, and `gopass` vaults).
  - **Pane 3**: Rich inspector and editor supporting dynamic key-value metadata fields, Markdown-rendered secure notes, password strength visualization, live TOTP codes, and binary/PDF attachments.
- **🛡️ Guided YubiKey + Post-Quantum Migration & `gopass` Compatibility**: Seamlessly mount existing `gopass` / OpenPGP stores side by side or migrate them at your own pace to native `age` / hybrid post-quantum `age1tagpq1...` vaults with in-app YubiKey provisioning and C2SP `identity-v1` plugin decryption via Void Gatekeeper.
- **📱 Void for Android (YubiKey NFC, `age` & `gopass`)**: Native Kotlin + Jetpack Compose Material 3 companion powered by the shared Rust `void-core` engine. Supports post-quantum `age` (`age1pq1...`), `age-plugin-yubikey` (PIV), `age-plugin-fido2-hmac` (FIDO2), legacy `gopass`/OpenPGP smartcard APDUs over NFC & USB-C, 4-layer `BIOMETRIC_STRONG` security with `StrongBox` fallback, one-tap GitHub Deploy Key onboarding (OAuth Device Flow, token immediately zeroized), Android 11+ inline Autofill, Quick Settings Tiles, and Void Drop mobile. See **[Void for Android](docs/android.html)** and **[Android Docs](docs/android-docs.html)**.
- **🔄 Atomic Delta Updates & Animated Splash**: Powered by **Velopack** for atomic in-place updates and binary delta patches directly from GitHub Releases (no duplicate installs), paired with an animated startup splash screen showing live download progress.
- **⚡ Fully Custom Shortcuts & Screen-Capture Protection**: Record custom hotkeys under **File > Settings**, enforce OS-level content protection on secret and passphrase windows, and switch smoothly between Obsidian Dark, Light, and System themes.

---

## 💻 Screenshots

### 1. Dashboard View
<p align="center">
  <img src="docs/assets/dashboard.png" alt="Void Dashboard" width="760">
</p>

### 2. Native TOTP — Live Inspector & Countdown Ring
<p align="center">
  <img src="docs/assets/totp-dashboard.png" alt="Void Native TOTP Inspector" width="760">
</p>

### 3. TOTP Configuration & Single-Account QR Sync
<p align="center">
  <img src="docs/assets/totp-edit.png" alt="Void TOTP Advanced Configuration" width="760">
</p>
<p align="center">
  <img src="docs/assets/totp-qr-sync.png" alt="Void Single-Account TOTP QR Sync" width="420">
</p>

### 4. Google Authenticator Transfer — Import & Export
<p align="center">
  <img src="docs/assets/totp-import.png" alt="Void Google Authenticator Import" width="640">
</p>
<p align="center">
  <img src="docs/assets/totp-export.png" alt="Void Google Authenticator Export" width="640">
</p>

### 5. Void Pinentry — GPG Passphrase Prompt
<p align="center">
  <img src="docs/assets/pinentry.png" alt="Void Pinentry Unlock GPG Key" width="460">
</p>
<p align="center">
  <sub>Supports key unlock, passphrase creation with live quality meter, confirmations, and automatic fallback. <a href="pinentry/README.md">Read the Void Pinentry docs →</a></sub>
</p>

### 6. Void Drop (P2P Ephemeral Sharing)
<p align="center">
  <img src="docs/assets/void-drop.png" alt="Void Drop P2P Sharing" width="760">
</p>

### 7. Quick Access Overlay
<p align="center">
  <img src="docs/assets/quick-access.png" alt="Void Quick Access Search" width="520">
</p>

### 8. Quick Create Popup (Fast Create)
<p align="center">
  <img src="docs/assets/quick-create.png" alt="Void Quick Create Popup" width="540">
</p>

### 9. Instant Create Command
<p align="center">
  <img src="docs/assets/instant-create.png" alt="Void Instant Create Command" width="520">
</p>

### 10. Password Generator Popup
<p align="center">
  <img src="docs/assets/pwgen.png" alt="Void Password Generator" width="400">
</p>

### 11. Void Gatekeeper — Agent Consent Card
<p align="center">
  <img src="docs/assets/gatekeeper-consent.png" alt="Void Gatekeeper Agent Consent Card" width="480">
</p>

### 12. Tamper-Evident Activity & Audit Log
<p align="center">
  <img src="docs/assets/audit-log.png" alt="Void Activity and Audit Log" width="760">
</p>

### 13. Agent Broker Policy Editor
<p align="center">
  <img src="docs/assets/broker-policy.png" alt="Void Agent Broker Policy Editor" width="760">
</p>

### 14. Animated Update Splash
<p align="center">
  <img src="docs/assets/update-splash.png" alt="Void Animated Update Splash" width="340">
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
- Download `Void.AppImage` (supports in-place delta auto-updates via Velopack).

---

## 🛠️ Configuration & Keyboard Shortcuts

Open **File > Settings** (or click the gear icon in the sidebar) to configure **Vaults** (Void Native PQ, Age+Git, and optional `gopass` compatibility), **AI & Privacy Firewall**, **Void Gatekeeper / Pinentry**, **Clipboard auto-purge**, **Onboarding**, **Theme**, and **Keyboard Shortcuts**.

| Action | Default Windows/Linux | Default macOS |
|---|---|---|
| **Toggle Quick Access (Global)** | `Ctrl+Shift+P` | `Cmd+Shift+P` |
| **Toggle PW Generator (Global)** | `Ctrl+Shift+G` | `Cmd+Shift+G` |
| **Copy Password (In-App)** | `Ctrl+C` | `Cmd+C` |
| **Copy Username (In-App)** | `Alt+U` | `⌥+U` |
| **Copy TOTP (In-App)** | `Alt+O` | `⌥+O` |
| **Edit Secret (In-App)** | `Alt+E` | `⌥+E` |
| **Rename / Move Secret (Dashboard)** | `F2` | `F2` |
| **Quick Create Popup (In-App)** | `Ctrl+N` / `Ctrl+Shift+N` | `Cmd+N` / `Cmd+Shift+N` |
| **Instant Create (In Quick Access)** | `/new domain user` | `/new domain user` |

---

## 🏗️ Development

### Prerequisites
Make sure you have [Node.js](https://nodejs.org) (v20+) and [Go](https://go.dev/) (v1.22+ for `pinentry-void` and `void-gatekeeper-ipc`) installed. If you mount legacy OpenPGP stores, also install `gopass`.

```bash
# Verify prerequisites
node -v
go version
# Optional (for legacy gopass vault compatibility)
gopass version
```

### Install Dependencies
```bash
npm install
```

### Run Locally

`npm run dev` only starts the Vite renderer dev server (`http://localhost:5173`) — it does not launch Electron on its own.

**Option 1: Hot reload (renderer HMR)**

Open two terminals:

```bash
# Terminal 1 — start Vite renderer dev server
npm run dev

# Terminal 2 — compile Electron main process and launch the app
npm run build:electron
npm start
```

When Electron starts, it automatically detects `http://localhost:5173` via `checkDevServer()` and connects to Vite for hot reload. In development mode, Void also uses an isolated `userData` directory (`void-desktop-dev`) so it can run alongside an installed copy without cache-lock conflicts.

**Option 2: Run from a local build**

```bash
npm run build
npm start
```

This compiles both the Electron main process (`dist-electron/`) and the renderer bundle (`dist/`) and launches Void directly.

### Build Application & Pinentry Binary
```bash
# Build Electron main + Vite renderer
npm run build

# Build the Go pinentry-void binary into dist-pinentry/<os>-<arch>/
npm run build:pinentry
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

### Run Tests & Screenshot Capture
```bash
# Run unit tests (Vitest)
npm run test

# Run Go pinentry tests
cd pinentry && go test -v ./...

# Run Rust void-core unit tests
cd core && cargo test --lib

# Run Android unit tests & assemble debug APK
cd android && ./gradlew testDebugUnitTest assembleDebug

# Run Playwright end-to-end tests
npm run test:e2e

# Regenerate all marketing screenshots in docs/assets/ (run npm run build first)
node scripts/capture-screenshots.js
```

---

## 📚 Documentation

- **[Void Documentation Site](docs/docs.html)** — Multi-page guides covering Void Native PQ vaults, Intent Bar, Privacy Firewall, Agent Broker, and Void Drop.
- **[Void for Android](docs/android.html)** — Dedicated Void Android marketing page with real screenshots, YubiKey NFC triple-applet overview, and Obtainium APK downloads.
- **[Void for Android Documentation](docs/android-docs.html)** — Setup, YubiKey NFC (PIV, FIDO2, OpenPGP), GitHub Deploy Key onboarding, 4-layer biometrics, Autofill, and build-from-source guide.
- **[Void Android Developer Guide](android/README.md)** — Gradle multi-module layout (`:app`, `:core-hardware`, `:core-sync`, `:feature-autofill`), build/test commands, signing env vars, and demo screen intents.
- **[Void Core (`void-core`)](core/README.md)** — Shared Rust crypto, vault backends, TOTP, pwgen, and UniFFI bindings crate.
- **[RFC 0003: Void Android Architecture](rfcs/0003-void-android.md)** — Shared Rust `void-core`, UniFFI boundary, triple-applet hardware transport, and Obsidian MD3 design specification.
- **[Void Native Vault Format (`void-native` v1)](docs/void-native-format.md)** — Post-quantum `age` format specification, opaque UUID layout, three-way merge semantics, and independent CLI recovery.
- **[Agent Credential Broker (`void-run` & `void-mcp`)](docs/agent-broker.md)** — Setup and security guide for opaque `void://` handles, scoped HTTP proxy, subprocess runner, and MCP integration.
- **[Void Origin Bridge (Browser Extension)](extensions/void-origin-bridge/README.md)** — Opt-in origin-only MV3 companion for Void's Outbound Privacy Firewall.
- **[Self-Hostable Void Drop Signaling Relay](contrib/signaling/README.md)** — Zero-dependency Node/Docker signaling relay, TLS reverse proxy examples, and STUN/TURN setup for Void Drop v2.
- **[Void Pinentry (`pinentry-void`)](pinentry/README.md)** — Architecture, Assuan protocol coverage, fallback chains, paths, and CLI reference for Void Gatekeeper's GPG bridge.
- **[Release Process](RELEASE.md)** — Step-by-step release runbook (Velopack packaging, rulesets, tagging, and curated notes).
- **[Pull Request Process](PULL_REQUESTS.md)** — Two-stage PR workflow and templates for both `git` and `jj`.

---

## 📄 License

Distributed under the MIT License. See [LICENSE](LICENSE) for more information.
