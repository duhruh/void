# RFC 0003: Void Android — Unified `age` + `gopass` Mobile Client with YubiKey NFC & Biometric Hardware Security

- **Status:** Draft / Proposed
- **Target Release:** Void Android v1.0
- **Authors:** David Rivera & Contributors
- **Created:** 2026-12-25
- **Related:**
  - [RFC 0001: Void v2 — Post-AI Security Evolution & Crypto-Agnostic Secrets Architecture](./0001-post-ai-security-evolution.md)
  - [RFC 0002: AI-Native Void](./0002-ai-native-void.md)
  - [Void Native Vault Format (`void-native` v1)](../docs/void-native-format.md)

---

## 1. Executive Summary & Vision

Today, using a YubiKey over NFC with a `gopass` store on Android requires stitching together two separate apps (**OpenKeychain** + **Android Password Store**), manually juggling external SSH keys for Git sync, typing smartcard PINs on-screen, and accepting zero support for modern **`age`** encryption (`age-plugin-yubikey`, `age-plugin-fido2-hmac`, or hybrid post-quantum `age1pq1...`).

**Void Android** replaces that entire stack with a single, self-contained **Material Design 3** mobile client aligned with **Void v3's Obsidian Singularity** design system and supporting **both the new `age` ecosystem and legacy `gopass`/OpenPGP out of the box** from day one:

- **Shared Rust core (`core/`) + Native Kotlin/Compose (`android/`):** Both live inside this monorepo so Void Desktop (per [RFC 0001](./0001-post-ai-security-evolution.md)) can reuse the exact same audited crypto, vault, and secret-parsing engine via N-API / CLI.
- **Triple-applet YubiKey NFC & USB-C support:** Seamlessly routes **PIV** (`age-plugin-yubikey`), **FIDO2 CTAP2** (`age-plugin-fido2-hmac`), and **OpenPGP** (legacy `.gpg`) through a single **Void NFC Gatekeeper Sheet** with PIN lockout protection.
- **Hardware-backed Git sync onboarding:** Generates non-extractable SSH keys inside Android's `StrongBox`/TEE keystore, with both an automated **GitHub Deploy Key via OAuth Device Flow** (discarding the OAuth token immediately after setup) and a **universal self-service SSH key flow** for any Git host.
- **Real cryptographic biometrics:** Uses `BIOMETRIC_STRONG` (fingerprint or hardware-backed 3D/ML Face Unlock) across four security layers—not just a cosmetic lock screen.
- **Uniquely Void v3 UX:** Carries over Void's Obsidian Singularity visual identity (`#08070D` / `#FAF9FD`, violet-to-cyan `[◉]` singularity emblem, `Space Grotesk` / `Plus Jakarta Sans` / `JetBrains Mono`, glassmorphic surfaces), Quick Access with `/new domain user` instant creation, Quick Settings Tiles, in-memory attachment viewing, and Void Drop mobile.

---

## 2. Architecture & Monorepo Layout (`core/` + `android/`)

### 2.1 Why Native Kotlin + Jetpack Compose + Shared Rust `void-core` (UniFFI)

| Alternative | Why Rejected |
|---|---|
| **Electron / Capacitor / React Native / Flutter** | Slow cold-start hurts Android `AutofillService` inline keyboard suggestions (`<150 ms` target); awkward native bridging for timing-sensitive NFC `IsoDep`, USB-C CCID, `StrongBox`, and `BiometricPrompt.CryptoObject`. |
| **Pure Kotlin/JVM Crypto (`yubikit` + Bouncy Castle)** | No mature, audited JVM library covers `age1pq1...` (`mlkem768x25519`), `age-plugin-yubikey` (`piv-p256`/`p256tagv2`), and `age-plugin-fido2-hmac` (`hmac-secret`) together; creates a dead-end fork separate from RFC 0001 Desktop backends. |
| **Native Kotlin/Compose + Rust `void-core` (Selected)** | Instant native Autofill & MD3 UI, rock-solid `yubikit-android` NFC/USB-C transports, one audited Rust crypto/vault engine covering every `age` and OpenPGP mode, and direct reuse by Void Desktop. |

### 2.2 System Architecture

```mermaid
flowchart TD
    subgraph UI["Android UI & System Entry Points (Kotlin + Jetpack Compose MD3)"]
        APP["Vault Browser / Search / Secret Detail / TOTP"]
        GKUI["Void NFC Gatekeeper Sheet"]
        AF["Android AutofillService (Inline Chips)"]
        QS["Quick Access / Quick Create / PWGen Tiles & Widget"]
    end

    subgraph Platform["Android Platform Services"]
        YK["yubikit-android (PIV, FIDO2, OpenPGP via NFC IsoDep & USB-C CCID)"]
        KS["AndroidKeyStore / StrongBox + BiometricPrompt (Class 3 Enforcement)"]
        GIT["JGit + Apache MINA SSHD + WorkManager Sync Queue"]
        GH["GitHub OAuth Device Flow (One-Time Setup Only)"]
    end

    subgraph Core["Shared Rust Engine: void-core (via Mozilla UniFFI)"]
        API["FFI Layer + HardwareTransport Callbacks"]
        MODEL["SecretParser / QuickCreate / TOTP / CSPRNG PwGen"]
        CRYPTO["CryptoProvider (age PQ, piv-p256, fido2-hmac, OpenPGP rpgp)"]
        VB["VaultBackend Registry & Auto-Detector"]
    end

    subgraph Vaults["Supported Git Vault Formats"]
        VN["VoidNativeBackend (vault.json + index.age + UUID blobs)"]
        AG["AgeGitBackend (.age-recipients + *.age)"]
        GP["GopassGpgBackend (.gpg-id + *.gpg)"]
    end

    APP --> API
    GKUI --> YK
    GKUI --> KS
    AF --> API
    QS --> API
    APP --> GIT
    GH --> KS
    GIT --> KS
    API --> MODEL
    API --> CRYPTO
    API --> VB
    CRYPTO -->|"Callback: PIV ECDH / FIDO2 hmac-secret / OpenPGP APDU"| YK
    VB --> VN
    VB --> AG
    VB --> GP
```

### 2.3 Monorepo Directory Layout

```text
void/
├── core/                         # Shared Rust `void-core` crate (Android via UniFFI; Desktop via N-API later)
│   ├── Cargo.toml
│   ├── uniffi-bindgen/           # Kotlin binding generator binary
│   └── src/
│       ├── crypto/               # age (X25519, age1pq1, piv-p256/p256tagv2, fido2-hmac) + OpenPGP (rpgp + openpgp-card)
│       ├── vault/                # VaultBackend: VoidNativeBackend, AgeGitBackend, GopassGpgBackend
│       ├── model/                # SecretParser, QuickCreate, TOTP, CSPRNG PwGen
│       └── ffi/                  # UniFFI exports + HardwareTransport / SmartCardBridge callback traits
├── android/                      # Native Kotlin + Jetpack Compose Android app
│   ├── app/                      # Compose Obsidian MD3 UI, Gatekeeper NFC Sheet, Tiles, Widgets, Void Drop
│   ├── core-hardware/            # yubikit-android (PIV + FIDO2 + OpenPGP) NFC/USB-C bridge + StrongBox/BiometricPrompt
│   ├── core-sync/                # JGit + Apache MINA SSHD keystore bridge, GitHub Device Flow, WorkManager queue
│   └── feature-autofill/         # Android AutofillService, AssistStructure parser, domain/package matcher, inline chips
├── docs/                         # Desktop & Android marketing pages (index.html, android.html), docs, screenshots
├── rfcs/                         # RFC 0001, RFC 0002 (AI-Native Void), RFC 0003 (Void Android)
└── src/                          # Existing Void Desktop (Electron + React v3.x)
```

---

## 3. Crypto Engine & Triple-Applet YubiKey NFC/USB-C Architecture

### 3.1 Day-One Supported Crypto Mechanisms

All five mechanisms are first-class in `core/` from Milestone 0 so users can run pure `age`, hybrid post-quantum, hardware PIV, hardware FIDO2, and legacy `gopass`/OpenPGP simultaneously—even within the same multi-vault installation:

| Mechanism | Stanza / Key Format | Rust Crate / Implementation in `void-core` | Android Hardware Bridge (`core-hardware`) |
|---|---|---|---|
| **`age-plugin-yubikey` (PIV)** | `age1yubikey1...` / `piv-p256` & `p256tagv2` | Custom `age::Identity` & `age::Recipient` over P-256 ECDH + HKDF-SHA256 + ChaCha20-Poly1305 | `yubikit-android:piv` (`PivSession.calculateSecret` on retired slots `82`–`95`, NFC & USB-C) |
| **`age-plugin-fido2-hmac` (FIDO2)** | `age1fido2hmac...` / `fido2-hmac` | Custom `age::Identity` deriving symmetric identity from CTAP2 `hmac-secret` output; strict RAM zeroization after use | `yubikit-android:fido` (`Ctap2Session.getAssertion` + `hmac-secret` extension over NFC & USB-C) |
| **Hybrid Post-Quantum `age`** | `age1pq1...` / `mlkem768x25519` | Native `age` crate (`ML-KEM-768 + X25519` hybrid HPKE) | Optional on-device `AGE-SECRET-KEY-PQ-1...` sealed by `AndroidKeyStore` (`StrongBox` + `BiometricPrompt`) |
| **Classic `age` & SSH Recipients** | `age1...` (X25519), `ssh-ed25519`, `ssh-rsa`, `scrypt` | Native `age` crate + optional import of `scrypt`-encrypted `~/.config/gopass/age/identities` | Optional `StrongBox`-sealed local identity cache; passphrase prompt for encrypted identity files |
| **Legacy `gopass` OpenPGP** | `.gpg` (PKESK + SEIPD), RSA 2048–4096, `cv25519`, NIST P-256/384/521 | `rpgp` + `openpgp-card-rpgp` (supports legacy OpenPGP & RFC 9580 v6) | Raw `IsoDep` (NFC, ~8 s extended timeout) / `UsbManager` (CCID) APDU callback bridged into `openpgp-card` |

> [!NOTE]
> **`age-plugin-fido2-hmac` NFC UX & Security Note:** Unlike PIV (where the private key never leaves the chip), `fido2-hmac` derives the decryption key seed from the authenticator's 32-byte `hmac-secret` output inside volatile memory. Void must: (1) prompt the user to **hold the YubiKey steady** during the NFC tap + UP/UV ceremony with haptic feedback on completion, and (2) immediately `zeroize` the derived identity bytes as soon as the secret is decrypted.

### 3.2 Unified Decrypt Flow (Void NFC Gatekeeper)

A single YubiKey 5 NFC can hold **PIV**, **FIDO2**, and **OpenPGP** simultaneously. Void inspects the ciphertext header first and routes automatically to the right applet:

```mermaid
sequenceDiagram
    participant User
    participant App as Void Android UI / Autofill
    participant Core as void-core (Rust / UniFFI)
    participant KS as StrongBox + BiometricPrompt
    participant YK as YubiKey (NFC / USB-C)

    User->>App: Open or Autofill secret
    App->>Core: Request secret entry (check short RAM cache)
    alt RAM cache hit (within 30-60s, screen stayed on)
        Core-->>App: Return decrypted SecretData
    else Hardware unlock required
        Core->>Core: Parse header stanzas / PKESK -> identify applet (PIV / FIDO2 / OpenPGP)
        Core-->>App: Prompt Gatekeeper (applet, slot/fingerprint, key label)
        opt Biometric-Sealed PIN enabled
            App->>KS: Authenticate BIOMETRIC_STRONG
            KS-->>App: Unseal applet PIN in RAM
        end
        User->>YK: Tap YubiKey (NFC) or plug in (USB-C)
        YK->>YK: Check PIN retry counter FIRST (abort if <= 1)
        YK->>Core: PIV calculateSecret / FIDO2 hmac-secret / OpenPGP DECIPHER
        Core->>Core: Decrypt payload strictly in RAM & zeroize intermediates
        Core-->>App: Return SecretData (cached 30-60s; wiped on ACTION_SCREEN_OFF)
    end
```

### 3.3 Zero-Tap Local Encryption (Create / Edit)

Creating or editing secrets **never requires a YubiKey tap**:
- **`.age` / `VoidNativeBackend`:** Encrypts directly in RAM to all recipients listed in `.age-recipients` or `vault.json` (`age1yubikey1...`, `age1pq1...`, `age1...`, `ssh-ed25519`, `age1fido2hmac...` public recipient data).
- **`.gpg` (`GopassGpgBackend`):** Resolves `.gpg-id` walking upward from the entry folder to the store root and encrypts using public keys auto-loaded from `<repo>/.public-keys/`, fetched via the card's `0x5F50` URL, or imported from `.asc`.

### 3.4 UniFFI Hardware Transport Interface Sketch

Kotlin implements a single `HardwareTransport` callback interface and passes it into `void-core` during an active NFC/USB-C Gatekeeper session:

```rust
#[uniffi::export(callback_interface)]
pub trait HardwareTransport: Send + Sync {
    /// Returns remaining PIN attempts for the requested applet before VERIFY is sent.
    fn get_pin_attempts(&self, applet: CardApplet) -> Result<u8, HardwareError>;

    /// PIV ECDH (age-plugin-yubikey): retired slots 0x82..0x95, uncompressed P-256 peer point.
    fn piv_calculate_secret(
        &self,
        slot: u8,
        pin: Vec<u8>,
        peer_public_key_sec1: Vec<u8>,
    ) -> Result<Vec<u8>, HardwareError>;

    /// FIDO2 CTAP2 getAssertion + hmac-secret (age-plugin-fido2-hmac).
    fn fido2_hmac_secret(
        &self,
        rp_id: String,
        credential_id: Vec<u8>,
        salt: Vec<u8>,
        pin: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, HardwareError>;

    /// OpenPGP raw APDU transceive (legacy gopass via openpgp-card-rpgp).
    fn openpgp_transceive(&self, apdu: Vec<u8>) -> Result<Vec<u8>, HardwareError>;
}
```

### 3.5 Triple-Applet PIN Lockout Guard

Void maintains independent retry checks and **refuses to send `VERIFY`** when remaining retries reach `<= 1` unless the user explicitly overrides with a hardware-lockout warning:

| Applet | Retry Counter Source | Lockout Guard Threshold |
|---|---|---|
| **PIV (`age-plugin-yubikey`)** | `PivSession.getPinAttempts()` | Abort & warn at `<= 1` attempt left |
| **FIDO2 (`age-plugin-fido2-hmac`)** | CTAP2 `ClientPin` `getPinRetries()` | Abort & warn at `<= 1` attempt left |
| **OpenPGP (`gopass` `.gpg`)** | Application DO `0xC4` byte 4 (`PW1` retries) | Abort & warn at `<= 1` attempt left |

### 3.6 Onboarding Discovery (Single Tap)

During setup, a single YubiKey tap inspects all three applets in sequence:
1. Reads PIV retired slots (`82`–`95`) to discover `age1yubikey1...` recipients and slot metadata.
2. Reads OpenPGP Application Related Data (`0x6E`) to discover the `DEC` subkey fingerprint, algorithm, and optional `0x5F50` public-key URL.
3. Records FIDO2 capability (presence of `hmac-secret` + PIN status) for importing `age-plugin-fido2-hmac` identity stubs.

---

## 4. Pluggable Vault Backends & `VoidNativeBackend` Mobile UX

### 4.1 Auto-Detection, Exact `void-native` v1 Compatibility & Multi-Mount Matrix

When cloning or opening a Git repository, `void-core` inspects the root directory and registers the matching backend automatically. Multiple vaults (e.g., legacy `gopass` alongside a new `age` PQ vault during migration) can be mounted simultaneously:

| Marker Files at Repo Root | Backend | Entry Files | Recipient Config | Compatibility |
|---|---|---|---|---|
| `vault.json` + `index.age` | `VoidNativeBackend` | `entries/<uuid>.age`, `blobs/<uuid>.age` | `vault.json` | Exact [`void-native` v1](../docs/void-native-format.md) schema (`tombstones`, canonical SHA-256 `payloadHash`, `deviceId`, `conflictOf`, `conflictReason`, `payloadUnavailable`, opaque commit messages) |
| `.age-recipients` | `AgeGitBackend` | `*.age` | `.age-recipients` | `gopass --crypto age` & Void Desktop `AgeGitBackend` |
| `.gpg-id` (root / per-folder) | `GopassGpgBackend` | `*.gpg` | `.gpg-id` + `.public-keys/` | Classic `gopass` / `pass` stores |

### 4.2 `VoidNativeBackend` Desktop Interoperability & Merge Rules

Void Android adheres strictly to [docs/void-native-format.md](../docs/void-native-format.md):
- **UUIDv4 validation:** Every filename inside `entries/` and `blobs/` matches `/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i`.
- **Canonical `payloadHash`:** Deterministic SHA-256 hex digest over canonically sorted payload fields (`secret`, `metadata`, `body`, `attachmentRef`, `blobUuid`) so concurrent rotations are detected without decrypting unrelated entries.
- **Deterministic three-way `index.age` merge:** Disjoint additions preserved; uncontested deletes honor `tombstones` and unlink orphaned blobs; edit-vs-delete preserves the edited entry; concurrent divergence keeps the deterministic winner (`updatedAt`, `deviceId`, `payloadHash`, `path`) and stores the loser under a conflict copy UUID (` (conflict)`, `conflictOf`, `conflictReason: "concurrent_edit"`, `payloadUnavailable` if ciphertext is unavailable).
- **Opaque commit messages:** Always commits using fixed messages (`void: init vault`, `void: update entry`, `void: remove entry`, `void: update binary`, `void: sync index`, `void: update policy`) so Git history never leaks secret paths.
- **Policy safety:** Incoming remote `BrokerPolicy` escalations are never auto-activated on mobile; narrowing changes apply cleanly and unknown policies default to deny-all.

### 4.3 `VoidNativeBackend` Encrypted Index Strategy on Mobile

Because `VoidNativeBackend` hides all filenames inside `index.age`, instant **Android Autofill** and **Quick Access** search support two user-selectable modes:

1. **Biometric-Sealed Local Index Cache (Recommended Default):** After unlocking `index.age` once, Void stores **only** the non-secret lookup projection (`uuid → path, type, webDomain, appPackage, tags`) encrypted under a `StrongBox`/TEE `AES-256-GCM` key gated by `BIOMETRIC_STRONG`. Zero passwords or notes are ever cached on disk. Autofill chips and fuzzy search respond instantaneously without tapping your YubiKey, while decrypting an actual secret still requires hardware unlock.
2. **Strict RAM-Only Index:** `index.age` is never persisted in a local cache; the lookup table lives solely in volatile RAM and clears immediately on `ACTION_SCREEN_OFF` or lock timeout.

---

## 5. Effortless Git Sync & Hardware-Backed SSH Onboarding

### 5.1 Flow A: Automated GitHub Deploy Key via OAuth Device Flow (Zero Backend)

Void requires **no hosted Void server** for GitHub onboarding:

1. User taps **"Connect with GitHub"** → Void starts GitHub's **OAuth Device Flow** (`POST https://github.com/login/device/code`), displays the short user code, and opens `github.com/login/device` in the browser.
2. Void generates a **non-extractable hardware SSH keypair** directly inside `AndroidKeyStore` (`ECDSA P-256` / `ecdsa-sha2-nistp256` preferred, or `RSA-2048/4096` fallback).
3. User picks their vault repository (e.g., `duhruh/passwords`).
4. Void uploads the public key as a **single-repo Deploy Key** (`POST /repos/{owner}/{repo}/keys`, `read_only: false`, titled e.g. `Void Android (<device>)`).
5. **Void immediately discards the GitHub OAuth token** from memory (never persisted to disk). Ongoing `git pull` / `git push` runs strictly over SSH using only that repo-scoped hardware key.

> [!IMPORTANT]
> **GitHub Setup Permission Tradeoff:** Creating a repository Deploy Key via the REST API requires either:
> - **OAuth App Device Flow** with temporary `repo` scope (simplest setup; token is used once to register the Deploy Key and discarded immediately—no persistent broad token lives on the phone), or
> - **Account SSH Key option** (`POST /user/keys`) using the narrower `write:public_key` OAuth scope when the user mounts **multiple private repos** on the same account (note: the resulting SSH key grants account-wide repo access).
> - *(Future alternative)* A Void GitHub App requesting only `Contents: Read & Write` or per-repo `Administration` permission can replace the temporary OAuth `repo` scope if desired.

### 5.2 Flow B: Universal Self-Service Hardware SSH Key

Always available for GitHub, GitLab, Gitea, Forgejo, and self-hosted Git servers (and zero OAuth registration needed):

1. Void generates the hardware-backed SSH key inside `AndroidKeyStore` (`StrongBox`/TEE).
2. Displays a clean onboarding card with:
   - **One-tap Copy Public Key** (`ecdsa-sha2-nistp256 ...` or `ssh-rsa ...`).
   - **Direct Deep Links** to `https://github.com/<owner>/<repo>/settings/keys/new` (Deploy Key) or `https://github.com/settings/ssh/new` (Account SSH Key).
   - **"Test & Clone"** button to verify SSH authentication and clone immediately.

### 5.3 JGit + Apache MINA SSHD Hardware Key Bridge & Offline Sync

- **Why ECDSA P-256 / RSA for Git SSH:** Standard Android KeyMint / `StrongBox` hardware natively supports `secp256r1` (`ECDSA P-256`) and `RSA-2048`, whereas `Ed25519` is generally not natively hardware-backed in `AndroidKeyStore`. Using hardware-backed `ECDSA P-256` (or `RSA`) keeps the SSH private key physically non-extractable inside the secure chip while remaining natively supported by GitHub and OpenSSH.
- **Custom Signer Bridge:** `core-sync` plugs an `AndroidKeyStoreSSHSignature` wrapper into Apache MINA SSHD (JGit's SSH transport) so challenge signing executes inside `StrongBox`/TEE without ever exporting private key bytes.
- **Offline-First Writes:** Every secret create/edit/delete commits locally to the JGit working tree immediately and enqueues a background push via `WorkManager` with exponential backoff and clean conflict resolution (`VoidNative` three-way index merge; fast-forward rebase for non-overlapping updates; explicit conflict prompt if the exact same entry changed on two devices).

---

## 6. Four-Layer Biometric Security Model (Face Unlock & Fingerprint)

### 6.1 Class 3 (`BIOMETRIC_STRONG`) vs. Class 2 (`BIOMETRIC_WEAK`) Policy

Android enforces two biometric security tiers:
- **Class 3 (`BIOMETRIC_STRONG`):** Hardware-verified fingerprint sensors and depth/ML Face Unlock (e.g., Pixel 8/9/10 Face Unlock). **Permitted** to unlock `AndroidKeyStore` / `StrongBox` cryptographic keys via `BiometricPrompt.CryptoObject`.
- **Class 2 (`BIOMETRIC_WEAK`):** 2D camera face unlock on devices without Class 3 face hardware. **Forbidden** by Android from gating hardware cryptographic keys.

Void detects device capability at runtime:
- On **Class 3 Face/Fingerprint** devices, Face Unlock or Fingerprint can cryptographically unlock all four layers.
- On **Class 2 Face** devices, Face Unlock may optionally gate the UI App Lock screen (Layer 1), while cryptographic Layers 2–4 strictly require Fingerprint or device credential fallback—never silently downgrading cryptographic enforcement.

### 6.2 The Four Layers

| Layer | Protected Asset | Keystore Backing | UX & Security Behavior |
|---|---|---|---|
| **1. Vault App Lock** | Entire Void UI + `FLAG_SECURE` recents shield | `BiometricPrompt` (configurable timeout: Immediate / 30s / 1m / 5m) | Prevents shoulder-surfing or unlocked-phone access to folder trees, domains, and notes. |
| **2. Biometric-Sealed YubiKey PINs** | Independent PIV, FIDO2, and OpenPGP User PINs | `StrongBox` → TEE `AES-256-GCM` (`setUserAuthenticationRequired(true)`) | **Face/Fingerprint → tap YubiKey NFC → unlocked.** True 3FA (something you are + have + physical key) with no shoulder-surfable PIN typing. Users can alternatively pick short RAM cache or prompt-every-time. |
| **3. Hardware-Backed Git SSH Key** | `ECDSA P-256` / `RSA` SSH signing key for Git sync | `StrongBox` → TEE non-extractable keypair | Three modes: *Unlock on app open* (5-min auth window), *Biometric per push*, or *Unattended background pull* (separate read-only/unauthenticated-key option if desired). |
| **4. Sealed Mobile Index & Optional `age1pq1` Key** | `VoidNativeBackend` non-secret index projection + optional on-device `AGE-SECRET-KEY-PQ-1...` | `StrongBox` → TEE `AES-256-GCM` (`BIOMETRIC_STRONG`) | Instant Autofill/search with zero plaintext filenames on disk; optional phone-only PQ decryption without a YubiKey tap (opt-in only). |

**Biometric Re-enrollment Handling:** Keys generated with `setInvalidatedByBiometricEnrollment(true)` (default for maximum security) throw `KeyPermanentlyInvalidatedException` if the user adds a new face or fingerprint. Void catches this gracefully and walks the user through re-sealing PINs or rotating the device SSH key—never crashing or losing vault data (all vault secrets remain intact in Git and on the YubiKey).

---

## 7. Brand Identity & Feature Scope

### 7.1 Void v3 Obsidian Singularity Visual System

Void Android matches Void Desktop v3.x (`docs/index.html`, `src/assets/dark.svg`, `src/assets/light.svg`) pixel for pixel in color, elevation, and typography:

| Token | Obsidian Dark (Default) | Light Mode | AMOLED Black |
|---|---|---|---|
| **Background Surface** | `#08070D` | `#FAF9FD` | `#000000` |
| **Glass Surface** | `rgba(16, 14, 24, 0.56)` | `rgba(255, 255, 255, 0.72)` | `rgba(12, 10, 18, 0.72)` |
| **Elevated Card / Sheet** | `#171422` | `#FFFFFF` | `#0D0B14` |
| **Primary Accent (Violet)** | `#B599FF` / `#7C3AED` | `#5B21B6` / `#6D28D9` | `#B599FF` / `#7C3AED` |
| **Singularity Highlight** | `#E0F2FE` / `#38BDF8` / `#3CD3C1` | `#0284C7` / `#0D9488` | `#E0F2FE` / `#38BDF8` |
| **Alert / Lockout Warning** | `#FB7185` / `#F59E0B` | `#E11D48` / `#D97706` | `#FB7185` / `#F59E0B` |
| **Text Primary / Soft** | `#F2EFF9` / `rgba(226,220,242,0.62)` | `#171426` / `rgba(34,27,58,0.62)` | `#F2EFF9` / `rgba(226,220,242,0.62)` |
| **Hairline Border** | `rgba(255, 255, 255, 0.10)` | `rgba(74, 59, 117, 0.15)` | `rgba(255, 255, 255, 0.12)` |

- **Typography:** `Space Grotesk` (headings), `Plus Jakarta Sans` (body), `JetBrains Mono` (fingerprints, TOTP codes, secret paths, SSH keys).
- **Emblem:** Void `[◉]` singularity mascot adapted as Android adaptive launcher icons (`ic_launcher_foreground.xml` / `ic_launcher_background.xml`) and animated pulse inside the splash screen and **Void NFC Gatekeeper Sheet**.

### 7.2 Core Essentials (Full OpenKeychain + Password Store Replacement)
- **Exact secret format compatibility:** Mirrors `src/main/gopass.ts` and `void-native` v1 (`secret`, `metadata`, `otpauth://`, Markdown notes rendered safely in native Compose—no WebView XSS).
- **Android `AutofillService`:** Matches browser `webDomain` (Chrome, Firefox, Brave, Edge, DuckDuckGo, etc.) against `websites/<domain>/...` and `url:` metadata, plus Android app package names (`androidapp://` or domain heuristic). Supports Android 11+ **inline keyboard suggestion chips**, lightweight Void NFC Gatekeeper overlay, and post-fill TOTP auto-copy.
- **Built-in TOTP (`otpauth://`):** Live 30-second countdown ring and one-tap copy inside secret details and post-autofill notifications.
- **Multi-vault switching & offline Git sync:** Root + mounted stores across all three backend formats.

### 7.3 Uniquely Void Signatures
- **Void NFC Gatekeeper Sheet:** Mobile counterpart to `pinentry-void` / Void Gatekeeper—glassmorphic Obsidian bottom sheet displaying crypto badge (`age PIV` / `age FIDO2` / `age PQ` / `OpenPGP`), slot/fingerprint, live PIN retry counter, biometric unlock trigger, animated `[◉]` NFC pulse, steady-hold FIDO2 prompt, and haptic confirmation.
- **Void Quick Access + `/new domain user` Instant Create:** Reachable via **Quick Settings Tile**, App Shortcut, or Home Screen Search Widget. Mirrors `src/renderer/utils/quickCreate.ts` (`websites/` & `pins/` prefixes, 24-char default without symbols, `username`/`url` metadata, duplicate warnings, zero YubiKey tap to encrypt & queue background sync).
- **Void Quick Create & PWGen Bottom Sheets:** `Website` / `PIN` / `Generic` tabs plus a standalone **PWGen Quick Settings Tile** (CSPRNG password, XKCD passphrase, numeric PIN).
- **In-Memory Binary Attachment Viewer:** Decrypts and displays `.png`/`.jpg`/`.webp`/`.pdf` attachments strictly from RAM via `BitmapFactory` / in-memory `PdfRenderer` (works for both `VoidNativeBackend` `.age` blobs and `gopass` `.gpg` binaries).
- **Void Drop Mobile:** Compatible with Void Desktop's Firebase RTDB + WebRTC E2EE v2/Envelope v3 protocol (`src/renderer/utils/voidDropSignaling.ts`), including QR code scanning to beam notes/files directly between Desktop and Phone strictly in RAM.
- **Dynamic HSL Accent Customizer & Seasonal Effects:** Optional Material You or custom HSL seed accents plus subtle Compose `Canvas` seasonal effects (`full` / `subtle` / `off`).

### 7.4 Explicitly Out of Scope for v1
- Desktop 3-pane workspace layout, Assuan `pinentry-void` daemon, and Velopack delta updater.
- Android `CredentialManager` Passkeys / WebAuthn provider (tracked as a post-v1 option).
- AI Agent Credential Broker (`void run`, `void-mcp`, HTTP proxy)—remains desktop/CLI scope per RFC 0001/0002.

---

## 8. Android Security Hardening Checklist

| Priority | Control | Acceptance Criteria |
|---|---|---|
| **P0** | Screen-capture & recents protection | `FLAG_SECURE` enabled by default on all sensitive activities, overlays, and Gatekeeper sheets. |
| **P0** | RAM-only decryption & attachment viewing | Zero plaintext secret content or decrypted binary attachments written to internal storage, cache, or external temp directories. |
| **P0** | Triple-applet PIN lockout guard | `VERIFY` is blocked and user is warned when PIV, FIDO2, or OpenPGP remaining retries reach `<= 1`. |
| **P0** | Native Compose Markdown rendering | Secret notes render strictly with native Compose spans (no WebView / HTML execution surface). |
| **P1** | Concealed clipboard + auto-purge | Android 13+ writes set `ClipDescription.EXTRA_IS_SENSITIVE = true`; copied secrets auto-clear after configurable delay (default `30s`, matching desktop `config.json`). |
| **P1** | Screen-lock & background RAM wipe | `ACTION_SCREEN_OFF` and lock timeout immediately clear the short-lived decrypted secret cache, derived `fido2-hmac` identity buffers, and strict RAM-only index. |
| **P1** | `StrongBox` → TEE fallback + `BIOMETRIC_STRONG` enforcement | Attempts `setIsStrongBoxBacked(true)` with explicit TEE fallback; Class 2 face unlock can never unlock cryptographic `KeyStore` entries. |
| **P1** | OAuth token non-persistence | GitHub Device Flow OAuth token exists only in volatile memory during onboarding and is cleared immediately after Deploy Key upload. |
| **P2** | Release APK hygiene & zero secret logging | No secret values, PINs, OAuth tokens, or decrypted payloads in `Logcat`; R8 shrinking enabled; SHA-256 checksums published with every signed GitHub Release APK. |

---

## 9. Five-Milestone Roadmap & Release Distribution

### Milestone 0 — `void-core` & Android Multi-Module Scaffold
- Implement `core/` (Rust + UniFFI) with `age` (`mlkem768x25519`, `X25519`, `piv-p256`/`p256tagv2`, `fido2-hmac`), `rpgp` + `openpgp-card-rpgp`, `VoidNativeBackend` (`void-native` v1 exact parity), `AgeGitBackend`, `GopassGpgBackend`, `SecretParser`, `QuickCreate`, `TOTP`, and CSPRNG `PwGen`.
- Scaffold `android/` multi-module Gradle project (`app`, `core-hardware`, `core-sync`, `feature-autofill`) with Void v3 Obsidian Singularity MD3 theme, typography, adaptive icons, and CI integration.

### Milestone 1 — Triple-Applet YubiKey NFC/USB-C, 4-Layer Biometrics, Git Sync Onboarding & Read UI
- `yubikit-android` PIV / FIDO2 CTAP2 / OpenPGP NFC & USB-C bridge with triple-applet PIN lockout guards.
- 4-layer `BiometricPrompt` + `StrongBox`/TEE engine with `KeyPermanentlyInvalidatedException` recovery.
- Hardware-backed SSH signer bridged into JGit + Apache MINA SSHD, GitHub Deploy Key OAuth Device Flow, universal self-service SSH key onboarding, and `WorkManager` offline queue.
- Full Obsidian MD3 read UI, multi-vault switcher, safe Compose Markdown, live TOTP, `FLAG_SECURE`, concealed auto-purging clipboard, `VoidNativeBackend` biometric-sealed index cache, and Void NFC Gatekeeper Sheet.

### Milestone 2 — Write Path: Quick Create, `/new`, Edit & Offline Auto-Sync
- Zero-tap multi-recipient encryption for `.age-recipients`, `vault.json`, and `.gpg-id`.
- Quick Create bottom sheet, `/new domain user` instant create, CSPRNG PWGen, edit/delete with `VoidNative` tombstones, and background `WorkManager` push.

### Milestone 3 — Android `AutofillService` & Quick Access Entry Points
- Native `AutofillService` with `webDomain` + app package matching across all three backends, Android 11+ inline keyboard suggestions, tap-to-decrypt overlay, and post-fill TOTP auto-copy.
- Quick Settings Tiles (`Void Search`, `Void PWGen`), App Shortcuts, and Home Screen Search Widget.

### Milestone 4 — Uniquely Void Polish, Release Pipeline, Docs & Marketing Page
- In-memory `.png`/`.jpg`/`.webp`/`.pdf` attachment viewer, Void Drop mobile (E2EE WebRTC v2/v3 + QR pairing), HSL accent customizer, AMOLED Dark, and optional subtle seasonal effects.
- GitHub Actions release integration (`Void-Android-arm64-v8a.apk`, `Void-Android-universal.apk`, `Void-Android-SHA256SUMS.txt`, Obtainium-ready) in `.github/workflows/build-and-release.yml` and `RELEASE.md`.
- Real rendered screenshots in `docs/assets/android/`, dedicated Android docs (`docs/android-docs.html` linked from `docs/docs.html`), updated `README.md`, and separate marketing page (`docs/android.html`) linked cleanly from `docs/index.html`.

### Distribution Strategy
- **Primary:** Signed APKs published directly to **GitHub Releases** (compatible with **Obtainium** for automatic, zero-store updates) with deterministic asset naming and SHA-256 verification.
- **Development:** Local `adb` debug/release installs during development.

---

## 10. Open Questions & Future Considerations

1. **Android `CredentialManager` Passkeys:** Should Void Android later act as a passkey provider synced inside `VoidNativeBackend` / `AgeGitBackend`?
2. **Tablet & Foldable Layouts:** Adaptive two-pane Compose layout echoing Void Desktop's dashboard on large screens.
3. **F-Droid / Google Play Distribution:** Whether to pursue reproducible F-Droid builds or Play Store listing after v1.0 stabilizes on GitHub Releases / Obtainium.
4. **Desktop Reuse of `core/`:** Define the N-API / CLI wrapper surface for `void-core` once Milestone 1 stabilizes so Desktop adopts it cleanly without duplicating crypto code.
5. **PQC Hardware Silicon Evolution:** Once native ML-KEM / ML-DSA YubiKey silicon ships, extend `HardwareTransport` and `CryptoProvider` with hardware-native PQ stanzas without altering vault or UI layers.
