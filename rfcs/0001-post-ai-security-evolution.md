# RFC 0001: Void v2 — Post-AI Security Evolution & Crypto-Agnostic Secrets Architecture

- **Status:** Draft / Proposed
- **Target Release:** Void v2.x
- **Authors:** David Rivera & Contributors
- **Created:** 2026-12-21

---

## 1. Executive Summary & Vision ("JJ for Personal Encryption & Secrets")

Void v1 was built as a Material Design 3 desktop wrapper around the `gopass` CLI and GnuPG (`gpg`). While that foundation works well in a classic single-tenant developer environment, **two shifts make a v2 architecture necessary**:

1. **AI broke the trusted-`localhost` assumption.** Autonomous coding agents, CLI assistants, browser agents, and local MCP servers now execute under the user's own OS account, sharing access to filesystems, environment variables, clipboards, and cached `gpg-agent` / hardware-token sessions.
2. **Cryptography is moving past legacy GnuPG.** The OpenPGP ecosystem split between IETF RFC 9580 (and post-quantum RFC 9980) and GnuPG's LibrePGP fork, while modern tools (`age`, `age-plugin-yubikey`, `age-plugin-fido2-hmac`, `age-plugin-tpm`, `age-plugin-se`) offer dramatically simpler, auditable, hybrid post-quantum (`ML-KEM-768 + X25519`) encryption.

**Core Vision:** Just as **Jujutsu (`jj`)** gives developers a clean, ergonomic, unified mental model decoupled from its underlying VCS storage backend (Git today, native backends tomorrow), **Void v2** becomes a **crypto-agnostic personal secrets abstraction and post-AI security firewall**. Users interact with five first-class concepts regardless of whether the underlying store is legacy `gopass`/GPG, native `age`+PQ over Git/JJ, or Void's encrypted-index native format:

| Unified Concept | Description |
|---|---|
| **Vaults** | Mounted logical stores backed by pluggable adapters (`GopassBackend`, `AgeGitBackend`, `VoidNativeBackend`). |
| **Typed Entries** | Structured records (`login`, `note`, `binary`, `api_credential`, `key`) with metadata, tags, and attachments. |
| **Identities / Keyrings** | Hardware keys (YubiKey PIV / OpenPGP / FIDO2), platform enclaves (TPM 2.0 / Secure Enclave), offline recovery keys, and contact public keys. |
| **Access Policies** | Per-entry rules controlling raw read permissions, hardware touch requirements, TTL leases, and AI agent brokering rules. |
| **VCS Sync Transports** | Pluggable history/sync layer supporting both `jj` and `git` without tying Void to a single VCS tool. |

### 1.1 Cryptography & Backend Strategy (GPG Horizon & Direct `age` + `jj`)

- **`age` (hybrid PQ) + `jj` is the primary recommendation:** All new vaults and Void Drops should default to `age` (`age1pq1...` hybrid post-quantum + hardware plugins) to address Harvest Now, Decrypt Later (HNDL) quantum risk and post-AI attacks. Newly initialized `AgeGitBackend` and `VoidNativeBackend` vaults default to **Jujutsu (`jj`)** via `jj git init` when `jj` is installed, falling back cleanly to `git` when `jj` is absent (with an explicit user override). Existing repositories auto-detect `.jj/` → `jj`, otherwise `.git/` → `git`.
- **GPG support horizon (~1–2 years, Void v2.x):** GPG remains fully supported side-by-side through Void v2.x via isolated pluggable adapters (`GopassBackend`, thin `OpenPgpCryptoProvider` / `OpenPgpSigningProvider` wrapping the existing `gpg` CLI handlers in `src/main/main.ts`, and `pinentry-void`). This keeps existing GPG workflows running without investing in new GPG engines and enables clean removal in a future major release without touching core code.
- **Why Void drives `age` directly instead of `gopass`'s `age` backend:** Decoupling from `gopass` is separate from retiring GPG. `GopassBackend` remains an optional, supported adapter (for both GPG and `gopass`+`age` stores) while Void focuses on features. Native `AgeGitBackend` and `VoidNativeBackend` drive `age` directly to eliminate plaintext filenames (`VoidNativeBackend`), avoid `gopass`'s scrypt-locked identity keyring on top of hardware keys, route `age-plugin` PIN/touch prompts natively into Void Gatekeeper without TTY hangs, and provide first-class `jj` sync support.

---

## 2. Post-AI Threat Model & Current Codebase Audit

### 2.1 Post-AI Threats

AI did not break AES-256, X25519, or RSA. It broke the security boundary that assumed *"any process running as my OS user is me"*:

- **Silent decryption via prompt injection:** A cached YubiKey PIN or unlocked `gpg-agent` session without mandatory physical touch (`UIF = On`) allows any prompt-injected CLI agent with shell access to silently run `gopass show` and exfiltrate secrets.
- **Plaintext inventory leakage:** `gopass` stores secret paths as unencrypted filenames on disk (e.g., `bank/chase.gpg`, `work/prod-db.gpg`). Any local tool, backup, or agent scanning `~/.password-store` learns every account and service you own without decrypting a single byte.
- **Agent credential sprawl:** Putting raw API keys in `.env` files, MCP configuration JSONs, or LLM context windows creates trivial exfiltration paths through indirect prompt injection or accidental log capture.
- **Desktop observation surfaces:** Clipboard history managers, screen-recall tools, and screenshot utilities can capture secrets after they leave Void unless explicitly marked concealed and auto-purged.
- **Harvest Now, Decrypt Later (HNDL):** Because vaults sync over Git (often hosted on GitHub/GitLab), classical RSA/ECC ciphertexts stored in permanent Git commit history remain exposed to future quantum decryption.

### 2.2 Audited Findings in Void v1 (Concrete P0/P1 Risks)

A direct audit of the current Void v1 codebase identified six high-priority security gaps to address immediately in Milestone 1:

| Severity | Finding | Current Location | Impact |
|---|---|---|---|
| **P0** | **Unsanitized Markdown → XSS in privileged Electron renderer** | `src/renderer/components/Dashboard.tsx` (`marked.parse` passed directly to `dangerouslySetInnerHTML`, ~line 1883) | A malicious note or secret imported into the vault can execute arbitrary JS in the Dashboard renderer, which exposes privileged preload IPCs (`window.gopass`, `window.gpg`, `window.clipboard`). |
| **P0** | **Arbitrary local file read IPC (`gpg:read-file-base64`)** | `src/main/main.ts` (`ipcMain.handle('gpg:read-file-base64', ...)`, ~line 1085) | Reads any filesystem path as base64 with no allowlist or user-picker token, amplifying any renderer compromise into full user-file exfiltration. |
| **P0** | **Plaintext binary attachments written to `%TEMP%`** | `src/main/main.ts` (`gopass:binary:read`, ~lines 755–774) | Uses `gopass fscopy <secret> <tempFile>` to write decrypted binary secrets to disk before reading and unlinking them; leaves plaintext recoverable on SSDs/backups or if Void crashes mid-read. |
| **P1** | **Plaintext Void Drop payloads persisted in `config.json`** | `src/main/config.ts` (`void_drops`, line 79), `src/renderer/components/Dashboard.tsx` (~lines 722–737), `src/renderer/components/VoidDrop.tsx` (~lines 145–150) | Unconsumed drops store plaintext `text`, `aesKeyHex`, `url`, and `preparedGpgPayload` in `%APPDATA%\Void\config.json` on disk—defeating the "volatile RAM only" guarantee and exposing secrets to any local reader. |
| **P1** | **Loopback TCP + token file IPC for Pinentry** | `src/main/pinentryServer.ts` (~line 105) | `mode: 0o600` is effectively a no-op on Windows; any local process running under the user account can read `pinentry.runtime.json`, grab the bearer token, and connect to `127.0.0.1:<port>` to spoof PIN prompts or probe status. |
| **P1** | **Unflagged OS clipboard writes** | `src/main/main.ts` (`clipboard:write`, ~line 801) | Calls plain `clipboard.writeText(text)` without OS exclusion markers (`ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory` on Windows; `org.nspasteboard.ConcealedType` on macOS), leaking copied secrets into OS clipboard history and recall tools. |

---

## 3. Feature Evolution Matrix

| Action | Feature / Area | Notes |
|---|---|---|
| **Keep** | Material Design 3 UI & dynamic themes | Core UX identity remains unchanged. |
| **Keep** | Quick Access overlay (`Ctrl+Shift+P`) | Keeps instant fuzzy search/copy workflow, routed through `window.vault`. |
| **Keep** | Password Generator overlay (`Ctrl+Shift+G`) | Upgraded to built-in CSPRNG backend. |
| **Keep** | Three-Pane Dashboard & Velopack delta updates | Preserved; gains Vaults, Identities, Audit Log, and Broker Policy views. |
| **Keep** | Screen-capture protection (`setContentProtection`) | Remains enabled by default on all sensitive windows. |
| **Keep** | Full `gopass` / GPG store compatibility | Existing stores (GPG and `gopass`+`age`) keep working side-by-side through Void v2.x (~1–2 year GPG horizon) via the optional `GopassBackend` adapter. |
| **Evolve** | `window.gopass.*` → `window.vault.*` | Generic vault IPC namespace with a temporary deprecation shim. |
| **Evolve** | `window.gpg.*` → `OpenPgpCryptoProvider` / `OpenPgpSigningProvider` | Thin adapters wrapping existing `gpg` CLI logic (no new OpenPGP.js/Sequoia-PGP engine), with a temporary deprecation shim. |
| **Evolve** | `config.json` schema | `gopass_core` migrates to multi-vault `vaults[]` registry; secret fields removed from `void_drops`. |
| **Evolve** | Binary attachment reads | Streamed directly in memory (`gopass cat` / native `age` streams); never written to `%TEMP%`. |
| **Evolve** | `PinentryServer` + `PinentryPopup` → **Void Gatekeeper** | Unified OS-authenticated consent, PIN, hardware-touch, biometric, and agent-approval engine. |
| **Evolve** | **Void Drop** → Envelope v3 | Decouples integrity digests, recipient encryption (`age`/PQ), and sender signing (`Ed25519`/`SSH-Sig`). |
| **Evolve** | Password generator | Built-in Node `crypto.randomInt` CSPRNG (zero external CLI dependency). |
| **Add** | Pluggable `VaultBackend`, `CryptoProvider`, `VcsSyncAdapter` | Clean abstraction layer in `src/main/core/`; `jj` is the default VCS for newly created native vaults (with `git` fallback). |
| **Add** | Native `AgeGitBackend` | Direct `age` / hybrid PQ (`age1pq1...`) + hardware plugins (`yubikey`, `fido2-hmac`, `tpm`, `se`). |
| **Add** | `VoidNativeBackend` | Opaque UUID `.age` blobs + encrypted `index.age` hiding all filenames & directory trees. |
| **Add** | **Void Broker** (`void run`, HTTP proxy, `void-mcp`) | Zero-exposure credential brokering for AI coding agents and MCP servers. |
| **Add** | YubiKey & GPG posture auditor | Checks touch policy (`UIF`), PIN cache TTL, single-key SPOF, and PQ readiness. |
| **Add** | Tamper-evident local access audit log | Hash-chained append-only log of all decrypts, copies, and broker requests. |
| **Add** | Guided GPG → Age PQ migration wizard | Re-encrypts entries into a fresh PQ repo (avoiding classical history retention) with recovery key checks. |
| **Deprecate / Drop** | Mandatory `gpg` / `gopass` runtime dependency | Demoted to optional legacy backend adapter. |
| **Deprecate / Drop** | `gpg:read-file-base64` arbitrary path IPC | Replaced with main-process opaque file-selection tokens. |
| **Deprecate / Drop** | Plaintext `void_drops` persistence in `config.json` | Dropped; zero secret fields written to `config.json`. Active drops use OS-keychain-encrypted `void-drops.enc` (`safeStorage` + AES-256-GCM) by default so they survive restarts, with opt-in Strict RAM-Only and Lock/Suspend Purge toggles. |
| **Deprecate / Drop** | Unsanitized `marked.parse` HTML injection | Dropped; replaced with sanitized rendering + strict CSP + Electron sandbox. |
| **Deprecate / Drop** | Silent background decrypts when Gatekeeper is enforced | Dropped in favor of explicit consent/touch policies. |

---

## 4. JJ-Style Pluggable Architecture (`src/main/core/`)

```mermaid
flowchart TD
    subgraph Renderer["Electron Renderer (Sandboxed + Strict CSP)"]
        UI["Dashboard / Quick Access / PWGen"]
        GKUI["Void Gatekeeper Popup"]
        VDUI["Void Drop v2 UI"]
    end

    subgraph Main["Electron Main Process (Trusted Core)"]
        VR["VaultRegistry & Policy Engine"]
        GK["Void Gatekeeper Server (Named Pipe / UDS)"]
        BR["Void Broker (HTTP Proxy / void run / void-mcp)"]
        VD["Void Drop v2 RAM Manager"]
        AUDIT["Tamper-Evident Audit Log"]
    end

    subgraph Core["Pluggable Core Interfaces (src/main/core/)"]
        VB["VaultBackend"]
        CP["CryptoProvider"]
        SP["SigningProvider"]
        VCS["VcsSyncAdapter"]
    end

    subgraph Adapters["Concrete Adapters"]
        GP["GopassBackend (Legacy CLI)"]
        AG["AgeGitBackend (Native age / PQ)"]
        VN["VoidNativeBackend (Encrypted Index)"]
        CRYPTO_AGE["age / age1pq1 / plugins (yubikey, fido2-hmac, tpm, se)"]
        CRYPTO_GPG["OpenPGP CLI Adapter (Transitional)"]
        SIG["Ed25519 / SSH-Sig / ML-DSA"]
        SYNC["jj / git Sync Adapter"]
    end

    subgraph External["External Callers"]
        AGENTS["AI Coding Agents / MCP Clients"]
        LEGACY_GPG["gpg-agent via pinentry-void"]
    end

    UI -->|"window.vault.*"| VR
    GKUI <--> GK
    VDUI --> VD
    AGENTS --> BR
    LEGACY_GPG -->|"Assuan Bridge"| GK
    BR --> GK
    BR --> VR
    VR --> AUDIT
    GK --> AUDIT
    VR --> VB
    VD --> CP
    VD --> SP
    VB --> GP
    VB --> AG
    VB --> VN
    AG --> CP
    VN --> CP
    AG --> VCS
    VN --> VCS
    CP --> CRYPTO_AGE
    CP --> CRYPTO_GPG
    SP --> SIG
    VCS --> SYNC
```

### 4.1 Core TypeScript Interface Sketches

```ts
export type EntryType = 'login' | 'note' | 'binary' | 'api_credential' | 'key';

export interface VaultEntrySummary {
  id: string;              // Opaque stable ID (UUID in VoidNative, path in Gopass/AgeGit)
  path: string;            // Logical display path (e.g., "work/openai-api-key")
  type: EntryType;
  tags: string[];
  updatedAt: number;
  brokerable: boolean;
}

export interface VaultEntry extends VaultEntrySummary {
  secret: string;          // Primary password / token value
  metadata: Record<string, string>;
  body: string;            // Notes (Markdown)
  attachmentRef?: string;  // Opaque handle for RAM-only streaming
  policy?: BrokerPolicy;
}

export interface VaultBackend {
  readonly id: string;
  readonly kind: 'gopass' | 'age-git' | 'void-native';
  readonly supportsEncryptedIndex: boolean;
  readonly supportsNativePQ: boolean;

  list(): Promise<VaultEntrySummary[]>;
  get(id: string, ctx: AccessContext): Promise<VaultEntry>;
  put(entry: VaultEntry, ctx: AccessContext): Promise<void>;
  delete(id: string, ctx: AccessContext): Promise<void>;
  readBinaryStream(id: string, ctx: AccessContext): Promise<NodeJS.ReadableStream>;
  writeBinaryStream(id: string, stream: NodeJS.ReadableStream, ctx: AccessContext): Promise<void>;
  sync(): Promise<void>;
  getRecipients(): Promise<RecipientInfo[]>;
}

export interface CryptoProvider {
  readonly kind: 'age' | 'openpgp';
  readonly supportsPQ: boolean;

  encrypt(plaintext: Uint8Array, recipients: RecipientInfo[]): Promise<Uint8Array>;
  decrypt(ciphertext: Uint8Array, identity: IdentityRef, ctx: AccessContext): Promise<Uint8Array>;
  listIdentities(): Promise<IdentityRef[]>;
  healthCheck(): Promise<CryptoHealthReport>;
}

export interface SigningProvider {
  readonly kind: 'ed25519-ssh' | 'ml-dsa' | 'openpgp';

  signDetached(payload: Uint8Array, identity: IdentityRef, ctx: AccessContext): Promise<DetachedSignature>;
  verifyDetached(payload: Uint8Array, sig: DetachedSignature, pubKey: string): Promise<boolean>;
}

export interface VcsSyncAdapter {
  readonly kind: 'jj' | 'git';

  detect(repoPath: string): Promise<boolean>;
  init(repoPath: string): Promise<void>; // Defaults to jj when installed, fallback git
  commit(repoPath: string, message: string): Promise<void>;
  sync(repoPath: string): Promise<SyncResult>;
  status(repoPath: string): Promise<VcsStatus>;
}
```

### 4.2 `VoidNativeBackend` On-Disk Format (Hiding All Metadata)

To eliminate `gopass`'s plaintext filename leak while staying 100% VCS-friendly, diffable at the commit level, and free of proprietary binary lock-in:

```text
<vault-root>/
├── vault.json              # Public format header (version, crypto suite, recipient public tags)
├── index.age               # Encrypted JSON index: { uuid -> { path, type, tags, policy, updatedAt } }
├── entries/
│   ├── 0f3a9c12-...age     # Encrypted typed entry payload (AES/ChaCha20-Poly1305 via age PQ)
│   └── 84b1d70e-...age
└── blobs/
    └── c2e84a91-...age     # Encrypted binary attachments (never named by original filename)
```

- **Zero metadata leak:** Neither Git hosting providers nor local AI agents scanning disk can tell which banks, cloud providers, or services exist in the vault.
- **Zero vendor lock-in:** Any standard `age` / `rage` CLI with the user's identity key can decrypt `index.age`, `entries/*.age`, and `blobs/*.age` without Void installed.
- **Clean VCS sync:** Each secret update changes only its opaque entry blob and `index.age`, preserving atomic Git/JJ history.
- **Deterministic `index.age` multi-device sync merge:** Because `index.age` is an encrypted JSON blob, raw Git/JJ text merges cannot auto-merge concurrent offline edits across devices. `VoidNativeBackend.sync()` implements a decrypt → three-way JSON merge by entry UUID + `updatedAt` (with delete tombstones) → re-encrypt → commit resolver. If the same entry UUID diverged on both sides, a conflict copy is preserved so zero data is lost.

---

## 5. How `pinentry` Evolves: `pinentry-void` + `Void Gatekeeper`

**Architectural Decision:** Keep `pinentry-void` (Go binary in `pinentry/`) strictly as a **thin, single-purpose legacy GPG/Assuan bridge**. Do **not** overload the Assuan protocol with `age` plugins, biometrics, or AI agent consent policies.

Instead, evolve `PinentryServer` + `PinentryPopup` into **`Void Gatekeeper`**, Void's unified local authorization daemon:

### 5.1 Transport & Caller Authentication Hardening
Replace the loopback TCP server + `pinentry.runtime.json` token file (`src/main/pinentryServer.ts`) with OS-native authenticated IPC:
- **Windows:** Named Pipe (`\\.\pipe\void-gatekeeper-<user-hash>`) with an explicit user-SID DACL; verify caller identity via `GetNamedPipeClientProcessId` and resolve executable path + command line.
- **macOS / Linux:** Unix Domain Socket inside a `0700`-permission runtime directory; inspect peer PID/UID via `SO_PEERCRED` (Linux) or `LOCAL_PEERPID` / `getpeereid` (macOS).
- **Result:** No bearer token sitting in a JSON file, no TCP port open on localhost, and verified OS-level caller attribution on every prompt.

### 5.2 Unified Prompt Modes in `GatekeeperPopup`
1. **Legacy PIN / Passphrase (Assuan via `pinentry-void`):** Handles GPG/YubiKey OpenPGP prompts identically to today, now enriched with verified caller info (PID, parent process name).
2. **`age-plugin` Protocol Prompts:** Native UI handler for `age-plugin-yubikey`, `age-plugin-fido2-hmac`, `age-plugin-tpm`, and `age-plugin-se` (`request-secret`, `msg`, `confirm`), including an explicit **"Touch your YubiKey…"** waiting state that prevents headless TTY hangs.
3. **Platform Biometrics / WebAuthn PRF:** Native Windows Hello / Touch ID / FIDO2 PRF unlock flows for tiered low-friction vaults/notes.
4. **Caller-Aware Agent Broker Approval Cards:** Displays requesting agent executable + PID, target opaque handle (`void://work/openai-api-key`), allowed destination hosts, injection mode, requested TTL, and explicit `Approve Once` / `Approve for TTL` / `Deny` actions (optionally gated by YubiKey touch).

### 5.3 Tamper-Evident Local Audit Log
Every Gatekeeper decision, secret read, copy, and broker injection appends an entry to a local **hash-chained JSONL audit log** (`prevHash` → `entryHash` using SHA-256) recording timestamp, caller identity, vault/entry handle (never secret plaintext), action, policy result, and hardware-touch verification status.

---

## 6. Post-AI Agent Credential Broker ("Never-See" Architecture)

The safest secret for an AI agent is **one the agent never sees in its context window, environment, or config files**.

```mermaid
sequenceDiagram
    participant Agent as AI Agent / MCP Client
    participant Broker as Void Broker (void-mcp / proxy)
    participant GK as Void Gatekeeper UI
    participant HW as YubiKey / OS Biometrics
    participant API as Target External API

    Agent->>Broker: broker_http_request(handle="void://work/openai", url="https://api.openai.com/v1/...")
    Broker->>Broker: Validate policy (brokerable=true, host in allowed_hosts)
    alt No active lease or require_touch=true
        Broker->>GK: Request approval (caller PID, handle, host, TTL)
        GK->>HW: Require physical touch / biometric
        HW-->>GK: Presence verified
        GK-->>Broker: Short-lived lease approved
    end
    Broker->>Broker: Decrypt secret in main-process RAM only
    Broker->>API: Forward HTTPS request with Authorization header injected
    API-->>Broker: HTTP response
    Broker->>Broker: Scrub any echoed secret substrings from response body/headers
    Broker-->>Agent: Return sanitized HTTP response (raw secret never exposed)
```

### 6.1 Opaque Handles & Per-Secret Policy Schema
Every secret defaults to **deny-all for agents** (`allow_raw_read: false`, `brokerable: false`):

```json
{
  "brokerable": true,
  "allow_raw_read": false,
  "allowed_hosts": ["api.openai.com"],
  "inject_mode": "http_header",
  "header_template": "Authorization: Bearer {{secret}}",
  "require_touch": true,
  "max_lease_seconds": 600
}
```

Agents reference only opaque handles: `void://<vault>/<entry-path>`.

**Cross-Backend Policy Storage:**
- For backends where `supportsEncryptedIndex === false` (`GopassBackend` and `AgeGitBackend`), per-entry `BrokerPolicy` records are stored in a local Void-managed sidecar policy registry (e.g., `broker-policies.json` in Void's app data directory), keyed by canonical `void://<vault-id>/<entry-id>` handle. This gives GPG vaults full Agent Broker parity on Day 1 without modifying `.gpg` files or repo structure.
- `VoidNativeBackend` stores policies inside encrypted `index.age`, and Void enforces local user approval / trust-anchoring before honoring newly synced privilege escalations from a remote repository (such as flipping `brokerable: true` or widening `allowed_hosts`).

### 6.2 Three Execution Modes
1. **Scoped HTTP Proxy / Request Injector (Default, Highest Safety):** Broker validates the destination URL against `allowed_hosts` (blocking redirects to non-allowlisted hosts), injects the secret at the TLS egress layer, and scrubs exact/encoded secret values out of response headers and bodies before returning to the agent.
2. **Ephemeral Subprocess Runner (`void run`):**
   ```bash
   void run --secret OPENAI_API_KEY=void://work/openai -- python script.py
   ```
   Injects resolved secrets strictly into the child process's isolated environment (or anonymous fd) and scrubs stdout/stderr streams for leaked secret values in real time.
3. **Opt-In Time-Boxed Lease / Break-Glass:** Only when explicitly enabled per entry (`allow_raw_read: true`) and gated by mandatory human approval + hardware touch + audit log record.

### 6.3 `void-mcp` Server
Ships as a lightweight local MCP server communicating with Void over the authenticated Gatekeeper/Broker OS pipe, exposing:
- `vault_list_brokerable()` — returns opaque handles and allowed hosts only (never paths marked private).
- `broker_http_request({ handle, method, url, headers, body })` — executes an allowed request with injected auth and scrubbed response.
- `broker_exec({ secrets, command, args, cwd })` — runs a policy-approved subprocess via `void run`.

Users configure zero raw API keys in `.env` files or `mcp_config.json`.

---

## 7. Void Drop v2: Solving Integrity, Encryption, and Signing Without GPG

A common misconception is that adopting `age` breaks checksums or digests. Let's separate the three cryptographic properties clearly:

1. **Integrity / Checksums:** `age` does **not** break checksums or digests. Void Drop *already* computes WebCrypto `SHA-256` (`sha256Hex` in `src/renderer/utils/voidDropCrypto.ts`) and encrypts with `AES-256-GCM`; `age` itself provides ChaCha20-Poly1305 AEAD and a header HMAC.
2. **Recipient Encryption:** `age` excels here—supporting tiny one-line recipients and hybrid post-quantum keys (`age1pq1...`).
3. **Sender Authenticity (Digital Signatures):** **This is the one feature `age` intentionally omits.** Void Drop v2 decouples signing from encryption so it stays completely independent of GPG.

### 7.1 Void Drop Envelope v3 (Four Decoupled Layers)

| Layer | Mechanism | Details |
|---|---|---|
| **1. Transport & Integrity** *(always on)* | WebRTC E2EE + `AES-256-GCM` + `SHA-256` (optional `BLAKE3`) manifest digest | Upgrades ephemeral key negotiation toward hybrid PQ; verified automatically in `docs/drop.html` before presenting payload. |
| **2. Memory & At-Rest Safety** *(always on)* | Main Process RAM + OS-keychain-encrypted `void-drops.enc` (optional Strict RAM-Only) | Zero plaintext, `aesKeyHex`, `url`, or prepared payloads written to `config.json`. Active drops persist across restarts in `void-drops.enc` (`safeStorage` + AES-256-GCM, deleted when empty); users can opt into Strict RAM-Only and Lock/Suspend Purge in Settings. Buffers zeroed on consumption, expiration, cancellation, or shutdown. |
| **3. Recipient Encryption** *(pluggable)* | Ephemeral URL-fragment key (default), optional **`age` / `age1pq1...`**, optional legacy OpenPGP | Lets recipients decrypt with their own PQ `age` identity even after transfer. |
| **4. Sender Signatures** *(decoupled from `age`)* | Primary: **Ed25519 / SSH-Sig (`SSHSIG`)**; Future: **ML-DSA (FIPS 204)**; Legacy: optional OpenPGP `.asc` | Ed25519 signatures verify natively in modern browsers (`docs/drop.html`) via WebCrypto `crypto.subtle.verify('Ed25519', ...)` with zero external binaries, backed by YubiKey PIV/FIDO2 or local signing key. |

> **OpenPGP & v2 Transition Note:** Optional legacy OpenPGP recipient encryption and `.asc` detached signing route through `OpenPgpCryptoProvider` / `OpenPgpSigningProvider` (never direct `window.gpg` calls). To keep `docs/drop.html` lightweight (no OpenPGP.js bundle), OpenPGP payloads and `.asc` signatures render a clean download + copyable `gpg --decrypt` / `gpg --verify` snippet alongside a note that Ed25519 verifies natively in-browser. Because Void Drops are ephemeral and RAM-only after M1 (#15), `docs/drop.html` keeps a minimal v2 read fallback for one transition release (or a clear *"Update Void"* notice) before removing v2 parsing.

### 7.2 Self-Hostable Signaling & "Drop to Sandbox"
- Provide a minimal, documented self-hostable signaling server option alongside the default config.
- Enable **Drop to Sandbox** one-time ephemeral handoffs for beaming a secret or file to a phone, isolated VM, or container over an authenticated temporary link without ever persisting it to chat history, cloud drives, or disk.

---

## 8. Complete Hardening Checklist

| Priority | Hardening Item | Milestone | Acceptance Criteria |
|---|---|---|---|
| **P0** | Sanitize Markdown (`marked` + DOMPurify / strict allowlist), enforce strict Electron CSP, enable `sandbox: true` on all `BrowserWindow`s | M1 | XSS payload in secret notes does not execute; CSP blocks inline scripts/external origins; all windows run sandboxed with `contextIsolation: true`. |
| **P0** | Remove arbitrary `gpg:read-file-base64` IPC; replace with main-process opaque file-selection tokens | M1 | Renderer cannot read arbitrary filesystem paths via IPC; file drops accept only dialog-selected tokens. |
| **P0** | Stream binary attachments strictly in RAM (eliminate `%TEMP%` `fscopy`) | M1 | Reading a binary secret writes zero bytes to OS temp directories and handles cleanup on error. |
| **P1** | Stop persisting unconsumed Void Drop secrets (`text`, `aesKeyHex`, `url`, `preparedGpgPayload`, `signature`, `filePath`, `fileToken`) to `config.json` | M1 | `config.json` contains no secret fields (legacy secrets scrubbed atomically on startup). Active drops persist separately in OS-keychain-encrypted `void-drops.enc` (`safeStorage` + AES-256-GCM, zero-overwritten & deleted when empty), buffers are zeroized on consume/expire/remove/shutdown, and Settings exposes opt-in Strict RAM-Only & Lock/Suspend Purge toggles. |
| **P1** | Concealed OS clipboard flags + auto-purge + main-process copy | M1 | Copied passwords set Windows/macOS clipboard history exclusion flags, auto-clear after delay, and never linger in renderer state unnecessarily. |
| **P1** | Lock / suspend / sleep sensitive state purge | M1 | `powerMonitor` lock-screen/suspend clears active Quick Access state, volatile caches, and optional clipboard immediately. |
| **P1** | Built-in YubiKey & GPG security posture audit | M1 | Settings displays OpenPGP touch policy (`UIF`), `gpg-agent` cache TTL, recipient redundancy check, and actionable hardening commands. |
| **P1** | Replace Pinentry loopback TCP + token JSON file with OS-native authenticated IPC (Named Pipe DACL / UDS `0700` + peer PID) | M3 | No TCP listener or plaintext bearer token file; spoofed local clients are rejected; caller PID/exe shown accurately in UI. |
| **P2** | Tamper-evident hash-chained local access audit log | M3 | Every decrypt, copy, and broker call appends a verifiable SHA-256 hash-chained log entry with zero plaintext secret content. |
| **P2** | Default-deny agent policies + host allowlisting + response/stream secret scrubbing | M4 | Agents cannot read raw secrets without explicit opt-in; HTTP redirects to non-allowlisted hosts fail; echoed secret values are redacted. |
| **P2** | Zero-persistence RAM-only Void Drop Envelope v3 + browser-verifiable Ed25519 signatures | M5 | `docs/drop.html` verifies integrity digest and Ed25519 signature natively via WebCrypto with zero GPG dependency. |

---

## 9. Five-Milestone Roadmap

This RFC is tracked across 5 GitHub Milestones and 19 issues on [`duhruh/void`](https://github.com/duhruh/void):

<!-- ROADMAP_LINKS_START -->
### [M1: Security Hardening & Threat Surface Lockdown](https://github.com/duhruh/void/milestone/1)
1. [#13](https://github.com/duhruh/void/issues/13) — `[Hardening] Sanitize Markdown rendering, enforce strict CSP, and enable Electron sandbox`
2. [#14](https://github.com/duhruh/void/issues/14) — `[Hardening] Eliminate plaintext binary temp files and arbitrary file-read IPC`
3. [#15](https://github.com/duhruh/void/issues/15) — `[Hardening] Enforce RAM-only Void Drop persistence and zeroize active drop payloads`
4. [#16](https://github.com/duhruh/void/issues/16) — `[Hardening] Concealed OS clipboard flags, screen-lock auto-purge, and main-process secret copy`
5. [#17](https://github.com/duhruh/void/issues/17) — `[Hardening] Built-in YubiKey & GPG security posture audit in Settings`

### [M2: Crypto-Agnostic Vault Abstraction](https://github.com/duhruh/void/milestone/2)
6. [#18](https://github.com/duhruh/void/issues/18) — `[Architecture] Define VaultBackend, CryptoProvider, and VcsSyncAdapter core abstractions`
7. [#19](https://github.com/duhruh/void/issues/19) — `[Architecture] Implement GopassBackend adapter, Git/JJ sync adapter, and built-in CSPRNG pwgen`
8. [#20](https://github.com/duhruh/void/issues/20) — `[Crypto] Implement native AgeGitBackend with hybrid Post-Quantum (ML-KEM-768+X25519) and hardware plugins`
9. [#21](https://github.com/duhruh/void/issues/21) — `[Crypto] Implement VoidNativeBackend with encrypted filename and metadata index`
10. [#22](https://github.com/duhruh/void/issues/22) — `[UX] Multi-vault mounting, Identity Manager, and guided GPG to Age PQ migration wizard`

### [M3: Void Gatekeeper (Consent & Audit Engine)](https://github.com/duhruh/void/milestone/3)
11. [#23](https://github.com/duhruh/void/issues/23) — `[Gatekeeper] Replace loopback TCP + token file IPC with OS-native authenticated IPC and peer PID inspection`
12. [#24](https://github.com/duhruh/void/issues/24) — `[Gatekeeper] Evolve PinentryPopup into unified Void Gatekeeper UI (PIN, Touch, Biometrics, Consent)`
13. [#25](https://github.com/duhruh/void/issues/25) — `[Gatekeeper] Add tamper-evident local secret access audit log and Dashboard activity view`

### [M4: Post-AI Agent Credential Broker](https://github.com/duhruh/void/milestone/4)
14. [#26](https://github.com/duhruh/void/issues/26) — `[Agent Broker] Secret broker policy schema, opaque void:// handles, and lease manager`
15. [#27](https://github.com/duhruh/void/issues/27) — `[Agent Broker] Scoped HTTP credential proxy with host allowlisting and response secret scrubbing`
16. [#28](https://github.com/duhruh/void/issues/28) — `[Agent Broker] Ephemeral subprocess runner (void run) and void-mcp server for AI coding agents`

### [M5: Void Drop v2 (Crypto-Agnostic & PQ-Ready)](https://github.com/duhruh/void/milestone/5)
17. [#29](https://github.com/duhruh/void/issues/29) — `[Void Drop] Decouple integrity, recipient encryption, and signing into Void Drop Envelope v3`
18. [#30](https://github.com/duhruh/void/issues/30) — `[Void Drop] Add browser-verifiable Ed25519 / SSH-Sig sender signatures (with ML-DSA upgrade path)`
19. [#31](https://github.com/duhruh/void/issues/31) — `[Void Drop] Self-hostable signaling and ephemeral Drop-to-Sandbox handoff`
<!-- ROADMAP_LINKS_END -->

---

## 10. Open Questions & Future Considerations

1. **Multi-device recovery UX:** Should `VoidNativeBackend` support optional Shamir Secret Sharing (SSS) paper backup generation alongside a second hardware key?
2. **Mobile companion scope:** How should mobile devices consume `VoidNativeBackend` vaults (native mobile app vs. PWA with WebAuthn PRF)?
3. **PQC hardware silicon timeline:** Native ML-KEM/ML-DSA YubiKey silicon will remove the PIN-protected software-hybrid caveat in `age-plugin-yubikey` once broadly available; `CryptoProvider` should allow seamless recipient rotation without rewriting vault logic.
