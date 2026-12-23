# RFC 0002: Void v3: AI-Native Personal Security Agent, Privacy Firewall & Visual Evolution

- **Status:** Draft / Proposed
- **Target Release:** Void v3.x (Sequenced after RFC 0001)
- **Prerequisites:** [RFC 0001: Post-AI Security Evolution](./0001-post-ai-security-evolution.md) (Milestones M1–M5)
- **Authors:** David Rivera & Contributors
- **Created:** 2026-12-22

---

## 1. Executive Summary & Vision ("From Encrypted Filing Cabinet to AI-Native Personal Security Agent")

[RFC 0001](./0001-post-ai-security-evolution.md) addresses the *defensive* half of the AI era: hardening the Electron threat surface, moving past legacy GnuPG toward post-quantum `age` (`ML-KEM-768 + X25519`), replacing loopback Pinentry IPC with **Void Gatekeeper**, and isolating AI agents from raw credentials via **Void Broker** (`void-mcp`, HTTP proxy, `void run`).

However, a hardened folder-and-form password manager still forces *humans* to do all the cognitive work: choosing folder paths, filling metadata fields, crafting `BrokerPolicy` JSON rules, reading raw audit logs, and manually guarding against accidentally pasting secrets into AI chats or mismatched websites.

**RFC 0002** defines Void's next evolution: **actively embracing AI so Void feels unmistakably AI-first**, without betraying its zero-trust, local-first security thesis.

> **Core Principle:** *Deterministic security, probabilistic UX. Local-first, zero-cloud-secret-exposure.*  
> AI **explains, classifies, searches, parses, and proposes**. Deterministic code **holds keys, generates entropy, enforces policies, and authorizes access**.

Rather than bolting a generic chatbot sidebar onto a traditional vault, Void v3 centers on **one cohesive 3-part AI-first core loop**:

| Pillar | What Changes | Why It Feels AI-First |
|---|---|---|
| **1. Intent-First Capture & Retrieval** | Paste unstructured emails, `.env` dumps, JSON keys, router stickers, or PDFs directly into Void; search by *meaning* and trigger natural-language actions via the evolved Intent Bar (`Ctrl+Shift+P`). | **Intent replaces filing.** The classic 3-pane tree stays one click away as an inspector view, not the primary chore. |
| **2. Ambient Guardian & Outbound Privacy Firewall** | In-RAM secret fingerprinting monitors outbound paste destinations (AI chats, messaging apps, mismatched browser tabs); Gatekeeper gains plain-English intent summaries, risk badges, and auto-drafted `BrokerPolicy` rules. | **Context replaces vigilance.** Void watches your back in the background and speaks up only when something matters. |
| **3. Proactive Security Briefing & Agentic Workflows** | Calm **Security Briefing** default Home view summarizing Gatekeeper/Broker activity and surfacing the top 2–3 prioritized actions, backed by guided multi-step workflows (repo onboarding, account migration, incident panic mode). | **Proactive workflows replace maintenance.** Void handles repetitive security hygiene for you, with explicit human approval. |

Alongside the product architecture, RFC 0002 establishes Void's **Obsidian & Spectral Light** visual refresh, centered on the new **Silver Core Mist** black-hole mark, custom uppercase geometric monoline **`VOID`** wordmark, and an intentional, non-spinning **Black-Hole Motion Grammar**.

---

## 2. Zero-Trust AI Security Model & Three-Tier Data Boundaries

### 2.1 Hard Security Invariant

**AI is never in the authorization allow-path.**

- No LLM, embedding model, or classifier may approve a decryption, expand a `BrokerPolicy` host allowlist, bypass YubiKey/biometric presence checks, or generate cryptographic randomness (passwords/tokens always come from Node `crypto.randomInt` CSPRNG).
- AI may only **warn, summarize, classify, rank, parse into a draft, or suggest denying**. Final state changes and secret egress always pass through deterministic validation and/or explicit human confirmation.

### 2.2 Three-Tier Data Boundary Model

Every AI invocation in Void declares a `dataTier`. The main-process `AiOrchestrator` hard-enforces provider eligibility before any payload leaves deterministic code:

| Tier | Allowed Data | Permitted Providers | Storage & Persistence Rules |
|---|---|---|---|
| **Tier 0** *(Deterministic Only)* | Raw passwords, private keys, TOTP seeds, recovery passphrases, active signing/decryption buffers, `aesKeyHex` | **None.** Blocked from all AI providers. | Handled strictly by `CryptoProvider`, `SigningProvider`, and CSPRNG in main-process RAM. |
| **Tier 1** *(Local RAM-Only AI)* | Unstructured paste ingestion, Markdown note bodies, PDF attachments, Void Drop pre-flight redaction, in-RAM secret fingerprints for Outbound Privacy Firewall, semantic embeddings | **`EmbeddedMicroProvider`** or **`LocalRuntimeProvider`** only (loopback/on-device; zero external network egress). | Unstructured inputs and Q&A context stay strictly in volatile RAM and are zeroed after use. Semantic embeddings are stored solely inside encrypted **`ai-index.age`** (zero plaintext vector databases on disk). |
| **Tier 2** *(Local Default; Opt-In Sanitized Cloud)* | Non-secret entry paths, tags, URL hostnames, metadata key names, folder taxonomy, public API doc snippets, anonymized `CryptoHealthReport` / `VcsStatus` | Local providers by default; **`CloudMetadataOnlyProvider`** only if explicitly enabled by the user and after deterministic secret-scrubbing. | Explicit per-request scrubber strips anything matching Tier-0 vault fingerprints or high-entropy secret patterns before outbound transmission. |

### 2.3 Prompt-Injection & Exfiltration Defenses

Because AI-first workflows process untrusted text (pasted onboarding emails, PDFs, `.env` snippets, and HTTP responses returned via `Void Broker`):

1. **Untrusted input isolation:** Pasted text, document chunks, and API responses are treated strictly as inert data, never concatenated with executable tool instructions or allowed to trigger automatic IPC mutations.
2. **Draft-then-Approve UX:** Unstructured ingestion, taxonomy refactors, policy drafts, and repo onboarding always render an editable preview card in the UI requiring explicit user approval before writing to a `VaultBackend`.
3. **Output sanitization:** All AI-generated Markdown, summaries, and Q&A answers pass through RFC 0001's sanitized renderer, strict CSP, and link-protocol allowlist (`https:` only, no auto-opened URLs).
4. **Main-process enforcement:** The sandboxed renderer never holds direct provider API keys or bypasses `AiOrchestrator` tier checks.

---

## 3. Two-Tier Local-First AI Architecture (`src/main/core/ai/`)

To feel instantaneous without forcing a massive mandatory download, Void v3 adopts a **two-tier local intelligence engine** mirroring the pluggable pattern introduced in RFC 0001 (`src/main/core/`):

1. **Tier-1 Always-Fast Micro-AI (<100 MB ONNX, zero setup once enabled):** Handles secret/PII detection for the Outbound Privacy Firewall, compact semantic embeddings for `ai-index.age`, and fast risk classification for Gatekeeper summaries.
2. **Tier-2 Deep Local LLM (pluggable):** Connects to the user's local Ollama, LM Studio, `llama.cpp`, or OS NPU runtime (Apple Foundation Models / Windows Foundry Local) for unstructured ingestion, RAM-only PDF/note Q&A, Policy Copilot, Briefing digests, and multi-step workflows.

```mermaid
flowchart TD
    subgraph Renderer["Electron Renderer (Sandboxed + Strict CSP)"]
        IB["Intent Bar (Ctrl+Shift+P)"]
        BH["Security Briefing Home"]
        TB["Adaptive Titlebar & Motion Engine"]
        FWUI["Firewall Intercept Card"]
        GKUI["Intent-Aware Gatekeeper UI"]
    end

    subgraph Main["Electron Main Process (Trusted Core)"]
        AO["AiOrchestrator (Tier Policy Gate)"]
        FW["Outbound Privacy Firewall (In-RAM HMAC/Bloom)"]
        IDX["SemanticIndexManager (ai-index.age)"]
        VR["VaultRegistry & Broker (RFC 0001)"]
        GK["Void Gatekeeper (Named Pipe / UDS)"]
        AUDIT["Tamper-Evident Audit Log"]
    end

    subgraph Core["Pluggable AI Core (src/main/core/ai/)"]
        AIP["AiProvider Interface"]
        SIA["SemanticIndexAdapter"]
    end

    subgraph Providers["Concrete AI Providers (Disabled by Default)"]
        DIS["DisabledProvider (No-Op Default)"]
        MICRO["EmbeddedMicroProvider (ONNX < 100 MB)"]
        LOCAL["LocalRuntimeProvider (Ollama / LM Studio / OS NPU)"]
        CLOUD["CloudMetadataOnlyProvider (Opt-In Tier 2 Only)"]
    end

    IB --> AO
    BH --> AO
    FWUI <--> FW
    GKUI <--> GK
    AO --> IDX
    AO --> VR
    FW --> VR
    FW --> AUDIT
    GK --> AO
    GK --> AUDIT
    IDX --> SIA
    AO --> AIP
    AIP --> DIS
    AIP --> MICRO
    AIP --> LOCAL
    AIP --> CLOUD
```

### 3.1 Core TypeScript Interface Sketches

```ts
export type AiDataTier = 1 | 2; // Tier 0 is never passed to any AiProvider

export type AiCapability =
  | 'embed'
  | 'classify_secret'
  | 'summarize_intent'
  | 'ingest_entry'
  | 'draft_policy'
  | 'doc_qa'
  | 'briefing_digest';

export interface AiRequestContext {
  tier: AiDataTier;
  capability: AiCapability;
  allowCloud: boolean;        // Forced false for Tier 1 inside AiOrchestrator
  signal?: AbortSignal;
}

export interface AiProvider {
  readonly id: string;
  readonly kind: 'disabled' | 'embedded-micro' | 'local-runtime' | 'cloud-metadata';
  readonly locality: 'none' | 'on-device' | 'cloud';
  readonly capabilities: AiCapability[];

  isAvailable(): Promise<boolean>;
  embed(texts: string[], ctx: AiRequestContext): Promise<number[][]>;
  completeStructured<T>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: AiRequestContext
  ): Promise<T>;
  streamText(
    systemPrompt: string,
    userPayload: string,
    ctx: AiRequestContext
  ): AsyncIterable<string>;
}

export interface SemanticIndexAdapter {
  load(vaultId: string): Promise<void>;
  upsert(entryId: string, nonSecretSummary: string, vector: number[]): Promise<void>;
  remove(entryId: string): Promise<void>;
  search(queryVector: number[], topK: number): Promise<Array<{ entryId: string; score: number }>>;
  persistEncrypted(): Promise<void>; // Writes ai-index.age via VaultBackend CryptoProvider
}

export interface PasteGuardDecision {
  action: 'allow' | 'warn';
  matchedHandles: string[];   // Opaque void:// handles (never raw plaintext in logs)
  detectedTypes: string[];    // e.g., ["openai_api_key", "vault_password"]
  targetApp: string;
  targetOrigin?: string;
  reason: string;
  suggestedReplacement?: string; // Redacted string or void:// handle
}

export interface BrokerIntentSummary {
  summary: string;            // 1-line plain-English action description
  riskLevel: 'low' | 'medium' | 'high';
  signals: string[];          // e.g., ["host_mismatch", "large_encoded_body", "read_only"]
  suggestedPolicyPatch?: Record<string, unknown>;
}

export interface IngestedEntryDraft {
  path: string;
  type: 'login' | 'note' | 'api_credential' | 'key';
  tags: string[];
  metadata: Record<string, string>;
  body: string;
  confidence: number;
  warnings: string[];         // e.g., ["duplicate_domain_detected", "contains_recovery_codes"]
}
```

---

## 4. The Three AI-First Core Experiences

### 4.1 Intent-First Capture & Retrieval ("No More Filing")

- **Drop Anything In (Unstructured → Typed Entry):** Paste an onboarding email, `.env` dump, router sticker OCR text, cloud service-account JSON, or recovery-codes block straight into Void. Tier-2 local AI parses it strictly in volatile RAM into an `IngestedEntryDraft` with suggested logical path, tags, metadata key-values, TOTP URI, expiration date, and duplicate warnings. The Intent Bar smoothly expands in place into a confirmation card, where one click saves and syncs via `jj`/`git`.
- **Unified Intent Bar (`Ctrl+Shift+P`):** Evolves [QuickAccess.tsx](../src/renderer/components/QuickAccess.tsx) while strictly preserving **sub-50 ms deterministic fuzzy search and instant copy** for muscle-memory lookups:
  - *Encrypted semantic search:* Queries `ai-index.age` (embedded strictly from paths, tags, metadata keys, and note titles, never secret values) for meaning-based retrieval (`"austin staging postgres"`, `"passport renewal"`, `"home router wifi"`).
  - *Natural-language commands:* Extends `/new domain user` to intent actions (`/share aws-staging for 1h signed`, `/lease openai to cursor 30m`, `/audit today`, `/redact and drop`).
  - *Ephemeral RAM-only Document Q&A:* Lets users ask questions directly against **explicitly selected** encrypted Markdown notes or PDF attachments (leases, insurance, LLC filings, runbooks). Decrypted text never hits disk and is zeroed when the drawer closes.
- **Vault Cleanup & Taxonomy Refactoring:** Analyzes non-secret metadata (paths, tags, URLs, keys) to detect stale accounts, duplicates, and folder sprawl, proposing a single undoable reorganization commit on `jj`/`git`.

### 4.2 Ambient Guardian & Outbound Privacy Firewall

The Outbound Privacy Firewall turns Void's vault into an active **personal data-loss prevention shield**, protecting users even outside Void itself:

```mermaid
sequenceDiagram
    participant User as User / OS Clipboard
    participant App as Target App (Browser / AI Chat / Slack)
    participant FW as Void Privacy Firewall (Main RAM)
    participant Micro as EmbeddedMicroProvider (Tier 1)
    participant UI as Firewall Intercept Card

    User->>FW: Clipboard / paste event detected
    FW->>FW: Check in-RAM HMAC / Bloom fingerprint of vault secrets
    FW->>Micro: Scan unknown strings for secret/PII patterns (if no exact hit)
    alt Match found AND destination not allowlisted
        FW->>UI: Surface Amber-Coral Intercept Card (handle, app/domain, reason)
        User->>UI: Choose [Redact] / [Swap for void:// Handle] / [Allow Once]
        alt Redact or Swap
            UI->>FW: Replace payload with {{VOID_REDACTED_1}} or void:// handle
        else Allow Once
            UI->>FW: Permit single paste (recorded in audit log, no plaintext)
        end
    else Safe or explicitly allowlisted destination
        FW->>App: Proceed untouched
    end
```

- **Universal Paste & Exfiltration Guard:**
  - Maintains an in-RAM keyed HMAC / rolling Bloom fingerprint of vault secrets plus Tier-1 Micro-AI pattern detection for unstored secrets (API keys, SSH headers, SSNs, credit cards).
  - Inspects active foreground application metadata (and optional browser tab origin via lightweight companion extension) to detect pasting a real password or API key into **AI chat apps, Slack/Discord, public issue trackers, or mismatched domains**.
  - Never phones home or logs pasted plaintext; logs only opaque handle references and user decision outcomes in RFC 0001's hash-chained audit log.
- **Local Context Awareness:** Identifies the active app, domain, or local Git/JJ repo path (100% on-device) so opening the Intent Bar inside `~/code/acme-billing` immediately surfaces that project's credentials and active agent leases.
- **Intent-Aware Gatekeeper & Policy Copilot:**
  - Translates raw `Void Broker` requests into 1-line plain-English summaries with risk badges (`low` / `medium` / `high`) and inspects responses for indirect prompt-injection or obfuscated (base64/hex/split-string) exfiltration attempts.
  - Auto-drafts least-privilege `BrokerPolicy` JSON rules from recognized token prefixes (`ghp_`, `sk-proj-`, `AKIA...`) or pasted API documentation.
- **Void Drop Pre-Flight Redaction:** Before streaming a note or PDF over WebRTC, local AI flags accidental oversharing (e.g., an unrelated API key or SSN embedded in the file) and offers one-click redaction.

### 4.3 Proactive Security Briefing Home & Agentic Workflows

The default Home view shifts from a static list of hundreds of secrets to a calm **Security Briefing** (with the full 3-pane Dashboard inspector always one click away):

- **Activity & Agent Digest:** Plain-English daily summary of RFC 0001's hash-chained audit log (broker calls, blocked host redirects, paste firewall saves, unusual parent processes).
- **Live Agent Lease Strip:** Glanceable view of active scoped `Void Broker` leases with one-click revoke.
- **Prioritized Action Queue:** Surfaces only the top 2–3 blast-radius-ranked items (*"180-day AWS key with broad scope"*, *"3 classical-only secrets remaining for PQ `age` migration"*, *"Cursor requested `stripe-test` read-only 5×. Promote to scoped policy?"*).
- **Guided Multi-Step Workflows (User-Confirmed):**
  - **Repo Onboarding for AI Agents:** Scans `.env.example`, maps existing or CSPRNG-generated secrets, writes `.env.void` with `void://` handles, drafts `BrokerPolicy` rules, and emits `void-mcp` config.
  - **Account / Email Migration:** Finds every entry tied to an old email address or domain and guides phased updates by blast radius.
  - **Blast-Radius Rotation Coach:** Combines deterministic hygiene checks (reuse, age, classical-only history) with AI criticality ranking.
  - **Constraint-Aware CSPRNG Password Generation:** Converts natural constraints (*"easy to type on a TV remote"*, *"max 16 chars, no `$` or quotes"*) into structured parameters executed by deterministic `crypto.randomInt`.
  - **Interactive Crypto & PQ Migration Advisor:** Answers questions against structured `CryptoHealthReport` / `VcsStatus` (zero private keys) with click-to-run remediation steps.
  - **Incident / Panic Mode:** One command revokes all active agent leases, lists every exposed credential linked to a compromised device/key, and builds a prioritized rotation checklist.

---

## 5. Brand Refresh, Visual Identity & Black-Hole Motion Language ("Obsidian & Spectral Light")

Void v3 updates the visual language without abandoning its clean, modern desktop foundation, shifting away from "flat lilac password manager" toward **quiet, high-craft obsidian glass where light, gradient, and motion carry meaning** (no cliché sparkle icons or rainbow noise).

### 5.1 Palette & Surface Evolution

Void keeps its customizable HSL seed accent and existing typography (`Space Grotesk` headings, `Plus Jakarta Sans` UI body, `Fira Code` monospace) while deepening the canvas and adopting a unified spectral signature:

| Token | Obsidian Dark (Default) | Alabaster Light | Role |
|---|---|---|---|
| **Canvas / Surface** | `#0B0A10` – `#111018` | `#FAF9FD` – `#F4F1FA` | Deeper, cleaner obsidian / crisp alabaster backdrop. |
| **Specular Edge** | `rgba(255, 255, 255, 0.08)` | `rgba(74, 59, 117, 0.16)` | Razor-sharp `1px` top-edge glass highlight. |
| **Spectral Signature** | `#7C3AED` → `#B599FF` → `#38BDF8` → `#3CD3C1` | `#5B21B6` → `#7C3AED` → `#0284C7` → `#0D9488` | Violet → Indigo → Sky → Electric Cyan living accent (deepened in light mode for crisp contrast). |
| **Silver Core Mist** | `#F8FAFC` → `#CBD5E1` → `#64748B` → `#020105` | `#F8FAFC` → `#CBD5E1` → `#64748B` → `#070510` | Atmospheric radial singularity center inside deep cosmic abyss. |
| **Alert / Firewall** | `#F59E0B` → `#FB7185` | `#D97706` → `#E11D48` | Distinct warm amber-coral glass glow for Outbound Privacy Firewall & high-risk Gatekeeper warnings. |
| **Verified / Ready** | `#34D399` | `#059669` | Subtle UI success badges & checkmarks only (never mutating the black-hole mark green). |

### 5.2 State-Driven Ambient Glow Matrix

Glow is strictly **functional status**, never permanent decoration:

| System State | Surface / Border Treatment | Wordmark & Titlebar Behavior |
|---|---|---|
| **Secured / Idle** | Calm obsidian glass, subtle `1px` specular edge, virtually zero glow. | Calm neutral silver-white (`#E2E8F0` dark / `#1E1B2E` light) to prevent eye fatigue. |
| **AI Active / Parsing** | Soft iridescent spectral halo blooms around active Intent Bar / card. | Ignites into smooth non-directional **Aurora Tide** spectral wave (zero white flash). |
| **Active Agent Lease** | Quiet breathing cyan-emerald edge indicator & pill count. | Compact active-lease indicator pill next to titlebar controls. |
| **Firewall / Risk Warning** | Warm amber-coral refraction glow framing intercept/consent card. | Immediate visual separation from calm AI states. |
| **Verified / Ready** | **Gravitational Lock** transition: tactile micro-compression (`1.0 → 0.925 → 1.0`), brief pearl-bright Silver Core Mist, and one clean **silver-violet exhale wave** (`#E2E8F0 → #B599FF → #7C3AED`). | Returns smoothly to calm Idle/silver-white with zero abrupt green color snap. |

### 5.3 New Brand Mark & Bespoke Wordmark

Void retires the legacy v1 padlock-shackle + keyhole icon in favor of a **black-hole singularity**, embodying zero-escape security, effortless gravitational capture, and a native living AI orb:

- **Mark: "Silver Core Mist" Black Hole:**
  - Tightly framed inside a `128×128` viewBox (`r = 44` glowing Photon Ring, **~69% visual occupancy**) so it never collapses into a tiny dot or "recording button" in the `40px` titlebar or `16px` system tray.
  - **Unbroken 360° luminous Photon Ring** rendered in Void's spectral gradient (`#7C3AED → #B599FF → #38BDF8 → #3CD3C1`), with a subtle inner caustic rim edge (`r = 42.5`).
  - **3D cosmic obsidian abyss** (`#020105` core transitioning into deep `#0D0920` / `#221647` near the rim) so the center reads as recessed depth rather than a flat black dot.
  - **Pure radial Silver Core Mist** (`#F8FAFC → #CBD5E1` → smoky slate `#64748B` → pitch black `#020105`). No color-blinking or hard white dot; only a silky, ultra-subtle breath or stillness.
- **Wordmark: Uppercase Geometric Monoline `VOID`:**
  - Custom rounded-cap, rounded-join geometric monoline letterforms (`stroke-linecap="round"`, `stroke-linejoin="round"`) derived from the Hidden `V` silhouette, with circular `O` and `D` echoing the Photon Ring.
  - **No harsh white wipe/flash** across letters; active state uses only a soft synced spectral bloom or seamless **Aurora Tide** gradient wave.
- **Optical Proportion Target:** **`~1.10×`** black-hole diameter to letter cap height (tuned optically inside `1.05×–1.12×` with dynamic kerning).
- **Primary Lockups:**
  - **Integrated `V[◉]ID`** *(Hero, Splash, README, Marketing)*: Replaces the `O` directly with the Silver Core Mist black hole (`1.10×` cap height), enabling a single continuous **Aurora Tide** color wave flowing across the entire wordmark.
  - **Side-by-Side `[◉] VOID`** *(Candidate for compact Titlebar / Tray pairings)*: Tightly framed mark next to monoline `VOID` (final `40px` titlebar selection tracked in Section 7).

### 5.4 Void Singularity Motion Library (`src/renderer/components/motion/`)

Generic whole-logo spinning is retired in favor of a **reusable, semantic motion library** composed of two components: `<VoidSingularity />` and `<VoidLockup />`. Every loading, waiting, and brand moment in Void maps cleanly to one of **seven intentional primitives** (all respecting `prefers-reduced-motion: reduce`):

| Primitive | Visual Mechanics | Semantic Role / Where It Lives | Color & Restraint Rules |
|---|---|---|---|
| **`unified-lockup`** *(Unified `V[◉]ID` Wave)* | Seamless **Aurora Tide** color wave flowing across `V`, the `1.10×` Silver Core Mist black hole, `I`, and `D`, then rebounding back. | Standalone brand presence: Splash screen, Home Briefing hero, About/Settings header, README/marketing. | Pure non-blinking Silver Core Mist (whisper breath or still); no harsh white wipe. |
| **`aurora-tide`** *(Fixed)* | Gemini-inspired crossed/ping-ponging iridescent waves washing *through* the unbroken Photon Ring and back, with zero mechanical spin. | **General indeterminate AI loading**: Intent Bar search/reasoning, Note/PDF Q&A streaming, Briefing digest generation. | Pure non-blinking Silver Core Mist (`0.94 ↔ 1.05` subtle breath); `AI Crisp` default cadence (`~1.8–2.2 s`). |
| **`gravitational-pull`** | Three staggered concentric spectral rings continuously collapsing *inward* toward the event horizon, with zero spin. | **Active ingestion & cryptographic work**: decrypting entries/PDFs, parsing unstructured pastes, rebuilding encrypted `ai-index.age`. | Spectral violet → sky → cyan collapsing into deep obsidian abyss. |
| **`singularity-pulse`** *(Fixed: Violet-Silver Exhale)* | Calm rhythmic compression and brightening of the Silver Core Mist + gentle sonar exhale ring, with zero spin. | **Human presence & consent waits**: Void Gatekeeper consent cards, YubiKey physical touch (`UIF`), Windows Hello / Touch ID prompts. | **Lavender-violet / silver exhale (`#B599FF` → `#7C3AED` / `#94A3B8`), with NO green.** |
| **`dual-phase-plasma`** | Fast opposing cyan-white photon crest (`~1.8 s` CW) racing over a slower violet plasma wake (`~2.9 s` CCW). | **High-energy / networked / multi-step indeterminate execution**: live `Void Broker` proxied calls, Repo Onboarding runs, account migrations, ONNX runtime download. | High-contrast active motion distinctly reserved for in-flight external/network operations (never generic UI spinners). |
| **`standing-wave`** | Concentric spectral band swelling from the Silver Core Mist outward to the Photon Ring and rebounding back inside, with zero spin. | **Bidirectional P2P & live scanning resonance**: Void Drop WebRTC peer discovery/handshake beacon, `jj`/`git` bidirectional remote sync, Void Drop pre-flight PII scan. | Calm radial resonance communicating "waiting / syncing / scanning in both directions." |
| **`horizon-progress`** *(Gravitational Lock Completion)* | Determinate `0% → 100%` spectral arc closing cleanly into a tactile **Gravitational Lock**: micro-compression (`1.0 → 0.925 → 1.0`), brief pearl-bright Silver Core Mist, and one clean **silver-violet exhale wave** (`#E2E8F0 → #B599FF → #7C3AED`) settling calmly to rest. | **Determinate radial progress**: explicit percentage transfers (large Void Drop binary streams, bulk GPG → Age PQ migration), and Velopack update splash option. *Alternative:* pair **`unified-lockup`** with a slim spectral linear progress bar beneath it. | **Zero green snap, zero abrupt stop.** Stays 100% inside the spectral obsidian/silver identity. |

#### Reusable Component API Sketch (`src/renderer/components/motion/`)

```ts
export type VoidSingularityVariant =
  | 'aurora-tide'
  | 'gravitational-pull'
  | 'singularity-pulse'
  | 'dual-phase-plasma'
  | 'standing-wave'
  | 'horizon-progress';

export type VoidMotionSpeed = 'calm' | 'crisp' | 'hyper';
export type VoidMotionTone = 'spectral' | 'alert'; // Black-hole mark stays spectral/silver (emerald reserved for UI badges)

export interface VoidSingularityProps {
  variant: VoidSingularityVariant;
  size?: number;               // px (supports crisp rendering down to 16px)
  speed?: VoidMotionSpeed;     // Default: 'crisp'
  tone?: VoidMotionTone;       // Default: 'spectral'
  progress?: number;           // 0..1 for 'horizon-progress' (triggers Gravitational Lock at 1)
  label?: string;              // Optional accessible aria-label
}

export interface VoidLockupProps {
  variant?: 'integrated' | 'horizontal'; // V[◉]ID (default) vs. [◉] VOID
  animated?: boolean;          // Enables Unified Aurora Tide wave
  adaptive?: boolean;          // Rests in neutral silver-white when idle
  active?: boolean;            // True when AI / Broker is active
  ratio?: number;              // Black-hole-to-cap optical ratio (default: 1.10)
  height?: number;
}
```

---

## 6. Phased Five-Milestone Roadmap (M6–M10, Post-RFC 0001)

RFC 0002 begins after RFC 0001 milestones **M1–M5** land.

### M6: Brand Identity, Obsidian & Spectral UI, and Black-Hole Motion Engine
- Ship new **Silver Core Mist** SVG/PNG/ICO assets (`16px` tray, `32px`, `256px`, `512px`, dark + light variants) and custom uppercase monoline **`VOID` / `V[◉]ID`** lockups.
- Apply **Obsidian & Spectral Light** CSS tokens, specular glass edges, and state-driven ambient glow matrix across Dashboard, Intent Bar, Gatekeeper, and Void Drop.
- Replace spinning `VoidAnimatedLogo` with the reusable **Void Singularity Motion Library (`src/renderer/components/motion/`)** (`<VoidSingularity />` and `<VoidLockup />`) implementing all 7 semantic variants: **`unified-lockup`**, **`aurora-tide`** (fixed non-blinking core), **`gravitational-pull`**, **`singularity-pulse`** (violet-silver exhale, zero green), **`dual-phase-plasma`**, **`standing-wave`**, and **`horizon-progress`** (**Gravitational Lock** completion: micro-compression + pearl-bright mist + single silver-violet exhale wave, zero green snap; plus a slim spectral linear progress bar alternative for update splash screens).

### M7: Pluggable `AiProvider` Core, Tier-1 Micro-AI & Encrypted `ai-index.age`
- Implement `src/main/core/ai/` interfaces, `AiOrchestrator` hard data-tier enforcement, and `DisabledProvider` default.
- Add opt-in `EmbeddedMicroProvider` (ONNX <100 MB with SHA-256 verified download), `LocalRuntimeProvider` (Ollama / LM Studio / `llama.cpp` / OS NPU auto-detection), and strictly sanitized opt-in `CloudMetadataOnlyProvider`.
- Implement `SemanticIndexManager` storing non-secret embeddings strictly inside encrypted **`ai-index.age`** (using `CryptoProvider` from RFC 0001) with zero plaintext vector storage on disk.

### M8: Ambient Guardian & Outbound Privacy / Paste Firewall
- Build in-RAM keyed HMAC / Bloom secret fingerprinting across unlocked vaults + Tier-1 Micro-AI pattern scanner.
- Implement cross-platform clipboard / paste target inspection (foreground app metadata + optional companion browser extension for exact tab URL matching).
- Build amber-coral **Firewall Intercept Card** (`Redact`, `Swap for void:// Handle`, `Allow Once`, per-domain allowlist) and hash-chained audit log integration.
- Add **Void Drop Pre-Flight Redaction** scanning outgoing notes/PDFs before WebRTC transfer.

### M9: Intent-First Capture, Semantic Quick Access & RAM-Only Document Q&A
- Upgrade [QuickAccess.tsx](../src/renderer/components/QuickAccess.tsx) into the **Intent Bar** preserving sub-50 ms deterministic fuzzy search alongside `ai-index.age` semantic search and natural-language commands (`/share`, `/lease`, `/audit`, `/redact`).
- Add in-place **Drop Anything In** unstructured ingestion (`.env`, onboarding emails, JSON keys, router stickers) with editable `IngestedEntryDraft` approval cards.
- Add opt-in, strictly local **RAM-only Note/PDF Q&A** scoped exclusively to user-selected entries, plus **Vault Cleanup & Taxonomy Refactoring** commits.

### M10: Intent-Aware Gatekeeper, Policy Copilot, Briefing Home & Agentic Workflows
- Upgrade Gatekeeper approval cards with `BrokerIntentSummary` plain-English summaries, risk badges, and obfuscated-exfiltration / indirect prompt-injection checks.
- Add **Policy Copilot** auto-drafting least-privilege `BrokerPolicy` JSON rules from token prefixes or pasted API docs.
- Ship the **Security Briefing** default Home view (audit log digest, live agent lease strip, top 2–3 prioritized actions) with one-click toggle to the classic 3-pane vault inspector.
- Deliver guided workflows: **Repo Onboarding for AI Agents** (`.env.example` → `.env.void` + `void-mcp`), **Email/Account Migration**, **Blast-Radius Rotation Coach**, **Constraint-Aware CSPRNG PWGen**, **Crypto/PQ Migration Advisor**, and **Incident / Panic Mode**.

---

## 7. Open Questions & Design Decisions Pending Confirmation

1. **`40px` Frameless Titlebar Lockup:** Should the compact titlebar use the integrated **`V[◉]ID`** lockup everywhere for maximum brand unity, or pair side-by-side **`[◉] VOID`** in the titlebar while reserving **`V[◉]ID`** for the Splash Screen, Home Briefing hero, and README?
2. **Silver Core Mist Center Restraint:** Inside the active **Aurora Tide** and **`V[◉]ID`** lockup, should the pure radial Silver Core Mist perform a whisper-subtle scale breath (`0.95 ↔ 1.04`) or remain completely serene/still while the spectral wave flows around it?
3. **Cross-Platform Paste Interception Strategy:** OS clipboard monitoring varies significantly across Windows, macOS (Accessibility/Input Monitoring permissions), and Linux (Wayland clipboard isolation). Should M8 ship with a lightweight **opt-in browser extension** for exact-domain URL matching on day one alongside OS foreground-app detection?
4. **Tier-1 Micro-AI Distribution:** Should the `<100 MB` ONNX Micro-AI bundle be downloaded on-demand via signed GitHub Release assets (keeping Void's Velopack base installer lean) or offered as an optional installer flavor?
5. **Cloud Metadata-Only Default:** Should `CloudMetadataOnlyProvider` require an explicit per-task opt-in modal the first time it is invoked even after being enabled in Settings, or rely on a single global Settings toggle with a visible indicator badge?
6. **Velopack Update Splash Determinate Indicator:** Should the startup update splash use the radial **`horizon-progress`** ring (with its **Gravitational Lock** completion), or pair the **`unified-lockup`** (`V[◉]ID` wave) with a slim spectral linear progress bar underneath it?
