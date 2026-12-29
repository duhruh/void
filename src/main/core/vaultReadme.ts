import * as fs from 'fs';
import * as path from 'path';
import { randomBytes } from 'crypto';
import type {
  VaultKind,
  VaultReadmeStatus,
  VcsKind,
  VcsSyncAdapter,
  WriteVaultReadmeResult,
} from './types';
import { findAncestorMarker } from '../sync/gitSyncAdapter';

export const VAULT_README_FILENAME = 'README.md';
export const VOID_README_MARKER = '<!-- void-vault-readme:v1 -->';

export const VOID_DOCS_URLS = {
  homepage: 'https://duhruh.me/void/',
  docs: 'https://duhruh.me/void/docs.html',
  android: 'https://duhruh.me/void/android.html',
  androidDocs: 'https://duhruh.me/void/android-docs.html',
  drop: 'https://duhruh.me/void/drop.html',
  github: 'https://github.com/duhruh/void',
  releases: 'https://github.com/duhruh/void/releases',
  voidNativeFormat: 'https://github.com/duhruh/void/blob/main/docs/void-native-format.md',
  agentBroker: 'https://github.com/duhruh/void/blob/main/docs/agent-broker.md',
  pinentry: 'https://github.com/duhruh/void/blob/main/pinentry/README.md',
  lockupDark:
    'https://raw.githubusercontent.com/duhruh/void/main/src/assets/lockup-integrated-dark.svg',
  lockupLight:
    'https://raw.githubusercontent.com/duhruh/void/main/src/assets/lockup-integrated-light.svg',
  age: 'https://github.com/FiloSottile/age',
  agePluginYubikey: 'https://github.com/str4d/age-plugin-yubikey',
  jj: 'https://jj-vcs.github.io/jj/latest/',
  gopass: 'https://github.com/gopasspw/gopass',
} as const;

export interface NestedProjectContext {
  isNested: boolean;
  hasOwnVcs: boolean;
  relativeSubdir?: string;
}

export interface GenerateVaultReadmeInput {
  alias: string;
  kind: VaultKind;
  vcs?: VcsKind;
  isNested?: boolean;
  relativeSubdir?: string;
  remoteUrl?: string | null;
}

export interface WriteVaultReadmeParams {
  repoPath: string;
  alias: string;
  kind: VaultKind;
  vcs?: VcsKind;
  remoteUrl?: string | null;
  overwrite?: boolean;
  commit?: boolean;
  vcsAdapter?: VcsSyncAdapter | null;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return Boolean(err && typeof err === 'object' && (err as NodeJS.ErrnoException).code === code);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function sanitizeDisplayAlias(rawAlias: string): string {
  const cleaned = (rawAlias || '').replace(/[\r\n\0]+/g, ' ').trim();
  return cleaned || 'Void Vault';
}

function sanitizeRelativeSubdir(raw?: string): string | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  const normalized = raw.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').trim();
  if (!normalized || normalized === '.') return undefined;
  const segments = normalized.split('/').filter(Boolean);
  if (segments.some((s) => s === '..')) return undefined;
  return segments.join('/');
}

/**
 * Strips any credentials, query strings, or fragments from a remote URL before
 * embedding it into plaintext documentation. Returns null if empty or invalid.
 */
export function sanitizeRemoteUrlForReadme(remoteUrl?: string | null): string | null {
  if (!remoteUrl || typeof remoteUrl !== 'string') {
    return null;
  }
  const trimmed = remoteUrl.trim();
  if (!trimmed || /[\r\n\0\s]/.test(trimmed)) {
    return null;
  }

  // SCP-style SSH URL: git@github.com:owner/repo.git
  const scpMatch = /^(?:([A-Za-z0-9._-]+)@)?([A-Za-z0-9.-]+):([A-Za-z0-9._/-]+)$/.exec(trimmed);
  if (scpMatch && !trimmed.includes('://')) {
    const user = scpMatch[1] ? `${scpMatch[1]}@` : '';
    return `${user}${scpMatch[2]}:${scpMatch[3]}`;
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      // Never embed user:pass@, query params, or hash fragments in README.md.
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        return null;
      }
      return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    }
    if (parsed.protocol === 'ssh:') {
      if (parsed.password || parsed.search || parsed.hash) {
        return null;
      }
      const user = parsed.username ? `${parsed.username}@` : '';
      return `ssh://${user}${parsed.host}${parsed.pathname}`;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Detects whether `repoPath` is its own VCS repository or a subdirectory
 * nested inside an ancestor `.jj` / `.git` project repository.
 * Never returns absolute filesystem paths.
 */
export async function detectNestedProjectContext(
  repoPath: string,
  existsSync: (targetPath: string) => boolean = fs.existsSync
): Promise<NestedProjectContext> {
  const resolved = path.resolve(repoPath);
  const hasOwnVcs =
    existsSync(path.join(resolved, '.jj')) || existsSync(path.join(resolved, '.git'));

  if (hasOwnVcs) {
    return { isNested: false, hasOwnVcs: true };
  }

  const parent = path.dirname(resolved);
  if (parent === resolved) {
    return { isNested: false, hasOwnVcs: false };
  }

  const ancestorJj = findAncestorMarker(parent, '.jj', existsSync);
  const ancestorGit = findAncestorMarker(parent, '.git', existsSync);

  let ancestorRoot: string | null = null;
  if (ancestorJj && ancestorGit) {
    // Choose the closest ancestor VCS root.
    ancestorRoot = ancestorJj.length >= ancestorGit.length ? ancestorJj : ancestorGit;
  } else {
    ancestorRoot = ancestorJj || ancestorGit;
  }

  if (!ancestorRoot) {
    return { isNested: false, hasOwnVcs: false };
  }

  const rel = path.relative(ancestorRoot, resolved).replace(/\\/g, '/');
  const safeRel = sanitizeRelativeSubdir(rel);
  if (!safeRel) {
    return { isNested: false, hasOwnVcs: false };
  }

  return {
    isNested: true,
    hasOwnVcs: false,
    relativeSubdir: safeRel,
  };
}

function getFormatBadge(kind: VaultKind): { label: string; color: string } {
  switch (kind) {
    case 'void-native':
      return { label: 'format-void--native%20%7C%20Age%20PQ', color: '7C3AED' };
    case 'age-git':
      return { label: 'format-age--git%20%7C%20Age%20PQ', color: '0284C7' };
    case 'gopass':
    default:
      return { label: 'format-gopass%20%7C%20GPG', color: 'D97706' };
  }
}

function getFormatSummary(kind: VaultKind): {
  title: string;
  description: string;
  layout: string;
  recovery: string;
} {
  switch (kind) {
    case 'void-native':
      return {
        title: 'Void Native (`void-native` v1 · Hybrid Post-Quantum `age`)',
        description:
          'Secrets and binary attachments are encrypted individually with hybrid post-quantum `age` (`ML-KEM-768 + X25519`) and stored under opaque UUIDv4 filenames. Even the directory structure, account names, and tags live inside the encrypted `index.age` file—so Git hosting providers and local tools never learn what services are stored here.',
        layout: [
          '├── vault.json              # Public header (format version, crypto suite, recipient IDs only)',
          '├── index.age               # Encrypted JSON index (logical paths, tags, tombstones)',
          '├── entries/',
          '│   └── <uuid>.age          # Encrypted typed secret entry (opaque UUIDv4 name)',
          '├── blobs/',
          '│   └── <uuid>.age          # Encrypted binary attachment (opaque UUIDv4 name)',
          '└── README.md               # This plaintext guide (never contains secrets)',
        ].join('\n'),
        recovery: [
          '```bash',
          '# 1. Inspect the public header (contains no secrets)',
          'cat vault.json',
          '',
          '# 2. Decrypt the encrypted index to inspect logical paths & UUIDs',
          'age --decrypt -i ~/.config/age/key.txt index.age | jq .',
          '',
          '# 3. Decrypt a specific entry by UUID',
          'age --decrypt -i ~/.config/age/key.txt entries/<uuid>.age | jq .',
          '',
          '# 4. Decrypt a binary attachment by blobUuid',
          'age --decrypt -i ~/.config/age/key.txt -o recovered.bin blobs/<uuid>.age',
          '```',
          '',
          '> Tip: Using [`rage`](https://github.com/str4d/rage)? Replace `age --decrypt` with `rage --decrypt`.',
        ].join('\n'),
      };
    case 'age-git':
      return {
        title: 'Age Git (`age-git` · Hybrid Post-Quantum `age`)',
        description:
          'Each secret is stored as a standard `age`-encrypted file (`*.age` or `*.bin.age`) encrypted to the public keys listed in `.age-recipients`. Everything is 100% compatible with the standard `age` / `rage` CLI tools.',
        layout: [
          '├── .age-recipients         # Public age recipient keys (safe to commit)',
          '├── <folder>/',
          '│   ├── <entry>.age         # Encrypted secret entry',
          '│   └── <file>.bin.age      # Encrypted binary attachment',
          '└── README.md               # This plaintext guide (never contains secrets)',
        ].join('\n'),
        recovery: [
          '```bash',
          '# Inspect configured public recipients',
          'cat .age-recipients',
          '',
          '# Decrypt a secret entry',
          'age --decrypt -i ~/.config/age/key.txt <folder>/<entry>.age',
          '',
          '# Decrypt a binary attachment',
          'age --decrypt -i ~/.config/age/key.txt -o recovered.bin <folder>/<file>.bin.age',
          '```',
        ].join('\n'),
      };
    case 'gopass':
    default:
      return {
        title: 'gopass / OpenPGP (`gopass` · Classical GPG)',
        description:
          'Secrets are stored as OpenPGP (`*.gpg`) ciphertexts managed by [`gopass`](https://github.com/gopasspw/gopass) and encrypted to the key IDs in `.gpg-id`. Void can mount this store directly alongside modern vaults and offers a guided, SHA-256-verified upgrade wizard to migrate to a fresh Post-Quantum **Void Native** repository whenever you are ready.',
        layout: [
          '├── .gpg-id                 # OpenPGP recipient key IDs (safe to commit)',
          '├── <folder>/',
          '│   └── <entry>.gpg         # OpenPGP-encrypted secret entry',
          '└── README.md               # This plaintext guide (never contains secrets)',
        ].join('\n'),
        recovery: [
          '```bash',
          '# List and view secrets via gopass',
          'gopass ls',
          'gopass show <folder>/<entry>',
          '',
          '# Or decrypt directly with GnuPG',
          'gpg --decrypt <folder>/<entry>.gpg',
          '```',
        ].join('\n'),
      };
  }
}

/**
 * Generates a clean, LF-normalized Markdown README tailored to the vault format,
 * VCS backend, and standalone vs. nested directory topology.
 */
export function generateVaultReadme(input: GenerateVaultReadmeInput): string {
  const alias = sanitizeDisplayAlias(input.alias);
  const safeSubdir = input.isNested ? sanitizeRelativeSubdir(input.relativeSubdir) : undefined;
  const isNested = Boolean(input.isNested);
  const vcsLabel = input.vcs === 'jj' ? 'jj (Jujutsu)' : input.vcs === 'git' ? 'git' : 'VCS';
  const vcsBadge = input.vcs === 'jj' ? 'jj' : input.vcs === 'git' ? 'git' : 'local';
  const formatBadge = getFormatBadge(input.kind);
  const formatInfo = getFormatSummary(input.kind);
  const safeRemoteUrl = sanitizeRemoteUrlForReadme(input.remoteUrl);

  const headingNoun = isNested ? 'Directory' : 'Vault';
  const subjectNoun = isNested ? 'directory' : 'repository';

  const badges = [
    `<a href="${VOID_DOCS_URLS.homepage}"><img src="https://img.shields.io/badge/managed%20by-Void-7C3AED?style=flat-square" alt="Managed by Void"></a>`,
    `<a href="${input.kind === 'void-native' ? VOID_DOCS_URLS.voidNativeFormat : VOID_DOCS_URLS.docs}"><img src="https://img.shields.io/badge/${formatBadge.label}-${formatBadge.color}?style=flat-square" alt="Vault Format"></a>`,
    `<img src="https://img.shields.io/badge/vcs-${vcsBadge}-38BDF8?style=flat-square" alt="Version Control">`,
    `<img src="https://img.shields.io/badge/secrets-encrypted%20at%20rest-3CD3C1?style=flat-square" alt="Encrypted at rest">`,
    `<a href="${VOID_DOCS_URLS.releases}"><img src="https://img.shields.io/badge/app-Void%20Releases-8F6FD8?style=flat-square" alt="Void Releases"></a>`,
  ];

  const introContext = isNested
    ? safeSubdir
      ? `This directory (\`${safeSubdir}/\`) is an encrypted **Void** secrets vault nested inside a larger project repository.`
      : 'This directory is an encrypted **Void** secrets vault nested inside a larger project repository.'
    : 'This repository is an encrypted **Void** secrets vault.';

  const treeHeader = isNested && safeSubdir ? `${safeSubdir}/` : `${alias}/`;

  const desktopSetupLines = isNested
    ? [
        '1. **Clone the parent project repository** using your normal Git or Jujutsu workflow.',
        '2. Open **Void** → **Manage Vaults & Mounts** → **Mount Existing Vault**.',
        `3. Select the **${input.kind === 'void-native' ? 'Void Native (Age PQ)' : input.kind === 'age-git' ? 'Age Git (Age PQ)' : 'gopass / GPG (Classical)'}** format and choose this directory${safeSubdir ? ` (\`${safeSubdir}/\`)` : ''}.`,
        input.kind === 'gopass'
          ? '4. Ensure your GPG key / YubiKey OpenPGP card is available locally, then unlock your vault.'
          : '4. Click **Attach Identity File** to link your YubiKey `age` identity stub or `age` key file (stored locally — never committed).',
      ]
    : [
        '1. Download **Void** from the [Releases Page](https://github.com/duhruh/void/releases).',
        '2. Open **Manage Vaults & Mounts** → **Clone from Remote**.',
        safeRemoteUrl
          ? `3. Paste \`${safeRemoteUrl}\` and configure your SSH key (or let Void generate a dedicated Ed25519 Deploy Key).`
          : '3. Paste this repository\'s Git/SSH URL and configure your SSH key (or let Void generate a dedicated Ed25519 Deploy Key).',
        input.kind === 'gopass'
          ? '4. Void automatically detects the `gopass` format and mounts the vault.'
          : `4. Void automatically detects the **${input.kind === 'void-native' ? 'Void Native (Age PQ)' : 'Age Git (Age PQ)'}** format. Click **Attach Identity File** to link your YubiKey identity stub or \`age\` key file.`,
      ];

  const syncTip =
    input.kind === 'void-native'
      ? input.vcs === 'jj'
        ? '**Sync & Conflicts (`jj`):** Void uses Jujutsu (`jj`) to track revisions and performs deterministic 3-way merges of `index.age` in RAM. Concurrent edits to the same entry never lose data—the losing version is saved as a conflict copy.'
        : '**Sync & Conflicts (`git`):** Always sync through Void so encrypted `index.age` updates are merged deterministically in RAM. Concurrent edits to the same entry are preserved as conflict copies rather than overwritten.'
      : `**Syncing (${vcsLabel}):** Prefer syncing through Void so commits stay clean and conflict handling stays safe across devices.`;

  const nestedTipsSection = isNested
    ? [
        '',
        '### Nested Project Tips',
        '',
        '- **Protect binary ciphertexts from line-ending conversion:** Add the following to the parent repository\'s `.gitattributes` file:',
        '  ```gitattributes',
        input.kind === 'gopass'
          ? '  *.gpg binary'
          : '  *.age binary',
        '  ```',
        '- **Exclude from formatters & linters:** Keep formatters (Prettier, Black, rustfmt), spellcheckers, and secret-scanners scoped away from encrypted blobs so they do not alter or fail on ciphertext files.',
        '- **Keep unrelated edits separate:** Void uses path-scoped commits when updating vault files so unrelated changes in the parent repository are left untouched.',
      ]
    : [];

  const gopassUpgradeNote =
    input.kind === 'gopass'
      ? [
          '',
          '> **Upgrade Path:** Ready for post-quantum encryption and encrypted filenames? Open **Manage Vaults & Mounts** in Void and click **Upgrade to Age PQ** to migrate into a fresh **Void Native** vault with SHA-256 parity verification while keeping this GPG store read-only and untouched.',
        ]
      : [];

  const lines = [
    VOID_README_MARKER,
    '',
    '<p align="center">',
    '  <picture>',
    `    <source media="(prefers-color-scheme: dark)" srcset="${VOID_DOCS_URLS.lockupDark}">`,
    `    <source media="(prefers-color-scheme: light)" srcset="${VOID_DOCS_URLS.lockupLight}">`,
    `    <img src="${VOID_DOCS_URLS.lockupLight}" alt="Void" width="220">`,
    '  </picture>',
    '</p>',
    '',
    `<h1 align="center">${escapeHtml(alias)} — Void Encrypted ${headingNoun}</h1>`,
    '',
    '<p align="center">',
    ...badges.map((b) => `  ${b}`),
    '</p>',
    '',
    '---',
    '',
    `## What Is This ${headingNoun}?`,
    '',
    `${introContext} All secret values and attachments are encrypted **client-side** before they ever touch disk or version control. Void is a local-first, post-quantum, AI-native secrets manager built to keep personal credentials safe across devices and AI coding workflows.`,
    '',
    `**Format:** ${formatInfo.title}`,
    '',
    formatInfo.description,
    '',
    '```text',
    treeHeader,
    formatInfo.layout,
    '```',
    ...gopassUpgradeNote,
    '',
    '## Quick Start',
    '',
    '### Desktop (Windows · macOS · Linux)',
    '',
    ...desktopSetupLines,
    '',
    '### Mobile (Void for Android)',
    '',
    `Install [Void for Android](${VOID_DOCS_URLS.android}) to access this vault on the go with YubiKey NFC/USB-C, biometric lock, inline Autofill, and one-tap GitHub Deploy Key onboarding. See the [Android Docs](${VOID_DOCS_URLS.androidDocs}) for setup details.`,
    '',
    '## Handling Tips & Best Practices',
    '',
    '- **Manage entries through Void:** Avoid hand-editing encrypted files or index metadata directly in a text editor.',
    '- **Never commit private keys or plaintext secrets:** Keep `age` identity files (`*.txt`, `key.txt`), YubiKey identity stubs, recovery kits, `.env` files, and unencrypted exports strictly outside this ' +
      subjectNoun +
      '.',
    '- **Keep at least two recipients:** Pair your daily hardware key (e.g., YubiKey) with an offline recovery key stored safely elsewhere so a lost device never locks you out.',
    `- ${syncTip}`,
    '- **Use the Agent Credential Broker for AI tools:** Instead of pasting API keys into `.env` files or LLM contexts, connect AI coding agents via **`void-run`** or **`void-mcp`** so secrets are injected at egress and never exposed in plaintext. See the [Agent Broker Docs](' +
      VOID_DOCS_URLS.agentBroker +
      ').',
    '- **This `README.md` is plaintext:** Never write passwords, recovery codes, private hostnames, or sensitive inventory lists inside this file.',
    ...nestedTipsSection,
    '',
    '## Independent Recovery (Zero Vendor Lock-In)',
    '',
    'Every encrypted file uses standard open cryptography and can be decrypted with CLI tools—no Void installation required:',
    '',
    formatInfo.recovery,
    '',
    '## Documentation & Resources',
    '',
    '| Resource | Description |',
    '|---|---|',
    `| [Void Homepage](${VOID_DOCS_URLS.homepage}) | Downloads, overview, and platform support |`,
    `| [Void Documentation](${VOID_DOCS_URLS.docs}) | Setup guides, shortcuts, and security architecture |`,
    `| [Void Native Format Spec](${VOID_DOCS_URLS.voidNativeFormat}) | On-disk layout, conflict merges, and trust anchoring |`,
    `| [Agent Credential Broker](${VOID_DOCS_URLS.agentBroker}) | Safe \`void-run\` & \`void-mcp\` integration for AI agents |`,
    `| [Void Gatekeeper / Pinentry](${VOID_DOCS_URLS.pinentry}) | Hardware touch, biometrics, and Assuan bridge docs |`,
    `| [Void for Android](${VOID_DOCS_URLS.android}) & [Docs](${VOID_DOCS_URLS.androidDocs}) | Mobile companion with YubiKey NFC & Autofill |`,
    `| [Void Drop](${VOID_DOCS_URLS.drop}) | Ephemeral E2EE P2P secret & file sharing |`,
    `| [GitHub Repository](${VOID_DOCS_URLS.github}) & [Releases](${VOID_DOCS_URLS.releases}) | Source code, issue tracker, and installers |`,
    `| [age](${VOID_DOCS_URLS.age}) / [age-plugin-yubikey](${VOID_DOCS_URLS.agePluginYubikey}) | Modern post-quantum file encryption & hardware plugin |`,
    `| [Jujutsu (\`jj\`)](${VOID_DOCS_URLS.jj}) | Modern Git-compatible version control system |`,
    `| [gopass](${VOID_DOCS_URLS.gopass}) | OpenPGP CLI password manager (legacy compatibility) |`,
    '',
    '---',
    '',
    `<sub>Generated by <a href="${VOID_DOCS_URLS.homepage}">Void</a>. This README contains no secret material.</sub>`,
    '',
  ];

  return lines.join('\n');
}

async function readReadmeHeaderState(
  readmePath: string
): Promise<{ exists: boolean; isVoidManaged: boolean }> {
  try {
    const handle = await fs.promises.open(readmePath, 'r');
    try {
      const buf = Buffer.alloc(2048);
      const { bytesRead } = await handle.read(buf, 0, buf.length, 0);
      const head = buf.subarray(0, bytesRead).toString('utf8');
      return {
        exists: true,
        isVoidManaged: head.includes(VOID_README_MARKER),
      };
    } finally {
      await handle.close();
    }
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return { exists: false, isVoidManaged: false };
    }
    throw err;
  }
}

/**
 * Inspects a vault directory for an existing `README.md` and nested VCS topology,
 * and returns a live preview of the generated Void README.
 */
export async function inspectVaultReadme(
  repoPath: string,
  ctx: Omit<GenerateVaultReadmeInput, 'isNested' | 'relativeSubdir'>
): Promise<VaultReadmeStatus> {
  const resolvedRoot = path.resolve(repoPath);
  const readmePath = path.join(resolvedRoot, VAULT_README_FILENAME);
  const [{ exists, isVoidManaged }, nested] = await Promise.all([
    readReadmeHeaderState(readmePath),
    detectNestedProjectContext(resolvedRoot),
  ]);

  const previewMarkdown = generateVaultReadme({
    ...ctx,
    isNested: nested.isNested,
    relativeSubdir: nested.relativeSubdir,
  });

  return {
    exists,
    isVoidManaged,
    isNested: nested.isNested,
    ...(nested.relativeSubdir ? { relativeSubdir: nested.relativeSubdir } : {}),
    previewMarkdown,
  };
}

/**
 * Atomically writes (or optionally overwrites) `README.md` at the root of a vault
 * directory and optionally creates a path-scoped VCS commit containing only `README.md`.
 */
export async function writeVaultReadme(
  params: WriteVaultReadmeParams
): Promise<WriteVaultReadmeResult> {
  const resolvedRoot = path.resolve(params.repoPath);
  const readmePath = path.resolve(resolvedRoot, VAULT_README_FILENAME);
  if (path.dirname(readmePath) !== resolvedRoot) {
    throw new Error('Refusing to write README.md outside the vault directory root.');
  }

  const [{ exists: existedBefore }, nested] = await Promise.all([
    readReadmeHeaderState(readmePath),
    detectNestedProjectContext(resolvedRoot),
  ]);

  if (existedBefore && !params.overwrite) {
    return {
      ok: true,
      written: false,
      existedBefore: true,
      overwrote: false,
      skippedExisting: true,
      committed: false,
      isNested: nested.isNested,
      ...(nested.relativeSubdir ? { relativeSubdir: nested.relativeSubdir } : {}),
    };
  }

  const content = generateVaultReadme({
    alias: params.alias,
    kind: params.kind,
    vcs: params.vcs,
    isNested: nested.isNested,
    relativeSubdir: nested.relativeSubdir,
    remoteUrl: params.remoteUrl,
  });

  await fs.promises.mkdir(resolvedRoot, { recursive: true });
  const tempPath = path.join(
    resolvedRoot,
    `.${VAULT_README_FILENAME}.void-tmp-${randomBytes(6).toString('hex')}`
  );
  try {
    await fs.promises.writeFile(tempPath, content, 'utf8');
    await fs.promises.rename(tempPath, readmePath);
  } catch (err) {
    await fs.promises.unlink(tempPath).catch(() => {});
    throw err;
  }

  let committed = false;
  let commitError: string | undefined;
  const shouldCommit = params.commit !== false;
  const hasVcsContext = nested.hasOwnVcs || nested.isNested;

  if (shouldCommit && params.vcsAdapter && hasVcsContext) {
    const commitMsg = existedBefore
      ? 'void: update vault README.md'
      : 'void: add vault README.md';
    try {
      if (typeof params.vcsAdapter.commitFiles === 'function') {
        await params.vcsAdapter.commitFiles(resolvedRoot, [VAULT_README_FILENAME], commitMsg);
        committed = true;
      } else if (!nested.isNested) {
        await params.vcsAdapter.commit(resolvedRoot, commitMsg);
        committed = true;
      }
    } catch (err: any) {
      commitError = err?.message || String(err);
    }
  }

  return {
    ok: true,
    written: true,
    existedBefore,
    overwrote: existedBefore,
    skippedExisting: false,
    committed,
    ...(commitError ? { commitError } : {}),
    isNested: nested.isNested,
    ...(nested.relativeSubdir ? { relativeSubdir: nested.relativeSubdir } : {}),
  };
}
