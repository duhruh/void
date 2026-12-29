import { createHash } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';
import { Readable } from 'stream';
import { identifyRecipientPlugin } from '../crypto/agePlugins';
import type { YubiKeyTouchPolicies } from '../securityPosture';
import { assessSourceMigrationTouch } from './migrationTouchManager';
import type {
  AccessContext,
  AgePluginSummary,
  BrokerPolicy,
  MigrationEntryError,
  MigrationMismatch,
  MigrationPreflightCheck,
  MigrationPreflightSummary,
  MigrationProgress,
  MigrationResult,
  MigrationSourceTouchAssessment,
  RecipientInfo,
  VaultBackend,
  VaultEntry,
  VaultEntrySummary,
  VcsKind,
} from './types';

export const DEFAULT_MIGRATION_MAX_BINARY_BYTES = 50 * 1024 * 1024; // 50 MiB
export const DEFAULT_MIGRATION_BATCH_MAX_BYTES = 32 * 1024 * 1024; // 32 MiB
export const DEFAULT_TOUCH_HINT_DELAY_MS = 900;
export const DEFAULT_MAX_TOUCH_TIMEOUT_RETRIES = 2;

export function isTouchTimeoutError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  if (!msg) return false;
  if (/cancelled|aborted/i.test(msg)) return false;
  return /timeout|timed\s*out/i.test(msg);
}

export const HNDL_FRESH_REPO_EXPLANATION =
  'Migrating into a fresh jj/Git repository is strongly recommended over in-place migration. ' +
  'Rewriting files in an existing repository leaves classical GPG ciphertexts inside older Git history, ' +
  'which remain vulnerable to Harvest-Now-Decrypt-Later (HNDL) attacks.';

export interface MigrationFsDeps {
  readdir: (dirPath: string) => Promise<string[]>;
  realpath?: (targetPath: string) => Promise<string>;
}

const defaultMigrationFsDeps: MigrationFsDeps = {
  readdir: (dirPath) => fs.readdir(dirPath),
  realpath: (targetPath) => fs.realpath(targetPath),
};

export interface MigrationAgeStatusInput {
  available: boolean;
  version?: string;
  supportsPQ: boolean;
  plugins?: AgePluginSummary[];
}

export interface MigrationIdentityCheckInput {
  provided: boolean;
  fileName?: string;
  readable?: boolean;
  derivedRecipients?: string[];
  matchesTargetRecipient?: boolean;
  requiresInteractivePlugin?: string;
  missingPlugin?: string;
  error?: string;
}

export interface MigrationPreflightRequest {
  source: VaultBackend;
  sourcePath?: string;
  targetPath: string;
  targetKind?: 'void-native' | 'age-git';
  preferredVcs?: VcsKind;
  recipients: RecipientInfo[];
  hasBackupRecipientConfirmed?: boolean;
  inPlaceRequested?: boolean;
  ageStatus?: MigrationAgeStatusInput;
  identityCheck?: MigrationIdentityCheckInput;
  sourceYubiKeyPolicies?: YubiKeyTouchPolicies | null;
  fsDeps?: Partial<MigrationFsDeps>;
}

export interface MigrationRequest {
  source: VaultBackend;
  target: VaultBackend;
  targetPath?: string;
  recipients?: RecipientInfo[];
  hasBackupRecipientConfirmed?: boolean;
  signal?: AbortSignal;
  onProgress?: (progress: MigrationProgress) => void;
  ctx?: AccessContext;
  fsDeps?: Partial<MigrationFsDeps>;
  maxBinaryBytes?: number;
  /** Optional top-level folder prefixes to migrate incrementally. */
  folderPrefixes?: string[];
  /** Optional explicit entry IDs/paths to migrate (used when retrying failed entries into a staged vault). */
  onlyEntryIds?: string[];
  /** Enable live YubiKey tap-wait detection timers during Phase 1 decrypts. */
  expectHardwareTouch?: boolean;
  /** Delay before declaring a decrypt is waiting for a physical YubiKey tap. */
  touchHintDelayMs?: number;
  /** Automatic retries for transient YubiKey touch timeouts before recording an entry error. */
  maxTouchTimeoutRetries?: number;
  /** Maximum in-RAM bytes buffered in Phase 1 before flushing Phase 2. */
  batchMaxBytes?: number;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return Boolean(
    err &&
      typeof err === 'object' &&
      'code' in err &&
      (err as NodeJS.ErrnoException).code === code
  );
}

function isPqRecipient(recipient: RecipientInfo): boolean {
  const normalized = recipient.id.trim().toLowerCase();
  return (
    recipient.isPostQuantum === true ||
    recipient.kind === 'age-pq' ||
    normalized.startsWith('age1pq1') ||
    normalized.startsWith('age1tagpq1')
  );
}

function isTagPqRecipient(recipient: RecipientInfo): boolean {
  return recipient.id.trim().toLowerCase().startsWith('age1tagpq1');
}

function parseMajorMinor(version: string | undefined): [number, number] | null {
  if (!version) return null;
  const m = version.match(/v?(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2])];
}

function supportsTagPqVersion(version: string | undefined, binary?: string): boolean {
  const parsed = parseMajorMinor(version);
  if (!parsed) return true; // Avoid false-positive blocking if version string is omitted/custom.
  const base = (binary || 'age').toLowerCase();
  if (base.includes('rage')) {
    return parsed[0] > 0 || parsed[1] >= 13;
  }
  return parsed[0] > 1 || (parsed[0] === 1 && parsed[1] >= 4);
}

function zeroize(buf: Uint8Array | Buffer | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

function canonicalizeMetadata(metadata: Record<string, string> | undefined): Array<[string, string]> {
  if (!metadata || typeof metadata !== 'object') {
    return [];
  }
  return Object.entries(metadata).sort(([a], [b]) => a.localeCompare(b));
}

function canonicalizePolicy(policy: BrokerPolicy | undefined): Record<string, unknown> | null {
  if (!policy || typeof policy !== 'object') {
    return null;
  }
  const normalized: Record<string, unknown> = {
    allow_raw_read: Boolean(policy.allow_raw_read),
    allowed_hosts: [...(policy.allowed_hosts ?? [])].sort((a, b) => a.localeCompare(b)),
    brokerable: Boolean(policy.brokerable),
    max_lease_seconds: policy.max_lease_seconds,
    require_touch: Boolean(policy.require_touch),
  };
  if (policy.inject_mode !== undefined) {
    normalized.inject_mode = policy.inject_mode;
  }
  if (policy.header_template !== undefined) {
    normalized.header_template = policy.header_template;
  }
  return normalized;
}

/**
 * Computes a deterministic SHA-256 content parity digest for a decrypted vault entry.
 * Uses logical `path` rather than backend-specific `id` so UUID-based vaults (void-native)
 * achieve exact parity comparison with path-based vaults (gopass, age-git).
 */
export function computeEntryParityHash(entry: VaultEntry): string {
  const canonical = JSON.stringify({
    path: entry.path || entry.id,
    type: entry.type,
    secret: entry.secret ?? '',
    metadata: canonicalizeMetadata(entry.metadata),
    body: entry.body ?? '',
    tags: [...(entry.tags ?? [])].sort((a, b) => a.localeCompare(b)),
    attachmentRef: entry.attachmentRef ?? null,
    brokerable: Boolean(entry.brokerable),
    policy: canonicalizePolicy(entry.policy),
    ...(entry.totpUri !== undefined && entry.totpUri !== '' ? { totpUri: entry.totpUri } : {}),
  });
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Computes a SHA-256 digest over raw binary bytes.
 */
export function computeBinaryParityHash(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Computes an aggregate deterministic SHA-256 digest across sorted per-entry parity hashes.
 */
export function computeAggregateDigest(
  entries: Array<{ path: string; hash: string }>
): string {
  const hash = createHash('sha256');
  const sorted = [...entries].sort((a, b) => a.path.localeCompare(b.path));
  for (const item of sorted) {
    hash.update(`${item.path}:${item.hash}\n`, 'utf8');
  }
  return hash.digest('hex');
}

async function readStreamIntoBuffer(
  stream: NodeJS.ReadableStream,
  maxBytes: number,
  signal?: AbortSignal
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  try {
    for await (const rawChunk of stream as AsyncIterable<Buffer | Uint8Array | string>) {
      if (signal?.aborted) {
        throw new Error('Migration cancelled.');
      }
      const chunkBuf = Buffer.isBuffer(rawChunk)
        ? Buffer.from(rawChunk)
        : rawChunk instanceof Uint8Array
          ? Buffer.from(rawChunk)
          : Buffer.from(String(rawChunk), 'utf8');
      totalBytes += chunkBuf.byteLength;
      if (totalBytes > maxBytes) {
        zeroize(chunkBuf);
        throw new Error(`Binary entry exceeds maximum allowed size (${maxBytes} bytes).`);
      }
      chunks.push(chunkBuf);
    }
    return Buffer.concat(chunks, totalBytes);
  } finally {
    for (const chunk of chunks) {
      zeroize(chunk);
    }
    chunks.length = 0;
  }
}

async function checkTargetPathEmpty(
  targetPath: string,
  fsDeps: MigrationFsDeps
): Promise<{ empty: boolean; error?: string }> {
  const trimmed = targetPath.trim();
  if (!trimmed) {
    return { empty: false, error: 'Target repository path is required.' };
  }
  try {
    const entries = await fsDeps.readdir(trimmed);
    if (entries.length === 0) {
      return { empty: true };
    }
    return {
      empty: false,
      error: `Target directory already contains ${entries.length} item(s). Choose an empty or new directory.`,
    };
  } catch (err) {
    if (isErrnoCode(err, 'ENOENT')) {
      return { empty: true };
    }
    return {
      empty: false,
      error: `Unable to inspect target path: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

async function resolveCanonicalPath(rawPath: string, realpathFn: (p: string) => Promise<string>): Promise<string> {
  const resolved = path.resolve(rawPath);
  const trailing: string[] = [];
  let cursor = resolved;
  while (true) {
    try {
      const real = await realpathFn(cursor);
      return trailing.length > 0 ? path.join(real, ...trailing.reverse()) : real;
    } catch (err) {
      if (!isErrnoCode(err, 'ENOENT')) {
        return resolved;
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return resolved;
      }
      trailing.push(path.basename(cursor));
      cursor = parent;
    }
  }
}

function isSameOrNestedPath(sourceCanonical: string, targetCanonical: string): boolean {
  const src = process.platform === 'win32' ? sourceCanonical.toLowerCase() : sourceCanonical;
  const tgt = process.platform === 'win32' ? targetCanonical.toLowerCase() : targetCanonical;
  if (src === tgt) {
    return true;
  }
  const rel = path.relative(src, tgt);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Validates migration readiness before touching any target files:
 * - Reads source vault entry count
 * - Enforces backup/recovery recipient redundancy (`>= 2` OR explicit confirmation)
 * - Verifies target repository path is fresh/empty to avoid HNDL exposure in old history
 * - Reports PQ readiness of target recipients (`age1pq1...`)
 */
export async function runMigrationPreflight(
  req: MigrationPreflightRequest
): Promise<MigrationPreflightSummary> {
  const fsDeps: MigrationFsDeps = {
    ...defaultMigrationFsDeps,
    ...req.fsDeps,
  };
  const checks: MigrationPreflightCheck[] = [];
  const warnings: string[] = [];
  const blockers: string[] = [];

  // 1. Source vault readability & entry count
  let sourceEntryCount = 0;
  let sourceBinaryCount = 0;
  const sourceFolderSet = new Set<string>();
  try {
    const summaries = await req.source.list();
    sourceEntryCount = summaries.length;
    sourceBinaryCount = summaries.filter((s) => s.type === 'binary').length;
    for (const s of summaries) {
      const p = (s.path || s.id).replace(/^\/+/, '');
      const slashIdx = p.indexOf('/');
      if (slashIdx > 0) {
        sourceFolderSet.add(p.slice(0, slashIdx));
      } else {
        sourceFolderSet.add('(root)');
      }
    }
    checks.push({
      id: 'source-readable',
      severity: 'pass',
      message: `Source vault '${req.source.id}' is readable (${sourceEntryCount} entries, ${sourceBinaryCount} binary).`,
    });
  } catch (err) {
    const message = `Failed to read source vault '${req.source.id}': ${
      err instanceof Error ? err.message : String(err)
    }`;
    checks.push({ id: 'source-readable', severity: 'fail', message });
    blockers.push(message);
  }
  const sourceFolders = Array.from(sourceFolderSet).sort((a, b) => a.localeCompare(b));

  // 1b. Source YubiKey OpenPGP touch assessment (non-blocking — Step 2 offers Fast-Track / Backup Key / Folder batches)
  let sourceTouchAssessment: MigrationSourceTouchAssessment | undefined;
  if (req.source.kind === 'gopass' && req.sourceYubiKeyPolicies !== undefined) {
    sourceTouchAssessment = assessSourceMigrationTouch(req.sourceYubiKeyPolicies, sourceEntryCount);
    if (
      sourceTouchAssessment.hardwareCardDetected &&
      (sourceTouchAssessment.decPolicy === 'on' || sourceTouchAssessment.decPolicy === 'fixed') &&
      sourceEntryCount > 5
    ) {
      checks.push({
        id: 'source-yubikey-touch',
        severity: sourceTouchAssessment.decPolicy === 'fixed' ? 'warn' : 'info',
        message: sourceTouchAssessment.summary,
      });
    }
  }

  // 2. Fresh repository check, nested-path rejection & HNDL guidance
  const targetCheck = await checkTargetPathEmpty(req.targetPath, fsDeps);
  const targetPathEmpty = targetCheck.empty;
  if (req.sourcePath && req.sourcePath.trim() && req.targetPath && req.targetPath.trim()) {
    const realpathFn = fsDeps.realpath ?? ((p: string) => fs.realpath(p));
    const [canonicalSource, canonicalTarget] = await Promise.all([
      resolveCanonicalPath(req.sourcePath.trim(), realpathFn),
      resolveCanonicalPath(req.targetPath.trim(), realpathFn),
    ]);
    if (isSameOrNestedPath(canonicalSource, canonicalTarget)) {
      const message =
        'Target repository path cannot be the same as or nested inside the source vault directory.';
      checks.push({ id: 'target-not-nested', severity: 'fail', message });
      blockers.push(message);
    }
  }
  if (req.inPlaceRequested) {
    const msg =
      'In-place migration is discouraged: historical Git commits would retain classical GPG ciphertexts.';
    checks.push({
      id: 'fresh-repo',
      severity: 'warn',
      message: msg,
      detail: HNDL_FRESH_REPO_EXPLANATION,
    });
    warnings.push(msg);
  }
  if (targetPathEmpty) {
    checks.push({
      id: 'target-path',
      severity: 'pass',
      message: `Target path is fresh and ready for a new ${req.preferredVcs ?? 'jj'} repository.`,
      detail: HNDL_FRESH_REPO_EXPLANATION,
    });
  } else {
    const message = targetCheck.error || 'Target path is not empty.';
    checks.push({
      id: 'target-path',
      severity: 'fail',
      message,
      detail: HNDL_FRESH_REPO_EXPLANATION,
    });
    blockers.push(message);
  }

  // 3. Backup / recovery recipient redundancy gate (deduplicated by recipient ID)
  const rawRecipients = Array.isArray(req.recipients) ? req.recipients : [];
  const seenRecipientIds = new Set<string>();
  const recipients: RecipientInfo[] = [];
  for (const r of rawRecipients) {
    const key = r.id.trim();
    if (!key || seenRecipientIds.has(key)) continue;
    seenRecipientIds.add(key);
    recipients.push(r);
  }
  const recipientCount = recipients.length;
  const hasBackupRecipient = recipientCount >= 2;

  if (recipientCount === 0) {
    const message = 'At least one target age recipient is required before migrating.';
    checks.push({ id: 'backup-recipient', severity: 'fail', message });
    blockers.push(message);
  } else if (hasBackupRecipient) {
    checks.push({
      id: 'backup-recipient',
      severity: 'pass',
      message: `${recipientCount} recipients configured for recovery redundancy.`,
    });
  } else if (req.hasBackupRecipientConfirmed) {
    const msg =
      'Proceeding with a single recipient (confirmed by user). Add an offline recovery recipient soon to prevent permanent lockout.';
    checks.push({ id: 'backup-recipient', severity: 'warn', message: msg });
    warnings.push(msg);
  } else {
    const message =
      'Single-recipient lockout risk: add a second backup/recovery recipient or explicitly confirm you have a backup.';
    checks.push({ id: 'backup-recipient', severity: 'fail', message });
    blockers.push(message);
  }

  // 4. Post-quantum readiness check
  const hasPqRecipient = recipients.some(isPqRecipient);
  const classicalRecipients = recipients.filter((r) => !isPqRecipient(r));
  const hasTagPq = recipients.some(isTagPqRecipient);
  if (hasPqRecipient && classicalRecipients.length === 0) {
    checks.push({
      id: 'pq-readiness',
      severity: 'pass',
      message: hasTagPq
        ? 'All recipients are hybrid post-quantum (age1pq1... / age1tagpq1...) for HNDL protection.'
        : 'Hybrid post-quantum recipient (age1pq1...) detected for HNDL protection.',
    });
  } else if (hasPqRecipient && classicalRecipients.length > 0) {
    const msg =
      'Mixed classical and post-quantum recipients detected: a future quantum attacker can break the classical recipient stanza alone and ignore your PQ keys. Replace classical recipients (such as age1yubikey1... / age1tag1...) with age1tagpq1... or age1pq1... for full HNDL protection.';
    checks.push({ id: 'pq-readiness', severity: 'warn', message: msg });
    warnings.push(msg);
  } else if (recipientCount > 0) {
    const msg =
      'No hybrid post-quantum (age1pq1... / age1tagpq1...) recipient configured. Classical keys do not defend against Harvest-Now-Decrypt-Later.';
    checks.push({ id: 'pq-readiness', severity: 'warn', message: msg });
    warnings.push(msg);
  }

  // 5. age CLI binary & PQ version check
  if (req.ageStatus) {
    if (!req.ageStatus.available) {
      const message =
        'The age CLI binary (v1.4+ recommended) is not installed. Click Install age to set it up in one click before migrating.';
      checks.push({
        id: 'age-binary',
        severity: 'fail',
        message,
        actionToolId: 'age',
      });
      blockers.push(message);
    } else if (!req.ageStatus.supportsPQ && hasPqRecipient) {
      const versionNote = req.ageStatus.version ? ` v${req.ageStatus.version}` : '';
      const message = `Installed age${versionNote} does not support post-quantum (age1pq1...) keys. Click Upgrade age to update to v1.4+.`;
      checks.push({
        id: 'age-pq-version',
        severity: 'fail',
        message,
        actionToolId: 'age',
      });
      blockers.push(message);
    } else if (hasTagPq && !supportsTagPqVersion(req.ageStatus.version)) {
      const versionNote = req.ageStatus.version ? ` v${req.ageStatus.version}` : '';
      const message = `Installed age${versionNote} does not support YubiKey hybrid PQ (age1tagpq1...) recipients. Upgrade to age v1.4+ before migrating.`;
      checks.push({
        id: 'age-tagpq-version',
        severity: 'fail',
        message,
        actionToolId: 'age',
      });
      blockers.push(message);
    } else {
      checks.push({
        id: 'age-binary',
        severity: 'pass',
        message: req.ageStatus.supportsPQ
          ? `age${req.ageStatus.version ? ` v${req.ageStatus.version}` : ''} is installed and post-quantum ready.`
          : `age${req.ageStatus.version ? ` v${req.ageStatus.version}` : ''} is installed.`,
      });
    }

    // 6. Check any hardware plugins referenced by target recipients
    if (Array.isArray(req.ageStatus.plugins)) {
      const pluginMap = new Map<string, AgePluginSummary>(
        req.ageStatus.plugins.map((p) => [p.name, p])
      );
      const checkedMissing = new Set<string>();
      for (const r of recipients) {
        const pluginName = identifyRecipientPlugin(r.id);
        if (!pluginName || checkedMissing.has(pluginName)) {
          continue;
        }
        const info = pluginMap.get(pluginName);
        if (info && !info.available) {
          checkedMissing.add(pluginName);
          const message = `Target recipients reference ${info.binary}, which is not installed.`;
          checks.push({
            id: `missing-plugin-${pluginName}`,
            severity: 'fail',
            message,
            actionToolId: info.binary,
          });
          blockers.push(message);
        }
      }
    }
  }

  // 7. Decryption identity verification (required so Step 3 SHA-256 parity read-back succeeds)
  if (req.identityCheck) {
    const idCheck = req.identityCheck;
    if (!idCheck.provided) {
      const message =
        'A primary decryption identity file is required so Void can verify SHA-256 content parity during migration and unlock your new vault afterward. Click "Generate Primary PQ Key" or "Attach Identity File" above.';
      checks.push({
        id: 'decryption-identity',
        severity: 'fail',
        message,
      });
      blockers.push(message);
    } else if (idCheck.readable === false) {
      const message = idCheck.error || 'Selected decryption identity file could not be read.';
      checks.push({
        id: 'decryption-identity',
        severity: 'fail',
        message,
      });
      blockers.push(message);
    } else if (idCheck.missingPlugin) {
      const message = `Selected identity file requires ${idCheck.missingPlugin}, which is not installed.`;
      checks.push({
        id: 'decryption-identity',
        severity: 'fail',
        message,
        actionToolId: idCheck.missingPlugin,
      });
      blockers.push(message);
    } else if (idCheck.requiresInteractivePlugin) {
      const message =
        `Selected identity (${idCheck.requiresInteractivePlugin}) prompts for PIN/touch on each decryption, which would be slow during batch migration parity checks. ` +
        'Use a temporary/USB software age1pq1... key for Step 3 parity verification — Void will automatically bind your YubiKey as the active daily unlock identity afterward.';
      checks.push({
        id: 'decryption-identity',
        severity: 'fail',
        message,
      });
      blockers.push(message);
    } else if (idCheck.derivedRecipients && idCheck.derivedRecipients.length > 0 && !idCheck.matchesTargetRecipient) {
      const message = `Selected identity file "${idCheck.fileName || 'identity'}" does not match any target recipient listed above.`;
      checks.push({
        id: 'decryption-identity',
        severity: 'fail',
        message,
      });
      blockers.push(message);
    } else {
      checks.push({
        id: 'decryption-identity',
        severity: 'pass',
        message: `Primary identity file "${idCheck.fileName || 'identity'}" verified and ready for SHA-256 parity verification.`,
      });
    }
  }

  return {
    ok: blockers.length === 0,
    sourceEntryCount,
    sourceBinaryCount,
    recipientCount,
    hasBackupRecipient,
    hasPqRecipient,
    targetPathEmpty,
    recommendFreshRepo: true,
    hndlExplanation: HNDL_FRESH_REPO_EXPLANATION,
    ...(sourceTouchAssessment ? { sourceTouchAssessment } : {}),
    ...(sourceFolders.length > 0 ? { sourceFolders } : {}),
    checks,
    warnings,
    blockers,
  };
}

const BINARY_MIME_BY_EXT: Record<string, string> = {
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.avif': 'image/avif',
  '.bmp': 'image/bmp',
  '.ico': 'image/x-icon',
  '.pdf': 'application/pdf',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.oga': 'audio/ogg',
  '.opus': 'audio/ogg',
  '.m4a': 'audio/mp4',
  '.flac': 'audio/flac',
  '.aac': 'audio/aac',
  '.weba': 'audio/webm',
  '.mp4': 'video/mp4',
  '.m4v': 'video/mp4',
  '.webm': 'video/webm',
  '.mov': 'video/quicktime',
  '.ogv': 'video/ogg',
  '.mkv': 'video/x-matroska',
  '.avi': 'video/x-msvideo',
  '.txt': 'text/plain',
  '.log': 'text/plain',
  '.md': 'text/markdown',
  '.markdown': 'text/markdown',
};

function synthesizeGopassBinaryEntry(
  summary: VaultEntrySummary,
  targetVaultId: string
): VaultEntry {
  const entryPath = summary.path || summary.id;
  const filename = path.basename(entryPath);
  const ext = path.extname(entryPath).toLowerCase();
  const mimeType = BINARY_MIME_BY_EXT[ext] || 'application/octet-stream';
  return {
    id: summary.id,
    path: entryPath,
    type: 'binary',
    tags: [...(summary.tags ?? [])],
    updatedAt: summary.updatedAt || 0,
    brokerable: false,
    vaultId: targetVaultId,
    secret: '[Void Secure File]',
    metadata: {
      'Content-Disposition': `attachment; filename="${filename}"`,
      mimeType,
      filename,
    },
    body: '',
  };
}

function getSummaryTopFolder(summary: VaultEntrySummary): string {
  const p = (summary.path || summary.id).replace(/^\/+/, '');
  const slashIdx = p.indexOf('/');
  return slashIdx > 0 ? p.slice(0, slashIdx) : '(root)';
}

interface DecryptedMigrationItem {
  summary: VaultEntrySummary;
  entryPath: string;
  normalizedEntry: VaultEntry;
  sourceEntryHash: string;
  isBinary: boolean;
  sourceBytes: Buffer | null;
  sourceBinaryHash: string | null;
}

/**
 * Re-encrypts every entry and binary attachment from `source` to `target` strictly in RAM
 * using a chunked two-phase pipeline:
 * - Phase 1: Tight sequential GPG decrypt burst into RAM (maximizes YubiKey 15s cached touch windows).
 * - Phase 2: Encrypt to Age PQ + SHA-256 parity verification (0 YubiKey taps), then zeroize buffers.
 * - Zero plaintext temp files are written to disk.
 * - Leaves `source` completely untouched on success, failure, or cancellation.
 */
export async function runVaultMigration(req: MigrationRequest): Promise<MigrationResult> {
  const ctx: AccessContext = {
    ...(req.ctx ?? {}),
    ...(req.signal ? { signal: req.signal } : {}),
  };
  const maxBinaryBytes = req.maxBinaryBytes ?? DEFAULT_MIGRATION_MAX_BINARY_BYTES;
  const batchMaxBytes = Math.max(1, req.batchMaxBytes ?? DEFAULT_MIGRATION_BATCH_MAX_BYTES);

  const sourceDigests: Array<{ path: string; hash: string }> = [];
  const targetDigests: Array<{ path: string; hash: string }> = [];
  const mismatches: MigrationMismatch[] = [];
  const errors: MigrationEntryError[] = [];

  let totalEntries = 0;
  let migratedEntries = 0;
  let binaryEntries = 0;
  let cancelled = false;

  const emitProgress = (progress: MigrationProgress): void => {
    try {
      req.onProgress?.(progress);
    } catch {
      // Never let progress listener errors abort vault migration.
    }
  };

  if (req.signal?.aborted) {
    emitProgress({
      total: 0,
      completed: 0,
      currentPath: '',
      failed: 0,
      binaryEntries: 0,
      status: 'cancelled',
    });
    return {
      ok: false,
      totalEntries: 0,
      migratedEntries: 0,
      binaryEntries: 0,
      verifiedParity: false,
      mismatches: [],
      cancelled: true,
      sourceDigest: computeAggregateDigest([]),
      targetDigest: computeAggregateDigest([]),
      errors: [],
    };
  }

  let summaries: VaultEntrySummary[];
  try {
    summaries = await req.source.list();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    errors.push({ id: req.source.id, path: '', message: `Failed to list source vault: ${message}` });
    emitProgress({
      total: 0,
      completed: 0,
      currentPath: '',
      failed: 1,
      binaryEntries: 0,
      status: 'failed',
    });
    return {
      ok: false,
      totalEntries: 0,
      migratedEntries: 0,
      binaryEntries: 0,
      verifiedParity: false,
      mismatches: [],
      cancelled: false,
      sourceDigest: computeAggregateDigest([]),
      targetDigest: computeAggregateDigest([]),
      errors,
    };
  }

  if (req.folderPrefixes && req.folderPrefixes.length > 0) {
    const allowedFolders = new Set(req.folderPrefixes.map((f) => f.trim()).filter(Boolean));
    if (allowedFolders.size > 0) {
      summaries = summaries.filter((s) => allowedFolders.has(getSummaryTopFolder(s)));
    }
  }

  if (req.onlyEntryIds && req.onlyEntryIds.length > 0) {
    const allowedIds = new Set(req.onlyEntryIds.map((id) => id.trim()).filter(Boolean));
    if (allowedIds.size > 0) {
      summaries = summaries.filter(
        (s) => allowedIds.has(s.id) || allowedIds.has(s.path)
      );
    }
  }

  const expectHardwareTouch = Boolean(req.expectHardwareTouch);
  const touchHintDelayMs = Math.max(10, req.touchHintDelayMs ?? DEFAULT_TOUCH_HINT_DELAY_MS);
  const maxTouchTimeoutRetries = Math.max(
    0,
    req.maxTouchTimeoutRetries ?? (expectHardwareTouch ? DEFAULT_MAX_TOUCH_TIMEOUT_RETRIES : 0)
  );

  const runWithTouchMonitor = async <T>(
    logicalPath: string,
    completedCount: number,
    phaseLabel: string,
    attempt: number,
    totalAttempts: number,
    fn: () => Promise<T>
  ): Promise<T> => {
    if (!expectHardwareTouch) {
      return fn();
    }
    let stallTimer: ReturnType<typeof setTimeout> | null = null;
    let tickTimer: ReturnType<typeof setInterval> | null = null;
    let emittedWaiting = false;
    let waitSeconds = 0;

    stallTimer = setTimeout(() => {
      stallTimer = null;
      emittedWaiting = true;
      waitSeconds = 1;
      emitProgress({
        total: totalEntries,
        completed: completedCount,
        currentPath: logicalPath,
        failed: errors.length,
        binaryEntries,
        status: 'migrating',
        phase: phaseLabel,
        phaseKind: 'decrypting',
        waitingForTouch: true,
        touchWaitSeconds: waitSeconds,
        ...(totalAttempts > 1 ? { retryAttempt: attempt, maxRetryAttempts: totalAttempts } : {}),
      });
      tickTimer = setInterval(() => {
        waitSeconds += 1;
        emitProgress({
          total: totalEntries,
          completed: completedCount,
          currentPath: logicalPath,
          failed: errors.length,
          binaryEntries,
          status: 'migrating',
          phase: phaseLabel,
          phaseKind: 'decrypting',
          waitingForTouch: true,
          touchWaitSeconds: waitSeconds,
          ...(totalAttempts > 1 ? { retryAttempt: attempt, maxRetryAttempts: totalAttempts } : {}),
        });
      }, 1000);
      if (typeof tickTimer.unref === 'function') {
        tickTimer.unref();
      }
    }, touchHintDelayMs);
    if (typeof stallTimer.unref === 'function') {
      stallTimer.unref();
    }

    try {
      return await fn();
    } finally {
      if (stallTimer) {
        clearTimeout(stallTimer);
        stallTimer = null;
      }
      if (tickTimer) {
        clearInterval(tickTimer);
        tickTimer = null;
      }
      if (emittedWaiting) {
        emitProgress({
          total: totalEntries,
          completed: completedCount,
          currentPath: logicalPath,
          failed: errors.length,
          binaryEntries,
          status: 'migrating',
          phase: phaseLabel,
          phaseKind: 'decrypting',
          waitingForTouch: false,
          touchWaitSeconds: 0,
        });
      }
    }
  };

  totalEntries = summaries.length;
  emitProgress({
    total: totalEntries,
    completed: 0,
    currentPath: '',
    failed: 0,
    binaryEntries: 0,
    status: 'migrating',
    phase: 'Preparing migration batch…',
    phaseKind: 'preparing',
  });

  const flushBatch = async (batch: DecryptedMigrationItem[]): Promise<void> => {
    for (const item of batch) {
      if (req.signal?.aborted) {
        cancelled = true;
        break;
      }

      const { summary, entryPath, normalizedEntry, sourceEntryHash, isBinary, sourceBytes, sourceBinaryHash } =
        item;
      let targetBytes: Buffer | null = null;

      try {
        emitProgress({
          total: totalEntries,
          completed: migratedEntries,
          currentPath: entryPath,
          failed: errors.length,
          binaryEntries,
          status: 'migrating',
          phase: 'Re-encrypting entry to Age PQ (0 YubiKey taps)…',
          phaseKind: 'encrypting',
        });
        await req.target.put(normalizedEntry, ctx);

        let targetBinaryHash: string | null = null;
        if (isBinary && sourceBytes) {
          binaryEntries += 1;
          emitProgress({
            total: totalEntries,
            completed: migratedEntries,
            currentPath: entryPath,
            failed: errors.length,
            binaryEntries,
            status: 'migrating',
            phase: 'Encrypting binary attachment to Age PQ…',
            phaseKind: 'encrypting',
          });
          // Copy buffer slice for stream ingestion while preserving sourceBytes for zeroization.
          const uploadCopy = Buffer.from(sourceBytes);
          try {
            const uploadStream = Readable.from([uploadCopy]);
            await req.target.writeBinaryStream(entryPath, uploadStream, ctx);
          } finally {
            zeroize(uploadCopy);
          }

          emitProgress({
            total: totalEntries,
            completed: migratedEntries,
            currentPath: entryPath,
            failed: errors.length,
            binaryEntries,
            status: 'verifying',
            phase: 'Verifying binary SHA-256 parity…',
            phaseKind: 'verifying',
          });
          const targetStream = await req.target.readBinaryStream(entryPath, ctx);
          targetBytes = await readStreamIntoBuffer(targetStream, maxBinaryBytes, req.signal);
          targetBinaryHash = computeBinaryParityHash(targetBytes);
        }

        emitProgress({
          total: totalEntries,
          completed: migratedEntries,
          currentPath: entryPath,
          failed: errors.length,
          binaryEntries,
          status: 'verifying',
          phase: 'Verifying entry SHA-256 parity…',
          phaseKind: 'verifying',
        });

        const targetEntry = await req.target.get(entryPath, ctx);
        const targetEntryHash = computeEntryParityHash(targetEntry);

        const combinedSourceHash = sourceBinaryHash
          ? createHash('sha256').update(`${sourceEntryHash}:${sourceBinaryHash}`, 'utf8').digest('hex')
          : sourceEntryHash;
        const combinedTargetHash = targetBinaryHash
          ? createHash('sha256').update(`${targetEntryHash}:${targetBinaryHash}`, 'utf8').digest('hex')
          : targetEntryHash;

        sourceDigests.push({ path: entryPath, hash: combinedSourceHash });
        targetDigests.push({ path: entryPath, hash: combinedTargetHash });

        if (sourceEntryHash !== targetEntryHash) {
          mismatches.push({
            id: summary.id,
            path: entryPath,
            sourceHash: sourceEntryHash,
            targetHash: targetEntryHash,
            reason: 'Entry metadata/secret content digest mismatch after re-encryption.',
          });
        } else if (sourceBinaryHash && targetBinaryHash && sourceBinaryHash !== targetBinaryHash) {
          mismatches.push({
            id: summary.id,
            path: entryPath,
            sourceHash: sourceBinaryHash,
            targetHash: targetBinaryHash,
            reason: 'Binary stream SHA-256 digest mismatch after transfer.',
          });
        }

        migratedEntries += 1;
      } catch (err) {
        if (req.signal?.aborted) {
          cancelled = true;
          break;
        }
        errors.push({
          id: summary.id,
          path: entryPath,
          message: err instanceof Error ? err.message : String(err),
        });
      } finally {
        zeroize(sourceBytes);
        zeroize(targetBytes);
        item.sourceBytes = null;
      }
    }
  };

  let decryptedBatch: DecryptedMigrationItem[] = [];
  let bufferedBytes = 0;
  let decryptedSoFar = 0;

  try {
    for (let i = 0; i < summaries.length; i += 1) {
      if (req.signal?.aborted) {
        cancelled = true;
        break;
      }

      const summary = summaries[i];
      const logicalPath = summary.path || summary.id;

      const totalAttempts = 1 + maxTouchTimeoutRetries;
      let lastDecryptErr: unknown = null;
      let decryptedItem: DecryptedMigrationItem | null = null;

      for (let attempt = 1; attempt <= totalAttempts; attempt += 1) {
        if (req.signal?.aborted) {
          cancelled = true;
          break;
        }

        const phaseLabel =
          attempt > 1
            ? `YubiKey touch timed out — tap your YubiKey to retry (attempt ${attempt}/${totalAttempts})…`
            : 'Decrypting from GPG (fast batch)…';

        // Phase 1: Tight sequential GPG decrypt burst into RAM
        emitProgress({
          total: totalEntries,
          completed: decryptedSoFar,
          currentPath: logicalPath,
          failed: errors.length,
          binaryEntries,
          status: 'migrating',
          phase: phaseLabel,
          phaseKind: 'decrypting',
          waitingForTouch: attempt > 1,
          touchWaitSeconds: 0,
          ...(totalAttempts > 1 ? { retryAttempt: attempt, maxRetryAttempts: totalAttempts } : {}),
        });

        try {
          let normalizedEntry: VaultEntry;
          let isBinary = summary.type === 'binary';

          // Avoid double-decrypting known gopass binary files (gopass show triggers a wasted decrypt before cat).
          if (req.source.kind === 'gopass' && summary.type === 'binary') {
            normalizedEntry = synthesizeGopassBinaryEntry(summary, req.target.id);
          } else {
            const sourceEntry = await runWithTouchMonitor(
              logicalPath,
              decryptedSoFar,
              phaseLabel,
              attempt,
              totalAttempts,
              () => req.source.get(summary.id, ctx)
            );
            const entryPath = sourceEntry.path || logicalPath;
            normalizedEntry = {
              ...sourceEntry,
              path: entryPath,
              vaultId: req.target.id,
            };
            isBinary = sourceEntry.type === 'binary' || Boolean(sourceEntry.attachmentRef);
          }

          const entryPath = normalizedEntry.path || logicalPath;
          const sourceEntryHash = computeEntryParityHash(normalizedEntry);
          let sourceBytes: Buffer | null = null;
          let sourceBinaryHash: string | null = null;

          if (isBinary) {
            const binPhaseLabel =
              attempt > 1
                ? `YubiKey touch timed out — tap your YubiKey to retry binary (attempt ${attempt}/${totalAttempts})…`
                : 'Reading binary attachment from GPG (fast batch)…';
            emitProgress({
              total: totalEntries,
              completed: decryptedSoFar,
              currentPath: entryPath,
              failed: errors.length,
              binaryEntries,
              status: 'migrating',
              phase: binPhaseLabel,
              phaseKind: 'decrypting',
              waitingForTouch: attempt > 1,
              touchWaitSeconds: 0,
              ...(totalAttempts > 1 ? { retryAttempt: attempt, maxRetryAttempts: totalAttempts } : {}),
            });
            sourceBytes = await runWithTouchMonitor(
              entryPath,
              decryptedSoFar,
              binPhaseLabel,
              attempt,
              totalAttempts,
              async () => {
                const sourceStream = await req.source.readBinaryStream(summary.id, ctx);
                return readStreamIntoBuffer(sourceStream, maxBinaryBytes, req.signal);
              }
            );
            sourceBinaryHash = computeBinaryParityHash(sourceBytes);
          }

          decryptedItem = {
            summary,
            entryPath,
            normalizedEntry,
            sourceEntryHash,
            isBinary,
            sourceBytes,
            sourceBinaryHash,
          };
          lastDecryptErr = null;
          break;
        } catch (err) {
          if (req.signal?.aborted) {
            cancelled = true;
            lastDecryptErr = null;
            break;
          }
          lastDecryptErr = err;
          if (attempt < totalAttempts && isTouchTimeoutError(err)) {
            emitProgress({
              total: totalEntries,
              completed: decryptedSoFar,
              currentPath: logicalPath,
              failed: errors.length,
              binaryEntries,
              status: 'migrating',
              phase: 'YubiKey touch timed out — tap your YubiKey to retry…',
              phaseKind: 'decrypting',
              waitingForTouch: true,
              touchWaitSeconds: 0,
              retryAttempt: attempt + 1,
              maxRetryAttempts: totalAttempts,
            });
            continue;
          }
          break;
        }
      }

      if (cancelled) break;

      if (decryptedItem) {
        const itemSize =
          (decryptedItem.sourceBytes ? decryptedItem.sourceBytes.byteLength : 0) +
          Buffer.byteLength(decryptedItem.normalizedEntry.secret || '', 'utf8') +
          Buffer.byteLength(decryptedItem.normalizedEntry.body || '', 'utf8');
        decryptedBatch.push(decryptedItem);
        bufferedBytes += itemSize;
        decryptedSoFar += 1;

        if (bufferedBytes >= batchMaxBytes) {
          const toFlush = decryptedBatch;
          decryptedBatch = [];
          bufferedBytes = 0;
          await flushBatch(toFlush);
          if (cancelled) break;
        }
      } else if (lastDecryptErr !== null) {
        errors.push({
          id: summary.id,
          path: logicalPath,
          message: lastDecryptErr instanceof Error ? lastDecryptErr.message : String(lastDecryptErr),
        });
      }
    }

    // Phase 2: Flush any remaining decrypted entries (re-encrypt to Age PQ + verify parity)
    if (!cancelled && decryptedBatch.length > 0) {
      const toFlush = decryptedBatch;
      decryptedBatch = [];
      bufferedBytes = 0;
      await flushBatch(toFlush);
    }
  } finally {
    // Always zeroize any remaining RAM buffers on cancellation or unexpected failure.
    for (const item of decryptedBatch) {
      zeroize(item.sourceBytes);
      item.sourceBytes = null;
    }
    decryptedBatch.length = 0;
  }

  const sourceDigest = computeAggregateDigest(sourceDigests);
  const targetDigest = computeAggregateDigest(targetDigests);
  const verifiedParity =
    !cancelled &&
    errors.length === 0 &&
    mismatches.length === 0 &&
    migratedEntries === totalEntries;

  emitProgress({
    total: totalEntries,
    completed: migratedEntries,
    currentPath: '',
    failed: errors.length,
    binaryEntries,
    status: cancelled ? 'cancelled' : verifiedParity ? 'completed' : 'failed',
    waitingForTouch: false,
    touchWaitSeconds: 0,
  });

  return {
    ok: verifiedParity,
    totalEntries,
    migratedEntries,
    binaryEntries,
    verifiedParity,
    mismatches,
    cancelled,
    sourceDigest,
    targetDigest,
    errors,
    sourceEntryDigests: sourceDigests,
    targetEntryDigests: targetDigests,
  };
}
