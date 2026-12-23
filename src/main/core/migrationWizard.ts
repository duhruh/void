import { createHash } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';
import { Readable } from 'stream';
import type {
  AccessContext,
  BrokerPolicy,
  MigrationEntryError,
  MigrationMismatch,
  MigrationPreflightCheck,
  MigrationPreflightSummary,
  MigrationProgress,
  MigrationResult,
  RecipientInfo,
  VaultBackend,
  VaultEntry,
  VcsKind,
} from './types';

export const DEFAULT_MIGRATION_MAX_BINARY_BYTES = 50 * 1024 * 1024; // 50 MiB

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

export interface MigrationPreflightRequest {
  source: VaultBackend;
  sourcePath?: string;
  targetPath: string;
  targetKind?: 'void-native' | 'age-git';
  preferredVcs?: VcsKind;
  recipients: RecipientInfo[];
  hasBackupRecipientConfirmed?: boolean;
  inPlaceRequested?: boolean;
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
  return (
    recipient.isPostQuantum === true ||
    recipient.kind === 'age-pq' ||
    recipient.id.trim().toLowerCase().startsWith('age1pq1')
  );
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
  try {
    const summaries = await req.source.list();
    sourceEntryCount = summaries.length;
    sourceBinaryCount = summaries.filter((s) => s.type === 'binary').length;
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
  if (hasPqRecipient) {
    checks.push({
      id: 'pq-readiness',
      severity: 'pass',
      message: 'Hybrid post-quantum recipient (age1pq1...) detected for HNDL protection.',
    });
  } else if (recipientCount > 0) {
    const msg =
      'No hybrid post-quantum (age1pq1...) recipient configured. Classical X25519 age keys do not defend against Harvest-Now-Decrypt-Later.';
    checks.push({ id: 'pq-readiness', severity: 'warn', message: msg });
    warnings.push(msg);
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
    checks,
    warnings,
    blockers,
  };
}

/**
 * Re-encrypts every entry and binary attachment from `source` to `target` strictly in RAM.
 * - Zero plaintext temp files are written to disk.
 * - Binary buffers are zeroized immediately after transfer and parity verification.
 * - Verifies deterministic SHA-256 parity per entry and aggregate digest.
 * - Leaves `source` completely untouched on success, failure, or cancellation.
 */
export async function runVaultMigration(req: MigrationRequest): Promise<MigrationResult> {
  const ctx: AccessContext = {
    ...(req.ctx ?? {}),
    ...(req.signal ? { signal: req.signal } : {}),
  };
  const maxBinaryBytes = req.maxBinaryBytes ?? DEFAULT_MIGRATION_MAX_BINARY_BYTES;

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

  let summaries;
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

  totalEntries = summaries.length;
  emitProgress({
    total: totalEntries,
    completed: 0,
    currentPath: '',
    failed: 0,
    binaryEntries: 0,
    status: 'migrating',
  });

  for (const summary of summaries) {
    if (req.signal?.aborted) {
      cancelled = true;
      break;
    }

    const logicalPath = summary.path || summary.id;
    emitProgress({
      total: totalEntries,
      completed: migratedEntries,
      currentPath: logicalPath,
      failed: errors.length,
      binaryEntries,
      status: 'migrating',
    });

    try {
      const sourceEntry = await req.source.get(summary.id, ctx);
      const entryPath = sourceEntry.path || logicalPath;
      const normalizedEntry: VaultEntry = {
        ...sourceEntry,
        path: entryPath,
        vaultId: req.target.id,
      };

      const sourceEntryHash = computeEntryParityHash(normalizedEntry);
      let sourceBinaryHash: string | null = null;
      let targetBinaryHash: string | null = null;

      await req.target.put(normalizedEntry, ctx);

      const isBinary = sourceEntry.type === 'binary' || Boolean(sourceEntry.attachmentRef);
      if (isBinary) {
        binaryEntries += 1;
        let sourceBytes: Buffer | null = null;
        let targetBytes: Buffer | null = null;
        try {
          const sourceStream = await req.source.readBinaryStream(summary.id, ctx);
          sourceBytes = await readStreamIntoBuffer(sourceStream, maxBinaryBytes, req.signal);
          sourceBinaryHash = computeBinaryParityHash(sourceBytes);

          // Copy buffer slice for stream ingestion while preserving sourceBytes for zeroization.
          const uploadCopy = Buffer.from(sourceBytes);
          try {
            const uploadStream = Readable.from([uploadCopy]);
            await req.target.writeBinaryStream(entryPath, uploadStream, ctx);
          } finally {
            zeroize(uploadCopy);
          }

          const targetStream = await req.target.readBinaryStream(entryPath, ctx);
          targetBytes = await readStreamIntoBuffer(targetStream, maxBinaryBytes, req.signal);
          targetBinaryHash = computeBinaryParityHash(targetBytes);
        } finally {
          zeroize(sourceBytes);
          zeroize(targetBytes);
        }
      }

      emitProgress({
        total: totalEntries,
        completed: migratedEntries,
        currentPath: entryPath,
        failed: errors.length,
        binaryEntries,
        status: 'verifying',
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
        path: logicalPath,
        message: err instanceof Error ? err.message : String(err),
      });
    }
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
  };
}
