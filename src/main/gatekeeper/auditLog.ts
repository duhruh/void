import { createHash, randomUUID } from 'crypto';
import * as fsPromises from 'fs/promises';
import * as path from 'path';

export type AuditEventType =
  | 'vault_read'
  | 'vault_write'
  | 'clipboard_copy'
  | 'gatekeeper_prompt'
  | 'broker_request'
  | 'broker_lease'
  | 'policy_deny'
  | 'void_drop_create'
  | 'void_drop_consume'
  | 'void_drop_expire'
  | 'firewall_intercept';

export type AuditDecision =
  | 'approved'
  | 'approved_once'
  | 'denied'
  | 'timeout'
  | 'error'
  | 'redacted'
  | 'swapped'
  | 'allowed_once'
  | 'allowlisted';

export interface AuditCallerInfo {
  id: string;
  pid?: number;
  executablePath?: string;
  verified?: boolean;
}

export interface AuditLogEntry {
  timestamp: string;
  eventId: string;
  prevHash: string;
  entryHash: string;
  eventType: AuditEventType;
  caller: AuditCallerInfo;
  targetHandle: string;
  decision: AuditDecision;
  touchVerified: boolean;
  metadata?: Record<string, string | number | boolean>;
}

export interface AuditLogInput {
  eventType: AuditEventType;
  caller: AuditCallerInfo;
  targetHandle: string;
  decision: AuditDecision;
  touchVerified: boolean;
  metadata?: Record<string, unknown>;
  timestamp?: string;
  eventId?: string;
}

export interface AuditQueryFilter {
  caller?: string;
  targetHandle?: string;
  eventType?: AuditEventType;
  decision?: AuditDecision;
  fromTimestamp?: string;
  toTimestamp?: string;
  touchVerified?: boolean;
  limit?: number;
  offset?: number;
  newestFirst?: boolean;
}

export interface AuditChainVerificationResult {
  valid: boolean;
  totalEntries: number;
  firstInvalidLine?: number;
  reason?: string;
  lastHash: string;
  anchoredFrom?: string;
}

export interface AuditRotationResult {
  archivePath: string;
  archiveFileName: string;
  archivedEntries: number;
  checkpointHash: string;
  rotatedAt: string;
}

export interface AuditExportResult {
  jsonl: string;
  verification: AuditChainVerificationResult;
  entryCount: number;
  exportedAt: string;
}

export interface AuditStats {
  totalEntries: number;
  fileSizeBytes: number;
  lastEventTimestamp: string | null;
  chainValid: boolean;
  firstInvalidLine?: number;
  lastHash: string;
  filePath: string;
}

export interface AuditLogOptions {
  filePath?: string;
}

export const GENESIS_HASH = '0'.repeat(64);
export const DEFAULT_AUDIT_LOG_FILENAME = 'audit-log.jsonl';

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/g;
const AGE_SECRET_KEY_RE = /AGE-SECRET-KEY-[A-Z0-9]+/gi;
const URL_WITH_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const MAX_TARGET_HANDLE_LENGTH = 512;
const MAX_STRING_VALUE_LENGTH = 256;
const MAX_METADATA_VALUE_LENGTH = 512;
const MAX_SANITIZE_DEPTH = 6;

export const VALID_AUDIT_EVENT_TYPES: ReadonlySet<AuditEventType> = new Set<AuditEventType>([
  'vault_read',
  'vault_write',
  'clipboard_copy',
  'gatekeeper_prompt',
  'broker_request',
  'broker_lease',
  'policy_deny',
  'void_drop_create',
  'void_drop_consume',
  'void_drop_expire',
  'firewall_intercept',
]);

const VALID_EVENT_TYPES: ReadonlySet<string> = VALID_AUDIT_EVENT_TYPES;

const VALID_DECISIONS = new Set<string>([
  'approved',
  'approved_once',
  'denied',
  'timeout',
  'error',
  'redacted',
  'swapped',
  'allowed_once',
  'allowlisted',
]);

const FORBIDDEN_KEY_NORMALIZED = new Set<string>([
  'password',
  'secret',
  'pin',
  'passphrase',
  'token',
  'rawbody',
  'body',
  'aeskey',
  'aeskeyhex',
  'privatekey',
  'identity',
  'authorization',
  'cookie',
  'apikey',
  'totp',
  'otp',
  'text',
  'url',
  'preparedgpgpayload',
  'signature',
]);

function normalizeKeyForRedaction(key: string): string {
  return key.toLowerCase().replace(/[-_\s]/g, '');
}

export function isForbiddenAuditKey(key: string): boolean {
  return FORBIDDEN_KEY_NORMALIZED.has(normalizeKeyForRedaction(key));
}

function sanitizePlainString(raw: string, maxLength: number): string {
  const withoutCtrl = raw.replace(CONTROL_CHAR_RE, '').trim();
  const redacted = withoutCtrl.replace(AGE_SECRET_KEY_RE, '[REDACTED]');
  return redacted.length > maxLength ? redacted.slice(0, maxLength) : redacted;
}

/**
 * Sanitizes a target handle for audit logging:
 * - removes control characters / newlines
 * - strips URL credentials (user:pass@), query strings (?...), and fragments (#...)
 * - redacts any embedded AGE-SECRET-KEY material
 * - caps length
 */
export function sanitizeTargetHandle(raw: unknown): string {
  if (typeof raw !== 'string') {
    return 'unknown';
  }
  let value = raw.replace(CONTROL_CHAR_RE, '').trim();
  if (!value) {
    return 'unknown';
  }

  if (URL_WITH_SCHEME_RE.test(value)) {
    const schemeEnd = value.indexOf('://') + 3;
    const scheme = value.slice(0, schemeEnd);
    let remainder = value.slice(schemeEnd);

    // Strip query and fragment first so '@' inside them cannot confuse authority stripping.
    const queryIdx = remainder.indexOf('?');
    if (queryIdx !== -1) {
      remainder = remainder.slice(0, queryIdx);
    }
    const hashIdx = remainder.indexOf('#');
    if (hashIdx !== -1) {
      remainder = remainder.slice(0, hashIdx);
    }

    // Strip userinfo/credentials in the authority segment (before first '/').
    const pathStart = remainder.indexOf('/');
    const authority = pathStart === -1 ? remainder : remainder.slice(0, pathStart);
    const restPath = pathStart === -1 ? '' : remainder.slice(pathStart);
    const atIdx = authority.lastIndexOf('@');
    const cleanAuthority = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;

    value = `${scheme}${cleanAuthority}${restPath}`;
  } else {
    const queryIdx = value.indexOf('?');
    if (queryIdx !== -1) {
      value = value.slice(0, queryIdx);
    }
    const hashIdx = value.indexOf('#');
    if (hashIdx !== -1) {
      value = value.slice(0, hashIdx);
    }
  }

  value = value.replace(AGE_SECRET_KEY_RE, '[REDACTED]').trim();
  if (!value) {
    return 'unknown';
  }
  return value.length > MAX_TARGET_HANDLE_LENGTH
    ? value.slice(0, MAX_TARGET_HANDLE_LENGTH)
    : value;
}

/**
 * Recursively strips forbidden keys from plain objects (used for caller and metadata).
 */
function stripForbiddenKeysDeep(value: unknown, depth = 0): unknown {
  if (depth > MAX_SANITIZE_DEPTH) {
    return undefined;
  }
  if (value === null || value === undefined) {
    return undefined;
  }
  if (typeof value === 'string') {
    return sanitizePlainString(value, MAX_METADATA_VALUE_LENGTH);
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : undefined;
  }
  if (typeof value === 'boolean') {
    return value;
  }
  if (Array.isArray(value)) {
    return value
      .map((item) => stripForbiddenKeysDeep(item, depth + 1))
      .filter((item) => item !== undefined);
  }
  if (typeof value === 'object') {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isForbiddenAuditKey(k)) {
        continue;
      }
      const next = stripForbiddenKeysDeep(v, depth + 1);
      if (next !== undefined) {
        cleaned[k] = next;
      }
    }
    return cleaned;
  }
  return undefined;
}

export function sanitizeCallerInfo(raw: unknown): AuditCallerInfo {
  const stripped = stripForbiddenKeysDeep(raw) as Record<string, unknown> | undefined;
  const idRaw = stripped && typeof stripped.id === 'string' ? stripped.id : '';
  const id = sanitizePlainString(idRaw, MAX_STRING_VALUE_LENGTH) || 'unknown';
  const caller: AuditCallerInfo = { id };

  if (stripped && typeof stripped.pid === 'number' && Number.isInteger(stripped.pid) && stripped.pid >= 0) {
    caller.pid = stripped.pid;
  }
  if (stripped && typeof stripped.executablePath === 'string' && stripped.executablePath.length > 0) {
    caller.executablePath = sanitizePlainString(stripped.executablePath, MAX_STRING_VALUE_LENGTH);
  }
  if (stripped && typeof stripped.verified === 'boolean') {
    caller.verified = stripped.verified;
  }

  return caller;
}

export function sanitizeAuditMetadata(
  raw: Record<string, unknown> | undefined
): Record<string, string | number | boolean> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const result: Record<string, string | number | boolean> = {};
  const stripped = stripForbiddenKeysDeep(raw);
  if (!stripped || typeof stripped !== 'object' || Array.isArray(stripped)) {
    return undefined;
  }

  for (const [rawKey, value] of Object.entries(stripped as Record<string, unknown>)) {
    if (isForbiddenAuditKey(rawKey)) {
      continue;
    }
    const key = sanitizePlainString(rawKey, 64);
    if (!key || isForbiddenAuditKey(key)) {
      continue;
    }
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      result[key] = value;
    }
    // Nested objects/arrays are recursively scanned above for forbidden keys, then excluded
    // from the flat primitive metadata schema.
  }

  return Object.keys(result).length > 0 ? result : undefined;
}

/**
 * Produces deterministic canonical JSON with recursively sorted keys.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((key) => record[key] !== undefined)
    .sort();
  const pairs = keys.map((key) => `${JSON.stringify(key)}:${canonicalizeJson(record[key])}`);
  return `{${pairs.join(',')}}`;
}

export function computeEntryHash(entryWithoutHash: Omit<AuditLogEntry, 'entryHash'>): string {
  const canonical = canonicalizeJson(entryWithoutHash);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function isValidEntryShape(value: unknown): value is AuditLogEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  if (typeof record.timestamp !== 'string' || record.timestamp.length === 0) return false;
  if (typeof record.eventId !== 'string' || record.eventId.length === 0) return false;
  if (typeof record.prevHash !== 'string' || !SHA256_HEX_RE.test(record.prevHash)) return false;
  if (typeof record.entryHash !== 'string' || !SHA256_HEX_RE.test(record.entryHash)) return false;
  if (typeof record.eventType !== 'string' || !VALID_EVENT_TYPES.has(record.eventType)) return false;
  if (!record.caller || typeof record.caller !== 'object' || Array.isArray(record.caller)) return false;
  if (typeof (record.caller as Record<string, unknown>).id !== 'string') return false;
  if (typeof record.targetHandle !== 'string') return false;
  if (typeof record.decision !== 'string' || !VALID_DECISIONS.has(record.decision)) return false;
  if (typeof record.touchVerified !== 'boolean') return false;
  if (record.metadata !== undefined) {
    if (!record.metadata || typeof record.metadata !== 'object' || Array.isArray(record.metadata)) {
      return false;
    }
    for (const v of Object.values(record.metadata as Record<string, unknown>)) {
      if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') {
        return false;
      }
    }
  }
  return true;
}

function isRotationCheckpoint(entry: AuditLogEntry): boolean {
  return entry.metadata?.rotated === true;
}

function parseTimestampBoundary(raw: string | undefined, endOfDay: boolean): number | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    const suffix = endOfDay ? 'T23:59:59.999Z' : 'T00:00:00.000Z';
    const ms = Date.parse(`${trimmed}${suffix}`);
    return Number.isNaN(ms) ? null : ms;
  }
  const ms = Date.parse(trimmed);
  return Number.isNaN(ms) ? null : ms;
}

function formatArchiveTimestamp(iso: string): string {
  return iso.replace(/[:.]/g, '-');
}

export async function verifyAuditChain(filePath: string): Promise<AuditChainVerificationResult> {
  let raw: string;
  try {
    raw = await fsPromises.readFile(filePath, 'utf8');
  } catch (err: any) {
    if (err?.code === 'ENOENT') {
      return { valid: true, totalEntries: 0, lastHash: GENESIS_HASH };
    }
    throw err;
  }

  const lines = raw.split(/\r?\n/);
  let totalEntries = 0;
  let expectedPrevHash: string | null = null;
  let lastHash = GENESIS_HASH;
  let anchoredFrom: string | undefined;

  for (let i = 0; i < lines.length; i++) {
    const lineNumber = i + 1;
    const line = lines[i].trim();
    if (!line) {
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return {
        valid: false,
        totalEntries,
        firstInvalidLine: lineNumber,
        reason: 'Malformed JSON entry',
        lastHash,
      };
    }

    if (!isValidEntryShape(parsed)) {
      return {
        valid: false,
        totalEntries,
        firstInvalidLine: lineNumber,
        reason: 'Invalid audit log entry schema',
        lastHash,
      };
    }

    if (totalEntries === 0) {
      if (parsed.prevHash !== GENESIS_HASH) {
        if (isRotationCheckpoint(parsed)) {
          anchoredFrom = parsed.prevHash;
        } else {
          return {
            valid: false,
            totalEntries,
            firstInvalidLine: lineNumber,
            reason: 'Broken genesis link: first entry prevHash is not genesis hash or rotation checkpoint',
            lastHash,
          };
        }
      }
    } else if (parsed.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries,
        firstInvalidLine: lineNumber,
        reason: 'Hash chain broken: prevHash does not match previous entryHash',
        lastHash,
      };
    }

    const { entryHash, ...entryWithoutHash } = parsed;
    const recomputedHash = computeEntryHash(entryWithoutHash);
    if (entryHash !== recomputedHash) {
      return {
        valid: false,
        totalEntries,
        firstInvalidLine: lineNumber,
        reason: 'Entry hash mismatch: record contents were modified',
        lastHash,
      };
    }

    expectedPrevHash = entryHash;
    lastHash = entryHash;
    totalEntries += 1;
  }

  return {
    valid: true,
    totalEntries,
    lastHash,
    ...(anchoredFrom ? { anchoredFrom } : {}),
  };
}

function getDefaultAuditLogFilePath(): string {
  // Resolve Electron userData path dynamically so this module can also be imported in unit tests
  // without mocking Electron.
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const electron = require('electron');
    if (electron?.app && typeof electron.app.getPath === 'function') {
      const userData = electron.app.getPath('userData');
      if (userData) {
        return path.join(userData, DEFAULT_AUDIT_LOG_FILENAME);
      }
    }
  } catch {
    // Ignore when Electron runtime is unavailable
  }
  return path.join(process.cwd(), DEFAULT_AUDIT_LOG_FILENAME);
}

export class AuditLog {
  private readonly filePath: string;
  private writeQueue: Promise<void> = Promise.resolve();
  private cachedLastHash: string | null = null;

  constructor(options: AuditLogOptions = {}) {
    this.filePath = options.filePath ?? getDefaultAuditLogFilePath();
  }

  getFilePath(): string {
    return this.filePath;
  }

  async append(input: AuditLogInput): Promise<AuditLogEntry> {
    return this.enqueue(async () => {
      await this.ensureParentDirectory();
      const prevHash = await this.readCurrentLastHash();
      const entryWithoutHash: Omit<AuditLogEntry, 'entryHash'> = {
        timestamp:
          input.timestamp && typeof input.timestamp === 'string' && !Number.isNaN(Date.parse(input.timestamp))
            ? new Date(input.timestamp).toISOString()
            : new Date().toISOString(),
        eventId: input.eventId && typeof input.eventId === 'string' ? sanitizePlainString(input.eventId, 128) : randomUUID(),
        prevHash,
        eventType: input.eventType,
        caller: sanitizeCallerInfo(input.caller),
        targetHandle: sanitizeTargetHandle(input.targetHandle),
        decision: input.decision,
        touchVerified: Boolean(input.touchVerified),
      };

      const metadata = sanitizeAuditMetadata(input.metadata);
      if (metadata) {
        entryWithoutHash.metadata = metadata;
      }

      const entryHash = computeEntryHash(entryWithoutHash);
      const entry: AuditLogEntry = {
        ...entryWithoutHash,
        entryHash,
      };

      await this.appendLineSecure(`${JSON.stringify(entry)}\n`);
      this.cachedLastHash = entryHash;
      return entry;
    });
  }

  async query(filter: AuditQueryFilter = {}): Promise<AuditLogEntry[]> {
    await this.flush();
    const entries = await this.readValidEntries();
    const callerNeedle = filter.caller?.trim().toLowerCase();
    const targetNeedle = filter.targetHandle?.trim().toLowerCase();
    const fromMs = parseTimestampBoundary(filter.fromTimestamp, false);
    const toMs = parseTimestampBoundary(filter.toTimestamp, true);

    let filtered = entries.filter((entry) => {
      if (filter.eventType && entry.eventType !== filter.eventType) {
        return false;
      }
      if (filter.decision && entry.decision !== filter.decision) {
        return false;
      }
      if (filter.touchVerified !== undefined && entry.touchVerified !== filter.touchVerified) {
        return false;
      }
      if (callerNeedle) {
        const idMatch = entry.caller.id.toLowerCase().includes(callerNeedle);
        const execMatch = entry.caller.executablePath?.toLowerCase().includes(callerNeedle) ?? false;
        if (!idMatch && !execMatch) {
          return false;
        }
      }
      if (targetNeedle && !entry.targetHandle.toLowerCase().includes(targetNeedle)) {
        return false;
      }
      if (fromMs !== null || toMs !== null) {
        const tsMs = Date.parse(entry.timestamp);
        if (Number.isNaN(tsMs)) {
          return false;
        }
        if (fromMs !== null && tsMs < fromMs) {
          return false;
        }
        if (toMs !== null && tsMs > toMs) {
          return false;
        }
      }
      return true;
    });

    if (filter.newestFirst) {
      filtered = filtered.slice().reverse();
    }

    const offset = typeof filter.offset === 'number' && filter.offset > 0 ? Math.floor(filter.offset) : 0;
    const limit = typeof filter.limit === 'number' && filter.limit >= 0 ? Math.floor(filter.limit) : undefined;

    return limit !== undefined ? filtered.slice(offset, offset + limit) : filtered.slice(offset);
  }

  async verify(): Promise<AuditChainVerificationResult> {
    await this.flush();
    return verifyAuditChain(this.filePath);
  }

  async rotate(): Promise<AuditRotationResult> {
    return this.enqueue(async () => {
      await this.ensureParentDirectory();
      const rotatedAt = new Date().toISOString();
      const dir = path.dirname(this.filePath);
      const ext = path.extname(this.filePath) || '.jsonl';
      const base = path.basename(this.filePath, ext);
      let archiveFileName = `${base}.${formatArchiveTimestamp(rotatedAt)}${ext}`;
      let archivePath = path.join(dir, archiveFileName);

      // Avoid archive filename collision if two rotations occur within the same millisecond.
      let suffix = 1;
      while (await this.fileExists(archivePath)) {
        archiveFileName = `${base}.${formatArchiveTimestamp(rotatedAt)}-${suffix}${ext}`;
        archivePath = path.join(dir, archiveFileName);
        suffix += 1;
      }

      const preRotation = await verifyAuditChain(this.filePath);
      const prevHash = preRotation.lastHash;
      const archivedEntries = preRotation.totalEntries;

      if (await this.fileExists(this.filePath)) {
        await fsPromises.rename(this.filePath, archivePath);
        await this.ensureFilePermissions(archivePath);
      } else {
        await fsPromises.writeFile(archivePath, '', { encoding: 'utf8', mode: 0o600 });
        await this.ensureFilePermissions(archivePath);
      }

      const checkpointWithoutHash: Omit<AuditLogEntry, 'entryHash'> = {
        timestamp: rotatedAt,
        eventId: randomUUID(),
        prevHash,
        eventType: 'vault_write',
        caller: { id: 'void-audit', verified: true },
        targetHandle: 'void://audit/log',
        decision: 'approved',
        touchVerified: false,
        metadata: {
          rotated: true,
          action: 'rotate',
          archiveFileName,
          archivedEntries,
        },
      };
      const checkpointHash = computeEntryHash(checkpointWithoutHash);
      const checkpointEntry: AuditLogEntry = {
        ...checkpointWithoutHash,
        entryHash: checkpointHash,
      };

      await this.writeNewFileSecure(`${JSON.stringify(checkpointEntry)}\n`);
      this.cachedLastHash = checkpointHash;

      return {
        archivePath,
        archiveFileName,
        archivedEntries,
        checkpointHash,
        rotatedAt,
      };
    });
  }

  async exportJsonl(): Promise<AuditExportResult> {
    await this.flush();
    const exportedAt = new Date().toISOString();
    let jsonl = '';
    try {
      jsonl = await fsPromises.readFile(this.filePath, 'utf8');
    } catch (err: any) {
      if (err?.code !== 'ENOENT') {
        throw err;
      }
    }
    const verification = await verifyAuditChain(this.filePath);
    return {
      jsonl,
      verification,
      entryCount: verification.totalEntries,
      exportedAt,
    };
  }

  async getStats(): Promise<AuditStats> {
    await this.flush();
    let fileSizeBytes = 0;
    try {
      const stat = await fsPromises.stat(this.filePath);
      fileSizeBytes = stat.size;
    } catch (err: any) {
      if (err?.code !== 'ENOENT') {
        throw err;
      }
    }

    const verification = await verifyAuditChain(this.filePath);
    const entries = await this.readValidEntries();
    const lastEventTimestamp = entries.length > 0 ? entries[entries.length - 1].timestamp : null;

    return {
      totalEntries: verification.totalEntries,
      fileSizeBytes,
      lastEventTimestamp,
      chainValid: verification.valid,
      ...(verification.firstInvalidLine !== undefined
        ? { firstInvalidLine: verification.firstInvalidLine }
        : {}),
      lastHash: verification.lastHash,
      filePath: this.filePath,
    };
  }

  flush(): Promise<void> {
    return this.writeQueue;
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.writeQueue.then(task, task);
    this.writeQueue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private async ensureParentDirectory(): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fsPromises.mkdir(dir, { recursive: true, mode: 0o700 });
  }

  private async ensureFilePermissions(targetPath: string): Promise<void> {
    try {
      await fsPromises.chmod(targetPath, 0o600);
    } catch {
      // Best-effort on filesystems/platforms that ignore POSIX modes
    }
  }

  private async fileExists(targetPath: string): Promise<boolean> {
    try {
      await fsPromises.access(targetPath);
      return true;
    } catch {
      return false;
    }
  }

  private async appendLineSecure(line: string): Promise<void> {
    const existed = await this.fileExists(this.filePath);
    const handle = await fsPromises.open(this.filePath, 'a', 0o600);
    try {
      await handle.writeFile(line, 'utf8');
    } finally {
      await handle.close();
    }
    if (!existed) {
      await this.ensureFilePermissions(this.filePath);
    }
  }

  private async writeNewFileSecure(content: string): Promise<void> {
    await fsPromises.writeFile(this.filePath, content, { encoding: 'utf8', mode: 0o600 });
    await this.ensureFilePermissions(this.filePath);
  }

  private async readCurrentLastHash(): Promise<string> {
    if (this.cachedLastHash !== null) {
      return this.cachedLastHash;
    }
    let raw: string;
    try {
      raw = await fsPromises.readFile(this.filePath, 'utf8');
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        this.cachedLastHash = GENESIS_HASH;
        return GENESIS_HASH;
      }
      throw err;
    }

    const lines = raw.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i--) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed.entryHash === 'string' && SHA256_HEX_RE.test(parsed.entryHash)) {
          this.cachedLastHash = parsed.entryHash;
          return parsed.entryHash;
        }
      } catch {
        // Continue scanning backward for the last parseable entry hash
      }
    }

    this.cachedLastHash = GENESIS_HASH;
    return GENESIS_HASH;
  }

  private async readValidEntries(): Promise<AuditLogEntry[]> {
    let raw: string;
    try {
      raw = await fsPromises.readFile(this.filePath, 'utf8');
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        return [];
      }
      throw err;
    }

    const entries: AuditLogEntry[] = [];
    for (const rawLine of raw.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      try {
        const parsed = JSON.parse(line);
        if (isValidEntryShape(parsed)) {
          entries.push(parsed);
        }
      } catch {
        // Skip malformed lines when querying so the UI remains inspectable; verify() strictly reports them.
      }
    }
    return entries;
  }
}
