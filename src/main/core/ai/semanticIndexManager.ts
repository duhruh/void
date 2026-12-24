import { randomBytes } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';
import { CryptoProviderError } from '../errors';
import type { CryptoProvider, EntryType, IdentityRef, RecipientInfo } from '../types';
import { AI_REDACTED_PLACEHOLDER, detectTier0Markers, scrubForCloud } from './scrubber';
import type { SemanticIndexAdapter } from './types';

export const AI_INDEX_FILENAME = 'ai-index.age';
export const AI_INDEX_SCHEMA_VERSION = 1;

const ATOMIC_RENAME_MAX_RETRIES = 3;
const ATOMIC_RENAME_RETRY_DELAY_MS = 20;
const DEFAULT_REBUILD_BATCH_SIZE = 16;

const URL_METADATA_KEY_RE =
  /(?:^|[_-])(url|uri|host|hostname|endpoint|origin|domain|website|site|login_url|api_url)(?:$|[_-])/i;
const BARE_HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const INLINE_SECRET_ASSIGNMENT_RE =
  /\b(?:password|passwd|pwd|passphrase|secret|totp(?:_?seed|_?secret)?|private[_-]?key|api[_-]?key|aeskeyhex)\s*[:=]\s*("[^"]*"|'[^']*'|\S+)/gi;
const PEM_BLOCK_RE =
  /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----[\s\S]*?(?:-----END\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----|$)/gi;
const AGE_SECRET_KEY_RE = /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/gi;
const OTPAUTH_URI_RE = /\botpauth:\/\/(?:totp|hotp)\/[^\s"'<>]+/gi;
const VALID_ENTRY_TYPES = new Set<EntryType>(['login', 'note', 'binary', 'api_credential', 'key']);

export interface NonSecretIndexInput {
  path: string;
  type?: EntryType;
  tags?: readonly string[];
  metadata?: Readonly<Record<string, string>>;
  title?: string;
  /** Accepted solely to ensure callers passing VaultEntry never leak body or secrets. */
  body?: string;
  secret?: string;
  totpUri?: string;
}

export interface NonSecretIndexEntry extends NonSecretIndexInput {
  id: string;
}

export interface SemanticIndexProgressEvent {
  vaultId: string;
  completed: number;
  total: number;
  phase: 'indexing' | 'encrypting' | 'done';
}

export interface SemanticIndexStatus {
  loadedVaultIds: string[];
  entryCount: number;
  lastUpdated: number | null;
  encryptedFilePath: string | null;
}

export interface SemanticIndexSearchResult {
  entryId: string;
  score: number;
}

export interface SemanticIndexManagerOptions {
  getCryptoProvider: (vaultId: string) => CryptoProvider | Promise<CryptoProvider>;
  getIndexFilePath: (vaultId: string) => string | Promise<string>;
  getRecipients: (vaultId: string) => RecipientInfo[] | Promise<RecipientInfo[]>;
  getIdentities?: (vaultId: string) => IdentityRef[] | Promise<IdentityRef[]>;
  onProgress?: (event: SemanticIndexProgressEvent) => void;
  rebuildBatchSize?: number;
}

interface StoredVectorEntry {
  summary: string;
  vector: Float64Array;
}

interface VaultIndexState {
  entries: Map<string, StoredVectorEntry>;
  lastUpdated: number | null;
  encryptedFilePath: string | null;
}

interface SerializedIndexEntry {
  entryId: string;
  summary: string;
  vector: number[];
}

interface SerializedSemanticIndex {
  version: typeof AI_INDEX_SCHEMA_VERSION;
  vaultId: string;
  updatedAt: number;
  entries: SerializedIndexEntry[];
}

function isEnoent(err: unknown): boolean {
  return Boolean(
    err &&
      typeof err === 'object' &&
      'code' in err &&
      (err as NodeJS.ErrnoException).code === 'ENOENT'
  );
}

function isRetryableRenameError(err: unknown): boolean {
  if (!err || typeof err !== 'object' || !('code' in err)) {
    return false;
  }
  const code = (err as NodeJS.ErrnoException).code;
  return code === 'EPERM' || code === 'EBUSY' || code === 'EACCES';
}

function isValidVector(value: unknown): value is number[] {
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every((item) => typeof item === 'number' && Number.isFinite(item))
  );
}

function stripRedactedPlaceholders(text: string): string {
  return text.split(AI_REDACTED_PLACEHOLDER).join(' ').replace(/\s+/g, ' ').trim();
}

/**
 * Deterministically strips Tier-0 cryptographic material, inline secret assignments,
 * API key prefixes, JWTs, high-entropy tokens, and known secret values from a string.
 */
function sanitizeNonSecretText(
  raw: string,
  knownSecrets: readonly string[] = []
): string {
  if (typeof raw !== 'string' || raw.length === 0) {
    return '';
  }

  let current = raw
    .replace(PEM_BLOCK_RE, ' ')
    .replace(AGE_SECRET_KEY_RE, ' ')
    .replace(OTPAUTH_URI_RE, ' ')
    .replace(INLINE_SECRET_ASSIGNMENT_RE, ' ');

  const scrubbed = scrubForCloud(current, knownSecrets);
  const cleaned = stripRedactedPlaceholders(scrubbed.text);
  // Hard fail-safe: reject entirely if any Tier-0 marker somehow survives scrubbing.
  if (detectTier0Markers(cleaned).length > 0) {
    return '';
  }
  return cleaned;
}

function extractSafeHostname(key: string, rawValue: string): string | null {
  if (typeof rawValue !== 'string') {
    return null;
  }
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return null;
  }
  // Explicitly reject otpauth:// URIs and non-http(s) schemes.
  if (/^otpauth:\/\//i.test(trimmed)) {
    return null;
  }

  const looksLikeHttpUrl = /^https?:\/\//i.test(trimmed);
  const keySuggestsUrl = URL_METADATA_KEY_RE.test(key);

  if (looksLikeHttpUrl) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return null;
      }
      const hostname = parsed.hostname.trim().toLowerCase();
      if (!hostname) {
        return null;
      }
      if (detectTier0Markers(hostname).length > 0) {
        return null;
      }
      const safe = sanitizeNonSecretText(hostname);
      return safe || null;
    } catch {
      return null;
    }
  }

  // Only allow bare hostnames on explicitly URL/host-like keys so secret values are never mistaken for hosts.
  if (keySuggestsUrl && BARE_HOSTNAME_RE.test(trimmed)) {
    return trimmed.toLowerCase();
  }

  return null;
}

/**
 * Builds embedding input text STRICTLY from non-secret metadata:
 * - vault path
 * - entry type (safe enum)
 * - non-secret note title
 * - tags
 * - URL hostnames only (stripping userinfo, port, path, query, fragment)
 * - metadata key names (never metadata values except sanitized URL hostnames)
 *
 * Strictly excludes passwords, private keys, TOTP seeds, otpauth:// URIs,
 * AGE-SECRET-KEY-*, PEM blocks, API key prefixes, and raw entry bodies.
 */
export function buildNonSecretEmbeddingText(entry: NonSecretIndexInput): string {
  if (!entry || typeof entry !== 'object') {
    return '';
  }

  const knownSecrets: string[] = [];
  if (typeof entry.secret === 'string' && entry.secret.length > 0) {
    knownSecrets.push(entry.secret);
  }
  if (typeof entry.totpUri === 'string' && entry.totpUri.length > 0) {
    knownSecrets.push(entry.totpUri);
  }

  const parts: string[] = [];

  const safePath = sanitizeNonSecretText(entry.path, knownSecrets);
  if (safePath) {
    parts.push(`path: ${safePath}`);
  }

  if (entry.type && VALID_ENTRY_TYPES.has(entry.type)) {
    parts.push(`type: ${entry.type}`);
  }

  if (typeof entry.title === 'string' && entry.title.trim().length > 0) {
    const safeTitle = sanitizeNonSecretText(entry.title, knownSecrets);
    if (safeTitle) {
      parts.push(`title: ${safeTitle}`);
    }
  }

  if (Array.isArray(entry.tags) && entry.tags.length > 0) {
    const safeTags = entry.tags
      .map((tag) => sanitizeNonSecretText(String(tag), knownSecrets))
      .filter(Boolean);
    if (safeTags.length > 0) {
      parts.push(`tags: ${safeTags.join(' ')}`);
    }
  }

  if (entry.metadata && typeof entry.metadata === 'object') {
    const safeKeys: string[] = [];
    const safeHostnames = new Set<string>();

    for (const [key, value] of Object.entries(entry.metadata)) {
      const safeKey = sanitizeNonSecretText(key, knownSecrets);
      if (safeKey) {
        safeKeys.push(safeKey);
      }
      const hostname = extractSafeHostname(key, value);
      if (hostname) {
        safeHostnames.add(hostname);
      }
    }

    if (safeHostnames.size > 0) {
      parts.push(`hosts: ${Array.from(safeHostnames).join(' ')}`);
    }
    if (safeKeys.length > 0) {
      parts.push(`fields: ${safeKeys.join(' ')}`);
    }
  }

  return parts.join('\n');
}

function computeCosineSimilarity(
  a: ArrayLike<number>,
  b: ArrayLike<number>
): number {
  const len = a.length;
  if (len === 0 || b.length !== len) {
    return 0;
  }

  let dot = 0;
  let normA = 0;
  let normB = 0;

  for (let i = 0; i < len; i++) {
    const av = a[i];
    const bv = b[i];
    if (!Number.isFinite(av) || !Number.isFinite(bv)) {
      return 0;
    }
    dot += av * bv;
    normA += av * av;
    normB += bv * bv;
  }

  if (normA === 0 || normB === 0) {
    return 0;
  }

  const score = dot / (Math.sqrt(normA) * Math.sqrt(normB));
  return Number.isFinite(score) ? score : 0;
}

/**
 * Computes cosine similarity between two numeric vectors.
 * Returns 0 safely for empty vectors, zero-norm vectors, non-finite elements,
 * or dimension mismatches.
 */
export function cosineSimilarity(
  a: readonly number[],
  b: readonly number[]
): number {
  if (!Array.isArray(a) || !Array.isArray(b)) {
    return 0;
  }
  return computeCosineSimilarity(a, b);
}

function zeroizeVaultState(state: VaultIndexState): void {
  for (const item of state.entries.values()) {
    item.vector.fill(0);
    item.summary = '';
  }
  state.entries.clear();
  state.lastUpdated = null;
  state.encryptedFilePath = null;
}

async function renameAtomicWithRetry(tmpPath: string, targetPath: string): Promise<void> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= ATOMIC_RENAME_MAX_RETRIES; attempt++) {
    try {
      await fs.rename(tmpPath, targetPath);
      return;
    } catch (err) {
      lastErr = err;
      if (!isRetryableRenameError(err) || attempt === ATOMIC_RENAME_MAX_RETRIES) {
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, ATOMIC_RENAME_RETRY_DELAY_MS * (attempt + 1)));
    }
  }
  throw lastErr;
}

function parseSerializedIndex(rawJson: string): SerializedSemanticIndex {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new CryptoProviderError('Corrupt ai-index.age payload: invalid JSON.', err);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CryptoProviderError('Corrupt ai-index.age payload: expected object.');
  }

  const record = parsed as Record<string, unknown>;
  if (record.version !== AI_INDEX_SCHEMA_VERSION) {
    throw new CryptoProviderError(
      `Unsupported ai-index.age schema version: ${String(record.version)}.`
    );
  }
  if (!Array.isArray(record.entries)) {
    throw new CryptoProviderError('Corrupt ai-index.age payload: entries must be an array.');
  }

  const entries: SerializedIndexEntry[] = [];
  for (const item of record.entries) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new CryptoProviderError('Corrupt ai-index.age payload: invalid entry record.');
    }
    const entry = item as Record<string, unknown>;
    if (typeof entry.entryId !== 'string' || entry.entryId.length === 0) {
      throw new CryptoProviderError('Corrupt ai-index.age payload: missing entryId.');
    }
    if (typeof entry.summary !== 'string') {
      throw new CryptoProviderError('Corrupt ai-index.age payload: missing summary.');
    }
    if (!isValidVector(entry.vector)) {
      throw new CryptoProviderError(
        `Corrupt ai-index.age payload: invalid vector for entry '${entry.entryId}'.`
      );
    }
    entries.push({
      entryId: entry.entryId,
      summary: sanitizeNonSecretText(entry.summary),
      vector: entry.vector,
    });
  }

  return {
    version: AI_INDEX_SCHEMA_VERSION,
    vaultId: typeof record.vaultId === 'string' ? record.vaultId : '',
    updatedAt: typeof record.updatedAt === 'number' && Number.isFinite(record.updatedAt)
      ? record.updatedAt
      : Date.now(),
    entries,
  };
}

/**
 * Manages non-secret semantic embedding indices strictly in volatile RAM and
 * persists them exclusively as age-encrypted `ai-index.age` blobs via CryptoProvider.
 *
 * Security invariants:
 * - Zero plaintext `.sqlite`, `.json`, or `.bin` vector files ever touch disk.
 * - Plaintext serialization Buffers are zeroed (`fill(0)`) immediately in `finally`.
 * - In-RAM Float64Array vectors are zeroed on remove, overwrite, and `purge()`.
 * - Secret/Tier-0 markers are stripped before indexing or storing summaries.
 */
export class SemanticIndexManager implements SemanticIndexAdapter {
  private readonly getCryptoProvider: SemanticIndexManagerOptions['getCryptoProvider'];
  private readonly getIndexFilePath: SemanticIndexManagerOptions['getIndexFilePath'];
  private readonly getRecipients: SemanticIndexManagerOptions['getRecipients'];
  private readonly getIdentities?: SemanticIndexManagerOptions['getIdentities'];
  private readonly onProgress?: SemanticIndexManagerOptions['onProgress'];
  private readonly rebuildBatchSize: number;

  private readonly vaultIndexes = new Map<string, VaultIndexState>();
  private activeVaultId: string | null = null;

  constructor(options: SemanticIndexManagerOptions) {
    this.getCryptoProvider = options.getCryptoProvider;
    this.getIndexFilePath = options.getIndexFilePath;
    this.getRecipients = options.getRecipients;
    this.getIdentities = options.getIdentities;
    this.onProgress = options.onProgress;
    this.rebuildBatchSize =
      options.rebuildBatchSize && options.rebuildBatchSize > 0
        ? Math.floor(options.rebuildBatchSize)
        : DEFAULT_REBUILD_BATCH_SIZE;
  }

  private getActiveVaultState(): VaultIndexState {
    if (!this.activeVaultId) {
      throw new Error('No semantic index vault is loaded. Call load(vaultId) first.');
    }
    let state = this.vaultIndexes.get(this.activeVaultId);
    if (!state) {
      state = {
        entries: new Map(),
        lastUpdated: null,
        encryptedFilePath: null,
      };
      this.vaultIndexes.set(this.activeVaultId, state);
    }
    return state;
  }

  private async resolveIdentity(
    vaultId: string,
    cryptoProvider: CryptoProvider
  ): Promise<IdentityRef> {
    const identities = this.getIdentities
      ? await this.getIdentities(vaultId)
      : await cryptoProvider.listIdentities();
    if (!Array.isArray(identities) || identities.length === 0) {
      throw new CryptoProviderError(
        `No decryption identities available to load ${AI_INDEX_FILENAME} for vault '${vaultId}'.`
      );
    }
    return identities[0];
  }

  private emitProgress(event: SemanticIndexProgressEvent): void {
    if (!this.onProgress) {
      return;
    }
    try {
      this.onProgress(event);
    } catch {
      // Progress listener failures must never abort indexing.
    }
  }

  async load(vaultId: string): Promise<void> {
    if (typeof vaultId !== 'string' || vaultId.trim().length === 0) {
      throw new Error('vaultId must be a non-empty string.');
    }

    const filePath = await this.getIndexFilePath(vaultId);
    let ciphertext: Uint8Array;
    try {
      const buf = await fs.readFile(filePath);
      ciphertext = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } catch (err) {
      if (isEnoent(err)) {
        const previous = this.vaultIndexes.get(vaultId);
        if (previous) {
          zeroizeVaultState(previous);
        }
        this.vaultIndexes.set(vaultId, {
          entries: new Map(),
          lastUpdated: null,
          encryptedFilePath: filePath,
        });
        this.activeVaultId = vaultId;
        return;
      }
      throw err;
    }

    const cryptoProvider = await this.getCryptoProvider(vaultId);
    const identity = await this.resolveIdentity(vaultId, cryptoProvider);
    const plaintext = await cryptoProvider.decrypt(ciphertext, identity, {
      caller: 'semantic-index',
      purpose: 'load-ai-index',
    });

    let decoded: SerializedSemanticIndex;
    try {
      const text = Buffer.from(
        plaintext.buffer,
        plaintext.byteOffset,
        plaintext.byteLength
      ).toString('utf8');
      decoded = parseSerializedIndex(text);
    } finally {
      plaintext.fill(0);
    }

    const nextState: VaultIndexState = {
      entries: new Map(),
      lastUpdated: decoded.updatedAt,
      encryptedFilePath: filePath,
    };

    for (const item of decoded.entries) {
      nextState.entries.set(item.entryId, {
        summary: item.summary,
        vector: Float64Array.from(item.vector),
      });
    }

    const previous = this.vaultIndexes.get(vaultId);
    if (previous) {
      zeroizeVaultState(previous);
    }
    this.vaultIndexes.set(vaultId, nextState);
    this.activeVaultId = vaultId;
  }

  async upsert(
    entryId: string,
    nonSecretSummary: string,
    vector: number[]
  ): Promise<void> {
    if (typeof entryId !== 'string' || entryId.trim().length === 0) {
      throw new Error('entryId must be a non-empty string.');
    }
    if (!isValidVector(vector)) {
      throw new Error('vector must be a non-empty array of finite numbers.');
    }

    const state = this.getActiveVaultState();
    const safeSummary = sanitizeNonSecretText(
      typeof nonSecretSummary === 'string' ? nonSecretSummary : ''
    );

    const existing = state.entries.get(entryId);
    if (existing) {
      existing.vector.fill(0);
      existing.summary = '';
    }

    state.entries.set(entryId, {
      summary: safeSummary,
      vector: Float64Array.from(vector),
    });
    state.lastUpdated = Date.now();
  }

  async remove(entryId: string): Promise<void> {
    const state = this.getActiveVaultState();
    const existing = state.entries.get(entryId);
    if (!existing) {
      return;
    }
    existing.vector.fill(0);
    existing.summary = '';
    state.entries.delete(entryId);
    state.lastUpdated = Date.now();
  }

  async search(
    queryVector: number[],
    topK: number
  ): Promise<SemanticIndexSearchResult[]> {
    if (
      !this.activeVaultId ||
      !Number.isFinite(topK) ||
      topK <= 0 ||
      !isValidVector(queryVector)
    ) {
      return [];
    }

    const state = this.vaultIndexes.get(this.activeVaultId);
    if (!state || state.entries.size === 0) {
      return [];
    }

    let queryNorm = 0;
    for (let i = 0; i < queryVector.length; i++) {
      queryNorm += queryVector[i] * queryVector[i];
    }
    if (queryNorm === 0) {
      return [];
    }

    const results: SemanticIndexSearchResult[] = [];
    for (const [entryId, item] of state.entries.entries()) {
      if (item.vector.length !== queryVector.length) {
        continue;
      }
      const score = computeCosineSimilarity(queryVector, item.vector);
      results.push({ entryId, score });
    }

    results.sort((a, b) => {
      if (b.score !== a.score) {
        return b.score - a.score;
      }
      return a.entryId.localeCompare(b.entryId);
    });

    return results.slice(0, Math.floor(topK));
  }

  async persistEncrypted(vaultId?: string): Promise<void> {
    const targetVaultId = vaultId ?? this.activeVaultId;
    if (!targetVaultId) {
      throw new Error('No semantic index vault is loaded. Call load(vaultId) first.');
    }

    const state = this.vaultIndexes.get(targetVaultId);
    if (!state) {
      throw new Error(`Semantic index for vault '${targetVaultId}' is not loaded.`);
    }

    const filePath = await this.getIndexFilePath(targetVaultId);
    const cryptoProvider = await this.getCryptoProvider(targetVaultId);
    const recipients = await this.getRecipients(targetVaultId);
    if (!Array.isArray(recipients) || recipients.length === 0) {
      throw new CryptoProviderError(
        `At least one recipient is required to encrypt ${AI_INDEX_FILENAME} for vault '${targetVaultId}'.`
      );
    }

    const updatedAt = state.lastUpdated ?? Date.now();
    const payload: SerializedSemanticIndex = {
      version: AI_INDEX_SCHEMA_VERSION,
      vaultId: targetVaultId,
      updatedAt,
      entries: Array.from(state.entries.entries()).map(([entryId, item]) => ({
        entryId,
        summary: item.summary,
        vector: Array.from(item.vector),
      })),
    };

    const plaintextBuffer = Buffer.from(JSON.stringify(payload), 'utf8');
    let tmpPath: string | null = null;
    try {
      const ciphertext = await cryptoProvider.encrypt(plaintextBuffer, recipients);
      const dir = path.dirname(filePath);
      await fs.mkdir(dir, { recursive: true });
      tmpPath = `${filePath}.tmp.${process.pid}.${randomBytes(8).toString('hex')}`;
      await fs.writeFile(tmpPath, ciphertext, { mode: 0o600 });
      await renameAtomicWithRetry(tmpPath, filePath);
      tmpPath = null;
      state.lastUpdated = updatedAt;
      state.encryptedFilePath = filePath;
    } catch (err) {
      if (tmpPath) {
        try {
          await fs.unlink(tmpPath);
        } catch {
          // Best-effort cleanup of temp ciphertext file.
        }
      }
      throw err;
    } finally {
      plaintextBuffer.fill(0);
    }
  }

  async rebuildForVault(
    vaultId: string,
    entries: readonly NonSecretIndexEntry[],
    embedFn: (texts: string[]) => Promise<number[][]>
  ): Promise<void> {
    if (typeof vaultId !== 'string' || vaultId.trim().length === 0) {
      throw new Error('vaultId must be a non-empty string.');
    }

    const total = entries.length;
    const nextState: VaultIndexState = {
      entries: new Map(),
      lastUpdated: Date.now(),
      encryptedFilePath: await this.getIndexFilePath(vaultId),
    };

    this.emitProgress({
      vaultId,
      completed: 0,
      total,
      phase: 'indexing',
    });

    let completed = 0;
    for (let offset = 0; offset < total; offset += this.rebuildBatchSize) {
      const batch = entries.slice(offset, offset + this.rebuildBatchSize);
      const texts = batch.map((entry) => buildNonSecretEmbeddingText(entry));
      const vectors = await embedFn(texts);

      if (!Array.isArray(vectors) || vectors.length !== batch.length) {
        zeroizeVaultState(nextState);
        throw new Error(
          `embedFn returned ${Array.isArray(vectors) ? vectors.length : 0} vectors for ${batch.length} entries.`
        );
      }

      for (let i = 0; i < batch.length; i++) {
        const vector = vectors[i];
        if (!isValidVector(vector)) {
          zeroizeVaultState(nextState);
          throw new Error(
            `embedFn returned an invalid vector for entry '${batch[i].id}'.`
          );
        }
        nextState.entries.set(batch[i].id, {
          summary: texts[i],
          vector: Float64Array.from(vector),
        });
      }

      completed += batch.length;
      this.emitProgress({
        vaultId,
        completed,
        total,
        phase: 'indexing',
      });
    }

    const previous = this.vaultIndexes.get(vaultId);
    if (previous) {
      zeroizeVaultState(previous);
    }
    nextState.lastUpdated = Date.now();
    this.vaultIndexes.set(vaultId, nextState);
    this.activeVaultId = vaultId;

    this.emitProgress({
      vaultId,
      completed: total,
      total,
      phase: 'encrypting',
    });

    await this.persistEncrypted(vaultId);

    this.emitProgress({
      vaultId,
      completed: total,
      total,
      phase: 'done',
    });
  }

  getStatus(vaultId?: string): SemanticIndexStatus {
    const loadedVaultIds = Array.from(this.vaultIndexes.keys());

    if (vaultId !== undefined) {
      const state = this.vaultIndexes.get(vaultId);
      return {
        loadedVaultIds,
        entryCount: state ? state.entries.size : 0,
        lastUpdated: state ? state.lastUpdated : null,
        encryptedFilePath: state ? state.encryptedFilePath : null,
      };
    }

    let entryCount = 0;
    let lastUpdated: number | null = null;
    for (const state of this.vaultIndexes.values()) {
      entryCount += state.entries.size;
      if (
        state.lastUpdated !== null &&
        (lastUpdated === null || state.lastUpdated > lastUpdated)
      ) {
        lastUpdated = state.lastUpdated;
      }
    }

    const activeState = this.activeVaultId
      ? this.vaultIndexes.get(this.activeVaultId)
      : this.vaultIndexes.values().next().value;

    return {
      loadedVaultIds,
      entryCount,
      lastUpdated,
      encryptedFilePath: activeState ? activeState.encryptedFilePath : null,
    };
  }

  /**
   * Immediately zeroes all in-RAM Float64Array vectors and clears index state.
   * Called on lock-screen, suspend, before-quit, and will-quit.
   */
  purge(): void {
    for (const state of this.vaultIndexes.values()) {
      zeroizeVaultState(state);
    }
    this.vaultIndexes.clear();
    this.activeVaultId = null;
  }
}
