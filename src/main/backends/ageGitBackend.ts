import { randomBytes } from 'crypto';
import type { Dirent, Stats } from 'fs';
import * as fs from 'fs/promises';
import * as path from 'path';
import { Readable } from 'stream';
import {
  CryptoProviderError,
  EntryNotFoundError,
  PolicyViolationError,
  VaultError,
  VcsSyncError,
} from '../core/errors';
import type {
  AccessContext,
  BrokerPolicy,
  EntryType,
  IdentityRef,
  RecipientInfo,
  VaultBackend,
  VaultEntry,
  VaultEntrySummary,
  VcsInitOptions,
  VcsKind,
  VcsSyncAdapter,
} from '../core/types';
import {
  zeroizeBuffer,
  type AgeCryptoProvider,
} from '../crypto/ageCryptoProvider';

export const AGE_RECIPIENTS_FILENAME = '.age-recipients';
export const MAX_BINARY_SECRET_SIZE_BYTES = 50 * 1024 * 1024; // 50 MiB (matches M1 #14)

const ENTRY_PAYLOAD_VERSION = 1;
const CIPHERTEXT_OVERHEAD_BYTES = 128 * 1024;
const RESERVED_NAMES = new Set(['.git', '.jj', AGE_RECIPIENTS_FILENAME.toLowerCase()]);
const WINDOWS_RESERVED_DEVICE_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
const VALID_ENTRY_TYPES = new Set<EntryType>(['login', 'note', 'binary', 'api_credential', 'key']);

export interface AgeGitFsDeps {
  readFile: (filePath: string) => Promise<Uint8Array>;
  writeFile: (filePath: string, data: Uint8Array) => Promise<void>;
  rename: (oldPath: string, newPath: string) => Promise<void>;
  unlink: (filePath: string) => Promise<void>;
  mkdir: (dirPath: string, options: { recursive: boolean }) => Promise<string | undefined>;
  readdir: (dirPath: string) => Promise<Dirent[]>;
  stat: (filePath: string) => Promise<Stats>;
  lstat: (filePath: string) => Promise<Stats>;
  realpath: (filePath: string) => Promise<string>;
}

const defaultFsDeps: AgeGitFsDeps = {
  readFile: async (filePath) => {
    const buf = await fs.readFile(filePath);
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  },
  writeFile: async (filePath, data) => {
    await fs.writeFile(filePath, data, { mode: 0o600 });
  },
  rename: (oldPath, newPath) => fs.rename(oldPath, newPath),
  unlink: (filePath) => fs.unlink(filePath),
  mkdir: (dirPath, options) => fs.mkdir(dirPath, options),
  readdir: (dirPath) => fs.readdir(dirPath, { withFileTypes: true }),
  stat: (filePath) => fs.stat(filePath),
  lstat: (filePath) => fs.lstat(filePath),
  realpath: (filePath) => fs.realpath(filePath),
};

export interface AgeGitBackendConfig {
  id: string;
  repoPath: string;
  cryptoProvider: AgeCryptoProvider;
  vcsAdapter: VcsSyncAdapter;
  fallbackVcsAdapter?: VcsSyncAdapter;
  resolveIdentity?: (ctx: AccessContext) => Promise<IdentityRef> | IdentityRef;
  preferredVcs?: VcsKind;
  autoCommit?: boolean;
  includePathsInCommitMessage?: boolean;
  maxBinarySizeBytes?: number;
  fsDeps?: Partial<AgeGitFsDeps>;
}

interface SerializedAgeEntry {
  version: typeof ENTRY_PAYLOAD_VERSION;
  type: EntryType;
  secret: string;
  metadata: Record<string, string>;
  body: string;
  tags: string[];
  updatedAt: number;
  totpUri?: string;
  attachmentRef?: string;
  policy?: BrokerPolicy;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return Boolean(err && typeof err === 'object' && 'code' in err && (err as NodeJS.ErrnoException).code === code);
}

function isPathInsideRoot(rootPath: string, candidatePath: string): boolean {
  const normalizedRoot = path.resolve(rootPath);
  const normalizedCandidate = path.resolve(candidatePath);
  const relative = path.relative(normalizedRoot, normalizedCandidate);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

function isReservedSegment(segment: string): boolean {
  const normalized = segment.replace(/[. ]+$/, '').toLowerCase();
  return RESERVED_NAMES.has(normalized) || WINDOWS_RESERVED_DEVICE_RE.test(normalized);
}

function isSerializedAgeEntry(value: unknown): value is SerializedAgeEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (
    obj.version !== ENTRY_PAYLOAD_VERSION ||
    typeof obj.type !== 'string' ||
    !VALID_ENTRY_TYPES.has(obj.type as EntryType) ||
    typeof obj.secret !== 'string' ||
    typeof obj.body !== 'string' ||
    !Array.isArray(obj.tags) ||
    !obj.tags.every((tag) => typeof tag === 'string') ||
    typeof obj.updatedAt !== 'number' ||
    !Number.isFinite(obj.updatedAt) ||
    obj.metadata === null ||
    typeof obj.metadata !== 'object' ||
    Array.isArray(obj.metadata)
  ) {
    return false;
  }
  if (!Object.values(obj.metadata as Record<string, unknown>).every((v) => typeof v === 'string')) {
    return false;
  }
  if (obj.totpUri !== undefined && typeof obj.totpUri !== 'string') {
    return false;
  }
  if (obj.attachmentRef !== undefined && typeof obj.attachmentRef !== 'string') {
    return false;
  }
  return true;
}

export class AgeGitBackend implements VaultBackend {
  readonly id: string;
  readonly kind = 'age-git' as const;
  readonly supportsEncryptedIndex = false;
  readonly supportsNativePQ = true;

  private readonly repoPath: string;
  private readonly cryptoProvider: AgeCryptoProvider;
  private activeVcsAdapter: VcsSyncAdapter;
  private readonly primaryVcsAdapter: VcsSyncAdapter;
  private readonly fallbackVcsAdapter?: VcsSyncAdapter;
  private readonly resolveIdentityFn?: (ctx: AccessContext) => Promise<IdentityRef> | IdentityRef;
  private readonly preferredVcs: VcsKind;
  private readonly autoCommit: boolean;
  private readonly includePathsInCommitMessage: boolean;
  private readonly maxBinarySizeBytes: number;
  private readonly fsDeps: AgeGitFsDeps;

  private cachedIdentity: IdentityRef | null = null;
  private cachedRecipients: RecipientInfo[] | null = null;

  constructor(config: AgeGitBackendConfig) {
    this.id = config.id;
    this.repoPath = path.resolve(config.repoPath);
    this.cryptoProvider = config.cryptoProvider;
    this.primaryVcsAdapter = config.vcsAdapter;
    this.activeVcsAdapter = config.vcsAdapter;
    this.fallbackVcsAdapter = config.fallbackVcsAdapter;
    this.resolveIdentityFn = config.resolveIdentity;
    this.preferredVcs = config.preferredVcs ?? 'jj';
    this.autoCommit = config.autoCommit ?? true;
    this.includePathsInCommitMessage = config.includePathsInCommitMessage ?? false;
    this.maxBinarySizeBytes = config.maxBinarySizeBytes ?? MAX_BINARY_SECRET_SIZE_BYTES;
    this.fsDeps = { ...defaultFsDeps, ...config.fsDeps };
  }

  get vcsKind(): VcsKind {
    return this.activeVcsAdapter.kind;
  }

  /**
   * Initializes the underlying repository via VcsSyncAdapter.
   * Defaults to `jj` when available, falling back to `git` when absent
   * unless the caller explicitly specifies `preferredVcs`.
   */
  async init(options: VcsInitOptions = {}): Promise<VcsKind> {
    const requestedVcs = options.preferredVcs ?? this.preferredVcs;
    const initOptions: VcsInitOptions = {
      ...options,
      preferredVcs: requestedVcs,
    };

    if (requestedVcs === 'git' && this.activeVcsAdapter.kind !== 'git' && this.fallbackVcsAdapter?.kind === 'git') {
      await this.fallbackVcsAdapter.init(this.repoPath, initOptions);
      this.activeVcsAdapter = this.fallbackVcsAdapter;
      return this.activeVcsAdapter.kind;
    }

    try {
      await this.primaryVcsAdapter.init(this.repoPath, initOptions);
      this.activeVcsAdapter = this.primaryVcsAdapter;
      return this.activeVcsAdapter.kind;
    } catch (err) {
      if (requestedVcs === 'jj' && this.fallbackVcsAdapter) {
        const fallbackOptions: VcsInitOptions = {
          ...options,
          preferredVcs: this.fallbackVcsAdapter.kind,
        };
        await this.fallbackVcsAdapter.init(this.repoPath, fallbackOptions);
        this.activeVcsAdapter = this.fallbackVcsAdapter;
        return this.activeVcsAdapter.kind;
      }
      throw err;
    }
  }

  async list(): Promise<VaultEntrySummary[]> {
    const entries: VaultEntrySummary[] = [];
    const relativeAgeFiles = new Set<string>();
    const binaryFiles: Array<{ logicalId: string; mtimeMs: number }> = [];

    const repoRealPath = await this.getRepoRealPath();
    await this.walkDirectory(this.repoPath, repoRealPath, '', async (relPosix, fullPath) => {
      if (relPosix.includes('.tmp.')) {
        return;
      }
      if (relPosix.endsWith('.bin.age')) {
        const logicalId = relPosix.slice(0, -'.bin.age'.length);
        const st = await this.fsDeps.stat(fullPath);
        binaryFiles.push({ logicalId, mtimeMs: st.mtimeMs });
        return;
      }
      if (relPosix.endsWith('.age')) {
        const logicalId = relPosix.slice(0, -'.age'.length);
        const st = await this.fsDeps.stat(fullPath);
        relativeAgeFiles.add(logicalId);
        entries.push({
          id: logicalId,
          path: logicalId,
          type: 'login',
          tags: [],
          updatedAt: st.mtimeMs,
          brokerable: false,
          vaultId: this.id,
        });
      }
    });

    for (const bin of binaryFiles) {
      if (!relativeAgeFiles.has(bin.logicalId)) {
        entries.push({
          id: bin.logicalId,
          path: bin.logicalId,
          type: 'binary',
          tags: [],
          updatedAt: bin.mtimeMs,
          brokerable: false,
          vaultId: this.id,
        });
      }
    }

    entries.sort((a, b) => a.path.localeCompare(b.path));
    return entries;
  }

  async get(id: string, ctx: AccessContext = {}): Promise<VaultEntry> {
    const logicalId = this.sanitizeLogicalId(id);
    const entryPath = await this.resolveSafePath(`${logicalId}.age`);
    const binaryPath = await this.resolveSafePath(`${logicalId}.bin.age`);

    let ciphertext: Uint8Array;
    let mtimeMs = Date.now();
    try {
      const st = await this.fsDeps.stat(entryPath);
      mtimeMs = st.mtimeMs;
      ciphertext = await this.fsDeps.readFile(entryPath);
    } catch (err) {
      if (isErrnoCode(err, 'ENOENT')) {
        // Standalone binary entry without sidecar metadata.
        try {
          const binStat = await this.fsDeps.stat(binaryPath);
          return {
            id: logicalId,
            path: logicalId,
            type: 'binary',
            tags: [],
            updatedAt: binStat.mtimeMs,
            brokerable: false,
            vaultId: this.id,
            secret: '',
            metadata: {},
            body: '',
            attachmentRef: `${logicalId}.bin.age`,
          };
        } catch (binErr) {
          if (isErrnoCode(binErr, 'ENOENT')) {
            throw new EntryNotFoundError(logicalId, this.id, err);
          }
          throw binErr;
        }
      }
      throw err;
    }

    const identity = await this.resolveIdentity(ctx);
    const plaintext = await this.cryptoProvider.decrypt(ciphertext, identity, ctx);
    let decoded: string;
    try {
      decoded = Buffer.from(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).toString('utf8');
    } finally {
      zeroizeBuffer(plaintext);
    }

    try {
      const parsed: unknown = JSON.parse(decoded);
      if (isSerializedAgeEntry(parsed)) {
        if (parsed.attachmentRef !== undefined && parsed.attachmentRef !== '') {
          this.validateAttachmentRef(parsed.attachmentRef);
        }
        return {
          id: logicalId,
          path: logicalId,
          type: parsed.type,
          tags: [...parsed.tags],
          updatedAt: parsed.updatedAt,
          brokerable: Boolean(parsed.policy?.brokerable),
          vaultId: this.id,
          secret: parsed.secret,
          metadata: { ...parsed.metadata },
          body: parsed.body,
          ...(parsed.totpUri !== undefined ? { totpUri: parsed.totpUri } : {}),
          ...(parsed.attachmentRef !== undefined ? { attachmentRef: parsed.attachmentRef } : {}),
          ...(parsed.policy !== undefined ? { policy: { ...parsed.policy } } : {}),
        };
      }
    } catch (err) {
      if (err instanceof PolicyViolationError) {
        throw err;
      }
      // External raw age file: fall through to plain-text login fallback.
    }

    // Graceful fallback for plain-text files created externally with the standard age CLI.
    const normalized = decoded.replace(/\r\n/g, '\n');
    const firstNewline = normalized.indexOf('\n');
    const secret = firstNewline === -1 ? normalized : normalized.slice(0, firstNewline);
    const body = firstNewline === -1 ? '' : normalized.slice(firstNewline + 1);

    return {
      id: logicalId,
      path: logicalId,
      type: 'login',
      tags: [],
      updatedAt: mtimeMs,
      brokerable: false,
      vaultId: this.id,
      secret,
      metadata: {},
      body,
    };
  }

  async put(entry: VaultEntry, _ctx: AccessContext = {}): Promise<void> {
    const logicalId = this.sanitizeLogicalId(entry.path || entry.id);
    const targetPath = await this.resolveSafePath(`${logicalId}.age`);
    const recipients = await this.requireRecipients();

    if (entry.attachmentRef) {
      const validatedAttachment = this.validateAttachmentRef(entry.attachmentRef);
      await this.resolveSafePath(validatedAttachment);
    }

    const payload: SerializedAgeEntry = {
      version: ENTRY_PAYLOAD_VERSION,
      type: entry.type,
      secret: entry.secret,
      metadata: { ...entry.metadata },
      body: entry.body,
      tags: [...entry.tags],
      updatedAt: entry.updatedAt || Date.now(),
      ...(entry.totpUri !== undefined && entry.totpUri.trim() ? { totpUri: entry.totpUri.trim() } : {}),
      ...(entry.attachmentRef !== undefined ? { attachmentRef: entry.attachmentRef } : {}),
      ...(entry.policy !== undefined ? { policy: { ...entry.policy } } : {}),
    };

    const jsonString = JSON.stringify(payload);
    // Zero-copy view over Buffer.from so zeroizeBuffer scrubs the exact slice in Node's slab pool.
    const jsonBuf = Buffer.from(jsonString, 'utf8');
    const plaintext = new Uint8Array(jsonBuf.buffer, jsonBuf.byteOffset, jsonBuf.byteLength);
    let ciphertext: Uint8Array;
    try {
      ciphertext = await this.cryptoProvider.encrypt(plaintext, recipients);
    } finally {
      zeroizeBuffer(plaintext);
    }

    await this.writeFileAtomic(targetPath, ciphertext);
    if (this.autoCommit) {
      const message = this.includePathsInCommitMessage
        ? `Update ${logicalId}`
        : 'void: update entry';
      await this.activeVcsAdapter.commit(this.repoPath, message);
    }
  }

  async delete(id: string, _ctx: AccessContext = {}): Promise<void> {
    const logicalId = this.sanitizeLogicalId(id);
    const entryPath = await this.resolveSafePath(`${logicalId}.age`);
    const binaryPath = await this.resolveSafePath(`${logicalId}.bin.age`);

    let removedAny = false;
    for (const candidate of [entryPath, binaryPath]) {
      try {
        await this.fsDeps.unlink(candidate);
        removedAny = true;
      } catch (err) {
        if (!isErrnoCode(err, 'ENOENT')) {
          throw err;
        }
      }
    }

    if (!removedAny) {
      throw new EntryNotFoundError(logicalId, this.id);
    }

    if (this.autoCommit) {
      const message = this.includePathsInCommitMessage
        ? `Delete ${logicalId}`
        : 'void: remove entry';
      await this.activeVcsAdapter.commit(this.repoPath, message);
    }
  }

  async move(
    fromId: string,
    toPath: string,
    _ctx: AccessContext = {},
    options?: { force?: boolean }
  ): Promise<void> {
    const fromNorm = this.sanitizeLogicalId(fromId);
    const toNorm = this.sanitizeLogicalId(toPath);

    const fromEntryPath = await this.resolveSafePath(`${fromNorm}.age`);
    const fromBinaryPath = await this.resolveSafePath(`${fromNorm}.bin.age`);
    const toEntryPath = await this.resolveSafePath(`${toNorm}.age`);
    const toBinaryPath = await this.resolveSafePath(`${toNorm}.bin.age`);

    const exists = async (filePath: string): Promise<boolean> => {
      try {
        await this.fsDeps.stat(filePath);
        return true;
      } catch (err) {
        if (isErrnoCode(err, 'ENOENT')) {
          return false;
        }
        throw err;
      }
    };

    const fromEntryExists = await exists(fromEntryPath);
    const fromBinaryExists = await exists(fromBinaryPath);
    if (!fromEntryExists && !fromBinaryExists) {
      throw new EntryNotFoundError(fromNorm, this.id);
    }

    if (fromNorm === toNorm) {
      return;
    }

    const toEntryExists = await exists(toEntryPath);
    const toBinaryExists = await exists(toBinaryPath);
    if ((toEntryExists || toBinaryExists) && !options?.force) {
      throw new VaultError(`Entry already exists at destination: ${toNorm}`, 'ENTRY_EXISTS');
    }

    await this.fsDeps.mkdir(path.dirname(toEntryPath), { recursive: true });

    if (fromEntryExists) {
      await this.fsDeps.rename(fromEntryPath, toEntryPath);
    } else if (options?.force && toEntryExists) {
      await this.fsDeps.unlink(toEntryPath);
    }

    if (fromBinaryExists) {
      await this.fsDeps.rename(fromBinaryPath, toBinaryPath);
    } else if (options?.force && toBinaryExists) {
      await this.fsDeps.unlink(toBinaryPath);
    }

    if (this.autoCommit) {
      const message = this.includePathsInCommitMessage
        ? `Move ${fromNorm} to ${toNorm}`
        : 'void: move entry';
      await this.activeVcsAdapter.commit(this.repoPath, message);
    }
  }

  async readBinaryStream(id: string, ctx: AccessContext = {}): Promise<NodeJS.ReadableStream> {
    const logicalId = this.sanitizeLogicalId(id);
    const binaryPath = await this.resolveSafePath(`${logicalId}.bin.age`);
    const maxCiphertextBytes = this.maxBinarySizeBytes + CIPHERTEXT_OVERHEAD_BYTES;

    let ciphertext: Uint8Array;
    try {
      const st = await this.fsDeps.stat(binaryPath);
      if (st.size > maxCiphertextBytes) {
        throw new PolicyViolationError(
          `Encrypted binary entry '${logicalId}' (${st.size} bytes) exceeds maximum allowed ciphertext size of ${maxCiphertextBytes} bytes.`
        );
      }
      ciphertext = await this.fsDeps.readFile(binaryPath);
    } catch (err) {
      if (err instanceof PolicyViolationError) {
        throw err;
      }
      if (isErrnoCode(err, 'ENOENT')) {
        throw new EntryNotFoundError(logicalId, this.id, err);
      }
      throw err;
    }

    if (ciphertext.byteLength > maxCiphertextBytes) {
      throw new PolicyViolationError(
        `Encrypted binary entry '${logicalId}' (${ciphertext.byteLength} bytes) exceeds maximum allowed ciphertext size of ${maxCiphertextBytes} bytes.`
      );
    }

    const identity = await this.resolveIdentity(ctx);
    const plaintext = await this.cryptoProvider.decrypt(ciphertext, identity, ctx);

    if (plaintext.byteLength > this.maxBinarySizeBytes) {
      zeroizeBuffer(plaintext);
      throw new PolicyViolationError(
        `Binary entry '${logicalId}' exceeds maximum allowed size of ${this.maxBinarySizeBytes} bytes.`
      );
    }

    let offset = 0;
    const chunkSize = 64 * 1024;
    return new Readable({
      read: function () {
        if (offset >= plaintext.byteLength) {
          this.push(null);
          return;
        }
        const end = Math.min(offset + chunkSize, plaintext.byteLength);
        const slice = Buffer.from(plaintext.subarray(offset, end));
        offset = end;
        this.push(slice);
      },
      destroy: function (err, callback) {
        zeroizeBuffer(plaintext);
        callback(err);
      },
    });
  }

  async writeBinaryStream(
    id: string,
    stream: NodeJS.ReadableStream,
    ctx: AccessContext = {}
  ): Promise<void> {
    const logicalId = this.sanitizeLogicalId(id);
    const targetPath = await this.resolveSafePath(`${logicalId}.bin.age`);
    const recipients = await this.requireRecipients();

    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    let payload: Uint8Array | null = null;

    try {
      for await (const rawChunk of stream as AsyncIterable<Buffer | Uint8Array | string>) {
        if (ctx.signal?.aborted) {
          throw new CryptoProviderError('Binary write stream aborted.');
        }
        let transientChunk: Uint8Array | null = null;
        let copy: Uint8Array;
        if (typeof rawChunk === 'string') {
          const buf = Buffer.from(rawChunk, 'utf8');
          transientChunk = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
          copy = new Uint8Array(transientChunk.byteLength);
          try {
            copy.set(transientChunk);
          } finally {
            zeroizeBuffer(transientChunk);
          }
        } else {
          const view = new Uint8Array(rawChunk.buffer, rawChunk.byteOffset, rawChunk.byteLength);
          copy = new Uint8Array(view.byteLength);
          copy.set(view);
        }

        totalBytes += copy.byteLength;
        if (totalBytes > this.maxBinarySizeBytes) {
          zeroizeBuffer(copy);
          throw new PolicyViolationError(
            `Binary entry '${logicalId}' exceeds maximum allowed size of ${this.maxBinarySizeBytes} bytes.`
          );
        }
        chunks.push(copy);
      }

      payload = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        payload.set(chunk, offset);
        offset += chunk.byteLength;
        zeroizeBuffer(chunk);
      }
      chunks.length = 0;

      const ciphertext = await this.cryptoProvider.encrypt(payload, recipients);
      await this.writeFileAtomic(targetPath, ciphertext);

      if (this.autoCommit) {
        const message = this.includePathsInCommitMessage
          ? `Update binary ${logicalId}`
          : 'void: update binary';
        await this.activeVcsAdapter.commit(this.repoPath, message);
      }
    } finally {
      for (const chunk of chunks) {
        zeroizeBuffer(chunk);
      }
      zeroizeBuffer(payload);
    }
  }

  /**
   * Commit accumulated changes after a batch write sequence (when `autoCommit: false`).
   */
  async commitBatch(message: string = 'void: update entry'): Promise<void> {
    await this.activeVcsAdapter.commit(this.repoPath, message);
  }

  async sync(): Promise<void> {
    const result = await this.activeVcsAdapter.sync(this.repoPath);
    if (!result.ok) {
      throw new VcsSyncError(result.message || `VCS sync failed (${result.kind}).`);
    }
  }

  async getRecipients(): Promise<RecipientInfo[]> {
    const recipientsPath = await this.resolveSafePath(AGE_RECIPIENTS_FILENAME);
    try {
      const recipients = await this.cryptoProvider.readRecipients(recipientsPath);
      this.cachedRecipients = recipients.map((r) => ({ ...r }));
      return recipients;
    } catch (err) {
      if (isErrnoCode(err, 'ENOENT')) {
        this.cachedRecipients = [];
        return [];
      }
      throw err;
    }
  }

  purgeVolatileState(): void {
    this.cachedIdentity = null;
    this.cachedRecipients = null;
    this.cryptoProvider.clearCache();
  }

  private async requireRecipients(): Promise<RecipientInfo[]> {
    const recipients = await this.getRecipients();
    if (recipients.length === 0) {
      throw new CryptoProviderError(
        `No valid recipients found in ${AGE_RECIPIENTS_FILENAME}. Add at least one age recipient before writing.`
      );
    }
    return recipients;
  }

  private async resolveIdentity(ctx: AccessContext): Promise<IdentityRef> {
    if (this.resolveIdentityFn) {
      const resolved = await this.resolveIdentityFn(ctx);
      if (resolved.id.trim().toLowerCase().startsWith('plugin:')) {
        throw new CryptoProviderError(
          `Synthetic plugin reference '${resolved.id}' is not a usable age identity file.`
        );
      }
      this.cachedIdentity = resolved;
      return resolved;
    }
    if (this.cachedIdentity) {
      return this.cachedIdentity;
    }
    const identities = await this.cryptoProvider.listIdentities();
    const usable = identities.filter(
      (ref) => !ref.id.trim().toLowerCase().startsWith('plugin:')
    );
    if (usable.length === 0) {
      throw new CryptoProviderError(
        'No usable age identity file configured for decryption. Configure identityPaths with a real identity or plugin stub file.'
      );
    }
    this.cachedIdentity = usable[0];
    return usable[0];
  }

  private validateAttachmentRef(rawRef: string): string {
    if (typeof rawRef !== 'string' || rawRef.length === 0) {
      throw new PolicyViolationError('Attachment reference must be a non-empty string.');
    }
    const baseRef = rawRef.toLowerCase().endsWith('.bin.age')
      ? rawRef.slice(0, -'.bin.age'.length)
      : rawRef;
    this.sanitizeLogicalId(baseRef);
    return rawRef;
  }

  private sanitizeLogicalId(rawId: string): string {
    if (typeof rawId !== 'string' || rawId.length === 0) {
      throw new VaultError('Entry ID must be a non-empty string.', 'INVALID_ENTRY_PATH');
    }
    if (rawId.includes('\0') || rawId.includes('\\') || rawId.includes(':')) {
      throw new PolicyViolationError(`Invalid characters in entry path: ${rawId}`);
    }
    if (path.isAbsolute(rawId) || /^[a-zA-Z]:/.test(rawId) || rawId.startsWith('/')) {
      throw new PolicyViolationError(`Absolute entry paths are not allowed: ${rawId}`);
    }
    if (rawId.endsWith('/')) {
      throw new PolicyViolationError(`Entry path must not end with '/': ${rawId}`);
    }

    const segments = rawId.split('/');
    for (const segment of segments) {
      if (segment.length === 0 || segment === '.' || segment === '..') {
        throw new PolicyViolationError(`Invalid path segment in entry path: ${rawId}`);
      }
      if (isReservedSegment(segment)) {
        throw new PolicyViolationError(`Reserved path segment in entry path: ${rawId}`);
      }
      let decoded: string;
      try {
        decoded = decodeURIComponent(segment);
      } catch (err) {
        throw new PolicyViolationError(`Malformed URI encoding in entry path: ${rawId}`, err);
      }
      if (
        decoded === '.' ||
        decoded === '..' ||
        decoded.includes('/') ||
        decoded.includes('\\') ||
        decoded.includes('\0') ||
        decoded.includes(':') ||
        /^[a-zA-Z]:/.test(decoded) ||
        isReservedSegment(decoded)
      ) {
        throw new PolicyViolationError(`Path traversal or reserved segment detected in entry path: ${rawId}`);
      }
    }

    const normalized = segments.join('/');
    const lower = normalized.toLowerCase();
    if (lower.endsWith('.bin') || lower.endsWith('.age')) {
      throw new PolicyViolationError(
        `Entry ID must not end with '.bin' or '.age' to prevent attachment collisions: ${rawId}`
      );
    }

    return normalized;
  }

  private async getRepoRealPath(): Promise<string> {
    try {
      return await this.fsDeps.realpath(this.repoPath);
    } catch {
      return this.repoPath;
    }
  }

  private async resolveSafePath(relativePosix: string): Promise<string> {
    if (
      typeof relativePosix !== 'string' ||
      relativePosix.length === 0 ||
      relativePosix.includes('\0') ||
      relativePosix.includes('\\') ||
      path.isAbsolute(relativePosix) ||
      /^[a-zA-Z]:/.test(relativePosix)
    ) {
      throw new PolicyViolationError(`Unsafe path rejected: ${relativePosix}`);
    }

    const resolved = path.resolve(this.repoPath, ...relativePosix.split('/'));
    if (!isPathInsideRoot(this.repoPath, resolved)) {
      throw new PolicyViolationError(`Path escapes repository root: ${relativePosix}`);
    }

    const repoRealPath = await this.getRepoRealPath();
    await this.assertNoSymlinkEscape(resolved, repoRealPath);
    return resolved;
  }

  private async assertNoSymlinkEscape(targetPath: string, repoRealPath: string): Promise<void> {
    let current = targetPath;
    while (isPathInsideRoot(this.repoPath, current)) {
      try {
        const lst = await this.fsDeps.lstat(current);
        if (lst.isSymbolicLink()) {
          let real: string;
          try {
            real = await this.fsDeps.realpath(current);
          } catch (err) {
            if (isErrnoCode(err, 'ENOENT')) {
              throw new PolicyViolationError(`Dangling symlink rejected: ${current}`, err);
            }
            throw err;
          }
          if (!isPathInsideRoot(repoRealPath, real)) {
            throw new PolicyViolationError(`Symlink escapes repository root: ${current}`);
          }
          break;
        }
        const real = await this.fsDeps.realpath(current);
        if (!isPathInsideRoot(repoRealPath, real)) {
          throw new PolicyViolationError(`Resolved path escapes repository root: ${current}`);
        }
        break;
      } catch (err) {
        if (err instanceof PolicyViolationError) {
          throw err;
        }
        if (isErrnoCode(err, 'ENOENT')) {
          const parent = path.dirname(current);
          if (parent === current) break;
          current = parent;
          continue;
        }
        throw err;
      }
    }
  }

  private async walkDirectory(
    dirPath: string,
    repoRealPath: string,
    prefix: string,
    onFile: (relPosix: string, fullPath: string) => Promise<void>
  ): Promise<void> {
    let dirents: Dirent[];
    try {
      dirents = await this.fsDeps.readdir(dirPath);
    } catch (err) {
      if (isErrnoCode(err, 'ENOENT')) {
        return;
      }
      throw err;
    }

    for (const dirent of dirents) {
      const name = dirent.name;
      if (isReservedSegment(name)) {
        continue;
      }

      const fullPath = path.join(dirPath, name);
      const relPosix = prefix ? `${prefix}/${name}` : name;

      try {
        const real = await this.fsDeps.realpath(fullPath);
        if (!isPathInsideRoot(repoRealPath, real)) {
          continue;
        }
      } catch {
        continue;
      }

      if (dirent.isDirectory()) {
        await this.walkDirectory(fullPath, repoRealPath, relPosix, onFile);
      } else if (dirent.isFile()) {
        await onFile(relPosix, fullPath);
      }
    }
  }

  private async writeFileAtomic(targetPath: string, data: Uint8Array): Promise<void> {
    const dir = path.dirname(targetPath);
    await this.fsDeps.mkdir(dir, { recursive: true });
    const tmpPath = `${targetPath}.tmp.${process.pid}.${randomBytes(8).toString('hex')}`;
    try {
      await this.fsDeps.writeFile(tmpPath, data);
      await this.fsDeps.rename(tmpPath, targetPath);
    } catch (err) {
      try {
        await this.fsDeps.unlink(tmpPath);
      } catch {
        // Best-effort cleanup.
      }
      throw err;
    }
  }
}
