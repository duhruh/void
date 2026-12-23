import { randomUUID } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';
import { Readable } from 'stream';
import {
  CryptoProviderError,
  EntryNotFoundError,
  PolicyViolationError,
  VaultError,
} from '../core/errors';
import type {
  AccessContext,
  BrokerPolicy,
  CryptoProvider,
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
  createDefaultDenyPolicy,
  createEmptyVoidNativeIndex,
  isPolicyEscalation,
  mergeVoidNativeIndices,
  type IndexMergeConflict,
  type PolicyEscalation,
  type VoidNativeIndex,
  type VoidNativeIndexEntry,
} from './voidNativeIndexMerge';

export const VOID_NATIVE_FORMAT = 'void-native' as const;
export const VOID_NATIVE_VERSION = 1 as const;
export const DEFAULT_MAX_BINARY_SIZE_BYTES = 50 * 1024 * 1024; // 50 MiB
export const DEFAULT_CRYPTO_SUITE = 'age-mlkem768-x25519';

const VAULT_HEADER_FILE = 'vault.json';
const INDEX_FILE = 'index.age';
const ENTRIES_DIR = 'entries';
const BLOBS_DIR = 'blobs';

const OPAQUE_COMMIT_MESSAGES = {
  init: 'void: init vault',
  put: 'void: update entry',
  delete: 'void: remove entry',
  binary: 'void: update binary',
  sync: 'void: sync index',
  policy: 'void: update policy',
} as const;

const OPAQUE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface VoidNativeRecipientHeader {
  id: string;
  kind: RecipientInfo['kind'];
  isPostQuantum?: boolean;
  isHardwareBacked?: boolean;
}

export interface VoidNativeVaultHeader {
  format: typeof VOID_NATIVE_FORMAT;
  version: typeof VOID_NATIVE_VERSION;
  cryptoSuite: string;
  recipients: VoidNativeRecipientHeader[];
  createdAt: number;
}

export interface VoidNativeEntryPayload {
  version: 1;
  uuid: string;
  path: string;
  type: EntryType;
  tags: string[];
  updatedAt: number;
  secret: string;
  metadata: Record<string, string>;
  body: string;
  attachmentRef?: string;
  blobUuid?: string;
  policy?: BrokerPolicy;
  conflictOf?: string;
  conflictReason?: string;
}

export interface VoidNativeBackendOptions {
  id: string;
  repoPath: string;
  cryptoProvider: CryptoProvider;
  vcsAdapter: VcsSyncAdapter;
  resolveIdentity?: (ctx: AccessContext) => Promise<IdentityRef> | IdentityRef;
  getRecipients?: () => Promise<RecipientInfo[]> | RecipientInfo[];
  preferredVcs?: VcsKind;
  deviceId?: string;
  generateUuid?: () => string;
  maxBinarySizeBytes?: number;
  cryptoSuite?: string;
  readRevisionIndex?: (
    revision: 'base' | 'local' | 'remote'
  ) => Promise<VoidNativeIndex | Uint8Array | null>;
  localTrustedPolicies?: Record<string, BrokerPolicy>;
  now?: () => number;
}

function assertOpaqueUuid(uuid: string): string {
  if (typeof uuid !== 'string' || !OPAQUE_UUID_RE.test(uuid)) {
    throw new VaultError(
      `Invalid opaque entry identifier: expected UUID format, got '${uuid}'.`,
      'INVALID_OPAQUE_ID'
    );
  }
  return uuid.toLowerCase();
}

function isOpaqueUuid(value: string | undefined): value is string {
  return typeof value === 'string' && OPAQUE_UUID_RE.test(value);
}

function zeroize(buf: Uint8Array | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

function clonePolicy(policy: BrokerPolicy): BrokerPolicy {
  return {
    ...policy,
    allowed_hosts: [...policy.allowed_hosts],
  };
}

function isEnoent(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as NodeJS.ErrnoException).code === 'ENOENT'
  );
}

async function writeFileAtomic(targetPath: string, data: Uint8Array | string): Promise<void> {
  const dir = path.dirname(targetPath);
  await fs.mkdir(dir, { recursive: true });
  const tmpPath = `${targetPath}.tmp`;
  try {
    await fs.writeFile(tmpPath, data, { mode: 0o600 });
    await fs.rename(tmpPath, targetPath);
  } catch (err) {
    try {
      await fs.unlink(tmpPath);
    } catch (unlinkErr) {
      if (!isEnoent(unlinkErr)) {
        // Preserve original write/rename error
      }
    }
    throw err;
  }
}

async function unlinkIfExists(targetPath: string): Promise<void> {
  try {
    await fs.unlink(targetPath);
  } catch (err) {
    if (!isEnoent(err)) {
      throw err;
    }
  }
}

function toPublicRecipientHeader(recipient: RecipientInfo): VoidNativeRecipientHeader {
  return {
    id: recipient.id,
    kind: recipient.kind,
    ...(recipient.isPostQuantum !== undefined ? { isPostQuantum: recipient.isPostQuantum } : {}),
    ...(recipient.isHardwareBacked !== undefined
      ? { isHardwareBacked: recipient.isHardwareBacked }
      : {}),
  };
}

function validateVaultHeader(parsed: unknown): VoidNativeVaultHeader {
  if (typeof parsed !== 'object' || parsed === null) {
    throw new VaultError('Invalid vault.json header: expected JSON object.', 'INVALID_VAULT_FORMAT');
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.format !== VOID_NATIVE_FORMAT || obj.version !== VOID_NATIVE_VERSION) {
    throw new VaultError(
      `Unsupported vault format or version in vault.json.`,
      'INVALID_VAULT_FORMAT'
    );
  }
  if (typeof obj.cryptoSuite !== 'string' || !Array.isArray(obj.recipients)) {
    throw new VaultError('Malformed vault.json header fields.', 'INVALID_VAULT_FORMAT');
  }
  const recipients: VoidNativeRecipientHeader[] = obj.recipients.map((r) => {
    if (typeof r !== 'object' || r === null) {
      throw new VaultError('Malformed recipient entry in vault.json.', 'INVALID_VAULT_FORMAT');
    }
    const rec = r as Record<string, unknown>;
    if (typeof rec.id !== 'string' || typeof rec.kind !== 'string') {
      throw new VaultError('Malformed recipient entry in vault.json.', 'INVALID_VAULT_FORMAT');
    }
    return {
      id: rec.id,
      kind: rec.kind as RecipientInfo['kind'],
      ...(typeof rec.isPostQuantum === 'boolean' ? { isPostQuantum: rec.isPostQuantum } : {}),
      ...(typeof rec.isHardwareBacked === 'boolean'
        ? { isHardwareBacked: rec.isHardwareBacked }
        : {}),
    };
  });

  return {
    format: VOID_NATIVE_FORMAT,
    version: VOID_NATIVE_VERSION,
    cryptoSuite: obj.cryptoSuite,
    recipients,
    createdAt: typeof obj.createdAt === 'number' ? obj.createdAt : 0,
  };
}

function validateIndex(parsed: unknown): VoidNativeIndex {
  if (typeof parsed !== 'object' || parsed === null) {
    throw new VaultError('Invalid decrypted index.age payload.', 'INVALID_INDEX_FORMAT');
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj.version !== 1 ||
    typeof obj.entries !== 'object' ||
    obj.entries === null ||
    typeof obj.tombstones !== 'object' ||
    obj.tombstones === null
  ) {
    throw new VaultError('Invalid or unsupported index.age schema version.', 'INVALID_INDEX_FORMAT');
  }
  return obj as unknown as VoidNativeIndex;
}

function validateEntryPayload(parsed: unknown): VoidNativeEntryPayload {
  if (typeof parsed !== 'object' || parsed === null) {
    throw new VaultError('Invalid decrypted entry payload.', 'INVALID_ENTRY_FORMAT');
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== 1 || typeof obj.uuid !== 'string' || typeof obj.path !== 'string') {
    throw new VaultError('Invalid or unsupported entry payload schema.', 'INVALID_ENTRY_FORMAT');
  }
  return obj as unknown as VoidNativeEntryPayload;
}

export class VoidNativeBackend implements VaultBackend {
  readonly id: string;
  readonly kind = 'void-native' as const;
  readonly supportsEncryptedIndex = true as const;
  readonly supportsNativePQ = true as const;

  private readonly repoPath: string;
  private readonly cryptoProvider: CryptoProvider;
  private readonly vcsAdapter: VcsSyncAdapter;
  private readonly resolveIdentityFn?: (ctx: AccessContext) => Promise<IdentityRef> | IdentityRef;
  private readonly getRecipientsFn?: () => Promise<RecipientInfo[]> | RecipientInfo[];
  private readonly preferredVcs: VcsKind;
  private readonly deviceId?: string;
  private readonly generateUuid: () => string;
  private readonly maxBinarySizeBytes: number;
  private readonly cryptoSuite: string;
  private readonly readRevisionIndex?: (
    revision: 'base' | 'local' | 'remote'
  ) => Promise<VoidNativeIndex | Uint8Array | null>;
  private readonly now: () => number;

  private cachedIndex: VoidNativeIndex | null = null;
  private readonly trustedPolicies = new Map<string, BrokerPolicy>();
  private readonly pendingPolicyEscalations = new Map<string, PolicyEscalation>();
  private lastMergeConflicts: IndexMergeConflict[] = [];
  private readonly activeBuffers = new Set<Uint8Array>();

  constructor(options: VoidNativeBackendOptions) {
    this.id = options.id;
    this.repoPath = options.repoPath;
    this.cryptoProvider = options.cryptoProvider;
    this.vcsAdapter = options.vcsAdapter;
    this.resolveIdentityFn = options.resolveIdentity;
    this.getRecipientsFn = options.getRecipients;
    this.preferredVcs = options.preferredVcs ?? 'jj';
    this.deviceId = options.deviceId;
    this.generateUuid = options.generateUuid ?? (() => randomUUID());
    this.maxBinarySizeBytes = options.maxBinarySizeBytes ?? DEFAULT_MAX_BINARY_SIZE_BYTES;
    this.cryptoSuite = options.cryptoSuite ?? DEFAULT_CRYPTO_SUITE;
    this.readRevisionIndex = options.readRevisionIndex;
    this.now = options.now ?? (() => Date.now());

    if (options.localTrustedPolicies) {
      for (const [uuid, policy] of Object.entries(options.localTrustedPolicies)) {
        this.trustedPolicies.set(uuid.toLowerCase(), clonePolicy(policy));
      }
    }
  }

  /**
   * Initializes a new VoidNative vault directory layout, public `vault.json`,
   * encrypted empty `index.age`, and VCS repository (defaulting to `jj`).
   */
  async init(options?: VcsInitOptions): Promise<void> {
    await fs.mkdir(this.entriesDirPath(), { recursive: true });
    await fs.mkdir(this.blobsDirPath(), { recursive: true });

    const recipients = await this.resolveWriteRecipients();
    const header: VoidNativeVaultHeader = {
      format: VOID_NATIVE_FORMAT,
      version: VOID_NATIVE_VERSION,
      cryptoSuite: this.cryptoSuite,
      recipients: recipients.map(toPublicRecipientHeader),
      createdAt: this.now(),
    };

    await writeFileAtomic(this.headerPath(), `${JSON.stringify(header, null, 2)}\n`);

    const emptyIndex = createEmptyVoidNativeIndex(this.now());
    await this.writeEncryptedIndex(emptyIndex, recipients);
    this.cachedIndex = emptyIndex;

    const initOpts: VcsInitOptions = {
      preferredVcs: options?.preferredVcs ?? this.preferredVcs,
      ...(options?.defaultBranch !== undefined ? { defaultBranch: options.defaultBranch } : {}),
    };
    await this.vcsAdapter.init(this.repoPath, initOpts);
    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.init);
  }

  async list(): Promise<VaultEntrySummary[]> {
    const index = await this.loadIndex({});
    return Object.values(index.entries).map((entry) => ({
      id: entry.uuid,
      path: entry.path,
      type: entry.type,
      tags: [...entry.tags],
      updatedAt: entry.updatedAt,
      brokerable: entry.brokerable,
      vaultId: this.id,
    }));
  }

  async get(id: string, ctx: AccessContext): Promise<VaultEntry> {
    const index = await this.loadIndex(ctx);
    const uuid = this.resolveEntryUuid(index, id);
    if (!uuid) {
      throw new EntryNotFoundError(id, this.id);
    }
    const indexEntry = index.entries[uuid];
    const payload = await this.readEncryptedEntry(uuid, ctx);

    const activePolicy = this.resolveActivePolicy(uuid, indexEntry, payload);

    return {
      id: uuid,
      path: indexEntry.path,
      type: indexEntry.type,
      tags: [...indexEntry.tags],
      updatedAt: indexEntry.updatedAt,
      brokerable: Boolean(activePolicy ? activePolicy.brokerable : indexEntry.brokerable),
      vaultId: this.id,
      secret: payload.secret,
      metadata: { ...payload.metadata },
      body: payload.body,
      ...(payload.attachmentRef !== undefined ? { attachmentRef: payload.attachmentRef } : {}),
      ...(activePolicy !== undefined ? { policy: clonePolicy(activePolicy) } : {}),
    };
  }

  async put(entry: VaultEntry, ctx: AccessContext): Promise<void> {
    const index = await this.loadIndex(ctx);
    const now = this.now();

    let uuid: string;
    if (isOpaqueUuid(entry.id)) {
      uuid = entry.id.toLowerCase();
    } else {
      const existingByIdOrPath =
        (entry.id ? this.resolveEntryUuid(index, entry.id) : null) ??
        (entry.path ? this.resolveEntryUuid(index, entry.path) : null);
      uuid = existingByIdOrPath ?? assertOpaqueUuid(this.generateUuid());
    }
    assertOpaqueUuid(uuid);

    const existing = index.entries[uuid];
    const recipients = await this.resolveWriteRecipients();
    const updatedAt = typeof entry.updatedAt === 'number' && entry.updatedAt > 0 ? entry.updatedAt : now;

    const payload: VoidNativeEntryPayload = {
      version: 1,
      uuid,
      path: entry.path,
      type: entry.type,
      tags: [...entry.tags],
      updatedAt,
      secret: entry.secret,
      metadata: { ...entry.metadata },
      body: entry.body,
      ...(entry.attachmentRef !== undefined ? { attachmentRef: entry.attachmentRef } : {}),
      ...(existing?.blobUuid !== undefined ? { blobUuid: existing.blobUuid } : {}),
      ...(entry.policy !== undefined ? { policy: clonePolicy(entry.policy) } : {}),
    };

    await this.writeEncryptedEntry(uuid, payload, recipients);

    const nextIndexEntry: VoidNativeIndexEntry = {
      uuid,
      path: entry.path,
      type: entry.type,
      tags: [...entry.tags],
      updatedAt,
      brokerable: entry.policy ? entry.policy.brokerable : Boolean(entry.brokerable),
      ...(entry.policy !== undefined ? { policy: clonePolicy(entry.policy) } : {}),
      ...(existing?.blobUuid !== undefined ? { blobUuid: existing.blobUuid } : {}),
      ...(this.deviceId !== undefined ? { deviceId: this.deviceId } : {}),
    };

    index.entries[uuid] = nextIndexEntry;
    delete index.tombstones[uuid];
    index.updatedAt = Math.max(index.updatedAt, updatedAt, now);

    if (entry.policy !== undefined) {
      this.trustedPolicies.set(uuid, clonePolicy(entry.policy));
    } else if (!entry.brokerable) {
      this.trustedPolicies.delete(uuid);
    } else {
      this.trustedPolicies.set(uuid, {
        ...createDefaultDenyPolicy(),
        brokerable: true,
      });
    }
    this.pendingPolicyEscalations.delete(uuid);

    await this.writeEncryptedIndex(index, recipients);
    this.cachedIndex = index;

    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.put);
  }

  async delete(id: string, ctx: AccessContext): Promise<void> {
    const index = await this.loadIndex(ctx);
    const uuid = this.resolveEntryUuid(index, id);
    if (!uuid) {
      throw new EntryNotFoundError(id, this.id);
    }
    assertOpaqueUuid(uuid);

    const existing = index.entries[uuid];
    await unlinkIfExists(this.entryPath(uuid));

    if (existing.blobUuid !== undefined) {
      const blobUuid = assertOpaqueUuid(existing.blobUuid);
      await unlinkIfExists(this.blobPath(blobUuid));
    }

    const deletedAt = this.now();
    delete index.entries[uuid];
    index.tombstones[uuid] = {
      uuid,
      deletedAt,
      ...(this.deviceId !== undefined ? { deviceId: this.deviceId } : {}),
    };
    index.updatedAt = Math.max(index.updatedAt, deletedAt);

    this.pendingPolicyEscalations.delete(uuid);
    this.trustedPolicies.delete(uuid);

    const recipients = await this.resolveWriteRecipients();
    await this.writeEncryptedIndex(index, recipients);
    this.cachedIndex = index;

    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.delete);
  }

  async readBinaryStream(id: string, ctx: AccessContext): Promise<NodeJS.ReadableStream> {
    const index = await this.loadIndex(ctx);
    const uuid = this.resolveEntryUuid(index, id);
    if (!uuid) {
      throw new EntryNotFoundError(id, this.id);
    }

    const indexEntry = index.entries[uuid];
    let blobUuid = indexEntry.blobUuid;
    if (!blobUuid) {
      const payload = await this.readEncryptedEntry(uuid, ctx);
      blobUuid = payload.blobUuid;
    }
    if (!blobUuid) {
      throw new EntryNotFoundError(`binary:${id}`, this.id);
    }
    const safeBlobUuid = assertOpaqueUuid(blobUuid);

    const ciphertext = await fs.readFile(this.blobPath(safeBlobUuid));
    const identity = await this.resolveIdentity(ctx);
    const plaintext = await this.cryptoProvider.decrypt(ciphertext, identity, ctx);

    if (plaintext.byteLength > this.maxBinarySizeBytes) {
      zeroize(plaintext);
      throw new PolicyViolationError(
        `Binary attachment exceeds maximum allowed size (${this.maxBinarySizeBytes} bytes).`
      );
    }

    this.activeBuffers.add(plaintext);
    const activeBuffers = this.activeBuffers;
    let offset = 0;
    const chunkSize = 64 * 1024;
    let zeroized = false;

    const cleanup = (): void => {
      if (!zeroized) {
        zeroize(plaintext);
        activeBuffers.delete(plaintext);
        zeroized = true;
      }
    };

    const stream = new Readable({
      read() {
        try {
          if (zeroized || offset >= plaintext.byteLength) {
            cleanup();
            this.push(null);
            return;
          }
          const end = Math.min(offset + chunkSize, plaintext.byteLength);
          const chunk = Buffer.from(plaintext.subarray(offset, end));
          offset = end;
          this.push(chunk);
          if (offset >= plaintext.byteLength) {
            cleanup();
            this.push(null);
          }
        } catch (err) {
          cleanup();
          this.destroy(err instanceof Error ? err : new Error(String(err)));
        }
      },
      destroy(err, callback) {
        cleanup();
        callback(err);
      },
    });

    return stream;
  }

  async writeBinaryStream(
    id: string,
    stream: NodeJS.ReadableStream,
    ctx: AccessContext
  ): Promise<void> {
    const index = await this.loadIndex(ctx);
    const uuid = this.resolveEntryUuid(index, id);
    if (!uuid) {
      throw new EntryNotFoundError(id, this.id);
    }
    assertOpaqueUuid(uuid);

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let combined: Buffer | null = null;

    try {
      for await (const rawChunk of stream) {
        const chunkValue: unknown = rawChunk;
        const buf = Buffer.isBuffer(chunkValue)
          ? chunkValue
          : chunkValue instanceof Uint8Array
            ? Buffer.from(chunkValue)
            : Buffer.from(String(chunkValue), 'utf8');
        totalBytes += buf.byteLength;
        if (totalBytes > this.maxBinarySizeBytes) {
          chunks.push(buf);
          throw new PolicyViolationError(
            `Binary attachment exceeds maximum allowed size (${this.maxBinarySizeBytes} bytes).`
          );
        }
        chunks.push(buf);
      }

      combined = Buffer.concat(chunks, totalBytes);
      this.activeBuffers.add(combined);

      const existing = index.entries[uuid];
      const blobUuid = assertOpaqueUuid(existing.blobUuid ?? this.generateUuid());
      const recipients = await this.resolveWriteRecipients();
      const ciphertext = await this.cryptoProvider.encrypt(combined, recipients);

      await writeFileAtomic(this.blobPath(blobUuid), ciphertext);

      const now = this.now();
      existing.blobUuid = blobUuid;
      existing.updatedAt = Math.max(existing.updatedAt, now);
      index.updatedAt = Math.max(index.updatedAt, now);

      await this.writeEncryptedIndex(index, recipients);
      this.cachedIndex = index;

      await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.binary);
    } finally {
      for (const chunk of chunks) {
        zeroize(chunk);
      }
      if (combined) {
        zeroize(combined);
        this.activeBuffers.delete(combined);
      }
    }
  }

  async sync(): Promise<void> {
    let preSyncLocalIndex: VoidNativeIndex | null = null;
    if (this.cachedIndex) {
      preSyncLocalIndex = structuredClone(this.cachedIndex);
    } else {
      try {
        preSyncLocalIndex = await this.readIndexFromDisk({});
      } catch (err) {
        if (!isEnoent(err)) {
          // Leave null if unreadable before sync
        }
      }
    }

    await this.vcsAdapter.sync(this.repoPath);

    let baseIndex: VoidNativeIndex | null = null;
    let localIndex: VoidNativeIndex | null = preSyncLocalIndex;
    let remoteIndex: VoidNativeIndex | null = null;

    if (this.readRevisionIndex) {
      baseIndex = await this.loadRevisionIndex('base');
      const revLocal = await this.loadRevisionIndex('local');
      if (revLocal) {
        localIndex = revLocal;
      }
      remoteIndex = await this.loadRevisionIndex('remote');
    } else {
      this.cachedIndex = null;
      remoteIndex = await this.readIndexFromDisk({});
    }

    if (!remoteIndex) {
      this.cachedIndex = localIndex;
      return;
    }

    if (!localIndex) {
      localIndex = createEmptyVoidNativeIndex(0);
    }

    const trustedSnapshot: Record<string, BrokerPolicy> = {};
    for (const [uuid, policy] of this.trustedPolicies.entries()) {
      trustedSnapshot[uuid] = clonePolicy(policy);
    }

    const mergeResult = mergeVoidNativeIndices(baseIndex, localIndex, remoteIndex, {
      generateUuid: () => assertOpaqueUuid(this.generateUuid()),
      localTrustedPolicies: trustedSnapshot,
      now: this.now(),
    });

    this.lastMergeConflicts = mergeResult.conflicts;
    for (const escalation of mergeResult.pendingPolicyEscalations) {
      this.pendingPolicyEscalations.set(escalation.uuid, escalation);
    }

    await this.materializeConflictCopies(mergeResult.conflicts, mergeResult.merged);

    const needsWrite =
      mergeResult.changedFromLocal ||
      mergeResult.changedFromRemote ||
      mergeResult.conflicts.length > 0 ||
      mergeResult.pendingPolicyEscalations.length > 0;

    if (needsWrite) {
      const recipients = await this.resolveWriteRecipients();
      await this.writeEncryptedIndex(mergeResult.merged, recipients);
      this.cachedIndex = mergeResult.merged;
      await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.sync);
    } else {
      this.cachedIndex = mergeResult.merged;
    }
  }

  async getRecipients(): Promise<RecipientInfo[]> {
    try {
      const raw = await fs.readFile(this.headerPath(), 'utf8');
      const header = validateVaultHeader(JSON.parse(raw));
      return header.recipients.map((r) => ({ ...r }));
    } catch (err) {
      if (isEnoent(err) && this.getRecipientsFn) {
        return [...(await this.getRecipientsFn())];
      }
      throw err;
    }
  }

  purgeVolatileState(): void {
    this.cachedIndex = null;
    for (const buf of this.activeBuffers) {
      zeroize(buf);
    }
    this.activeBuffers.clear();
  }

  getPendingPolicyEscalations(): PolicyEscalation[] {
    return Array.from(this.pendingPolicyEscalations.values()).map((esc) => ({
      ...esc,
      ...(esc.previousPolicy !== undefined ? { previousPolicy: clonePolicy(esc.previousPolicy) } : {}),
      proposedPolicy: clonePolicy(esc.proposedPolicy),
      reasons: [...esc.reasons],
    }));
  }

  getLastMergeConflicts(): IndexMergeConflict[] {
    return this.lastMergeConflicts.map((c) => ({ ...c }));
  }

  async approvePolicyEscalation(uuid: string): Promise<void> {
    const normalized = assertOpaqueUuid(uuid);
    const escalation = this.pendingPolicyEscalations.get(normalized);
    if (!escalation) {
      throw new EntryNotFoundError(uuid, this.id);
    }

    const index = await this.loadIndex({});
    const entry = index.entries[normalized];
    if (!entry) {
      this.pendingPolicyEscalations.delete(normalized);
      throw new EntryNotFoundError(uuid, this.id);
    }

    const approved = clonePolicy(escalation.proposedPolicy);
    entry.policy = approved;
    entry.brokerable = approved.brokerable;
    entry.updatedAt = Math.max(entry.updatedAt, this.now());
    index.updatedAt = Math.max(index.updatedAt, entry.updatedAt);

    this.trustedPolicies.set(normalized, clonePolicy(approved));
    this.pendingPolicyEscalations.delete(normalized);

    const recipients = await this.resolveWriteRecipients();
    await this.writeEncryptedIndex(index, recipients);
    this.cachedIndex = index;

    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.policy);
  }

  async rejectPolicyEscalation(uuid: string): Promise<void> {
    const normalized = assertOpaqueUuid(uuid);
    const escalation = this.pendingPolicyEscalations.get(normalized);
    if (!escalation) {
      throw new EntryNotFoundError(uuid, this.id);
    }

    const safePolicy = escalation.previousPolicy
      ? clonePolicy(escalation.previousPolicy)
      : createDefaultDenyPolicy();
    this.trustedPolicies.set(normalized, safePolicy);
    this.pendingPolicyEscalations.delete(normalized);
  }

  private headerPath(): string {
    return path.join(this.repoPath, VAULT_HEADER_FILE);
  }

  private indexPath(): string {
    return path.join(this.repoPath, INDEX_FILE);
  }

  private entriesDirPath(): string {
    return path.join(this.repoPath, ENTRIES_DIR);
  }

  private blobsDirPath(): string {
    return path.join(this.repoPath, BLOBS_DIR);
  }

  private entryPath(uuid: string): string {
    return path.join(this.entriesDirPath(), `${assertOpaqueUuid(uuid)}.age`);
  }

  private blobPath(blobUuid: string): string {
    return path.join(this.blobsDirPath(), `${assertOpaqueUuid(blobUuid)}.age`);
  }

  private resolveEntryUuid(index: VoidNativeIndex, idOrPath: string): string | null {
    const lower = idOrPath.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(index.entries, lower)) {
      return lower;
    }
    if (Object.prototype.hasOwnProperty.call(index.entries, idOrPath)) {
      return idOrPath;
    }
    for (const [uuid, entry] of Object.entries(index.entries)) {
      if (entry.path === idOrPath) {
        return uuid;
      }
    }
    return null;
  }

  private resolveActivePolicy(
    uuid: string,
    indexEntry: VoidNativeIndexEntry,
    payload: VoidNativeEntryPayload
  ): BrokerPolicy | undefined {
    if (this.pendingPolicyEscalations.has(uuid)) {
      return indexEntry.policy ?? createDefaultDenyPolicy();
    }
    if (this.trustedPolicies.has(uuid)) {
      return indexEntry.policy ?? this.trustedPolicies.get(uuid);
    }
    if (indexEntry.policy !== undefined) {
      return indexEntry.policy;
    }
    if (payload.policy !== undefined) {
      const reasons = isPolicyEscalation(undefined, payload.policy);
      if (reasons.length > 0) {
        return createDefaultDenyPolicy();
      }
      return payload.policy;
    }
    return undefined;
  }

  private async resolveIdentity(ctx: AccessContext): Promise<IdentityRef> {
    if (this.resolveIdentityFn) {
      return this.resolveIdentityFn(ctx);
    }
    const identities = await this.cryptoProvider.listIdentities();
    if (identities.length === 0) {
      throw new CryptoProviderError('No decryption identities available for VoidNativeBackend.');
    }
    return identities[0];
  }

  private async resolveWriteRecipients(): Promise<RecipientInfo[]> {
    if (this.getRecipientsFn) {
      const recs = await this.getRecipientsFn();
      if (recs.length > 0) {
        return [...recs];
      }
    }
    return this.getRecipients();
  }

  private async loadIndex(ctx: AccessContext): Promise<VoidNativeIndex> {
    if (this.cachedIndex) {
      return this.cachedIndex;
    }
    const index = await this.readIndexFromDisk(ctx);
    this.cachedIndex = index;
    return index;
  }

  private async readIndexFromDisk(ctx: AccessContext): Promise<VoidNativeIndex> {
    const ciphertext = await fs.readFile(this.indexPath());
    return this.decryptIndexBytes(ciphertext, ctx);
  }

  private async decryptIndexBytes(
    ciphertext: Uint8Array,
    ctx: AccessContext
  ): Promise<VoidNativeIndex> {
    const identity = await this.resolveIdentity(ctx);
    const plaintext = await this.cryptoProvider.decrypt(ciphertext, identity, ctx);
    try {
      const decoded = Buffer.from(plaintext).toString('utf8');
      return validateIndex(JSON.parse(decoded));
    } finally {
      zeroize(plaintext);
    }
  }

  private async loadRevisionIndex(
    revision: 'base' | 'local' | 'remote'
  ): Promise<VoidNativeIndex | null> {
    if (!this.readRevisionIndex) {
      return null;
    }
    const result = await this.readRevisionIndex(revision);
    if (result === null) {
      return null;
    }
    if (result instanceof Uint8Array) {
      return this.decryptIndexBytes(result, {});
    }
    return validateIndex(result);
  }

  private async writeEncryptedIndex(
    index: VoidNativeIndex,
    recipients: RecipientInfo[]
  ): Promise<void> {
    const encoded = Buffer.from(JSON.stringify(index), 'utf8');
    try {
      const ciphertext = await this.cryptoProvider.encrypt(encoded, recipients);
      await writeFileAtomic(this.indexPath(), ciphertext);
    } finally {
      zeroize(encoded);
    }
  }

  private async readEncryptedEntry(
    uuid: string,
    ctx: AccessContext
  ): Promise<VoidNativeEntryPayload> {
    const safeUuid = assertOpaqueUuid(uuid);
    const ciphertext = await fs.readFile(this.entryPath(safeUuid));
    const identity = await this.resolveIdentity(ctx);
    const plaintext = await this.cryptoProvider.decrypt(ciphertext, identity, ctx);
    try {
      const decoded = Buffer.from(plaintext).toString('utf8');
      return validateEntryPayload(JSON.parse(decoded));
    } finally {
      zeroize(plaintext);
    }
  }

  private async writeEncryptedEntry(
    uuid: string,
    payload: VoidNativeEntryPayload,
    recipients: RecipientInfo[]
  ): Promise<void> {
    const safeUuid = assertOpaqueUuid(uuid);
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8');
    try {
      const ciphertext = await this.cryptoProvider.encrypt(encoded, recipients);
      await writeFileAtomic(this.entryPath(safeUuid), ciphertext);
    } finally {
      zeroize(encoded);
    }
  }

  private async materializeConflictCopies(
    conflicts: IndexMergeConflict[],
    merged: VoidNativeIndex
  ): Promise<void> {
    for (const conflict of conflicts) {
      if (conflict.kind !== 'concurrent_edit' || !conflict.conflictUuid) {
        continue;
      }
      const conflictUuid = assertOpaqueUuid(conflict.conflictUuid);
      const originalUuid = assertOpaqueUuid(conflict.originalUuid);
      const conflictEntry = merged.entries[conflictUuid];
      if (!conflictEntry) {
        continue;
      }

      const targetPath = this.entryPath(conflictUuid);
      try {
        await fs.access(targetPath);
        continue;
      } catch (err) {
        if (!isEnoent(err)) {
          throw err;
        }
      }

      const originalPath = this.entryPath(originalUuid);
      try {
        const rawCiphertext = await fs.readFile(originalPath);
        await writeFileAtomic(targetPath, rawCiphertext);
      } catch (err) {
        if (!isEnoent(err)) {
          throw err;
        }
      }
    }
  }
}
