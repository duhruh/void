import { randomUUID } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';
import { Readable } from 'stream';
import {
  CryptoProviderError,
  EntryNotFoundError,
  PolicyViolationError,
  UnsupportedOperationError,
  VaultError,
  VcsSyncError,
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
  OPAQUE_UUID_RE,
  computeEntryPayloadHash,
  createDefaultDenyPolicy,
  createEmptyVoidNativeIndex,
  isPolicyEscalation,
  isValidBrokerPolicy,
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
const AGE_CIPHERTEXT_OVERHEAD_BYTES = 128 * 1024; // Generous allowance for age headers/MACs
const ATOMIC_RENAME_MAX_RETRIES = 3;
const ATOMIC_RENAME_RETRY_DELAY_MS = 20;

const OPAQUE_COMMIT_MESSAGES = {
  init: 'void: init vault',
  put: 'void: update entry',
  delete: 'void: remove entry',
  move: 'void: move entry',
  binary: 'void: update binary',
  sync: 'void: sync index',
  policy: 'void: update policy',
} as const;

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
  totpUri?: string;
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
  fallbackVcsAdapter?: VcsSyncAdapter;
  resolveIdentity?: (ctx: AccessContext) => Promise<IdentityRef> | IdentityRef;
  getRecipients?: () => Promise<RecipientInfo[]> | RecipientInfo[];
  preferredVcs?: VcsKind;
  autoCommit?: boolean;
  deviceId?: string;
  generateUuid?: () => string;
  maxBinarySizeBytes?: number;
  cryptoSuite?: string;
  readRevisionIndex?: (
    revision: 'base' | 'local' | 'remote'
  ) => Promise<VoidNativeIndex | Uint8Array | null>;
  readRevisionEntry?: (
    revision: 'base' | 'local' | 'remote',
    uuid: string
  ) => Promise<Uint8Array | null>;
  localTrustedPolicies?: Record<string, BrokerPolicy>;
  loadTrustedPolicies?: () =>
    | Promise<Record<string, BrokerPolicy>>
    | Record<string, BrokerPolicy>;
  saveTrustedPolicies?: (policies: Record<string, BrokerPolicy>) => Promise<void> | void;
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

function isTransientRenameError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null || !('code' in err)) {
    return false;
  }
  const code = (err as NodeJS.ErrnoException).code;
  return code === 'EPERM' || code === 'EBUSY' || code === 'EACCES';
}

function isVcsUnavailableError(err: unknown): boolean {
  let current: unknown = err;
  const seen = new Set<unknown>();
  while (current !== null && current !== undefined && !seen.has(current)) {
    seen.add(current);
    if (current instanceof UnsupportedOperationError) {
      return true;
    }
    if (typeof current === 'object') {
      const code = (current as { code?: unknown }).code;
      if (code === 'ENOENT' || code === 'UNSUPPORTED_OPERATION') {
        return true;
      }
      const message = (current as { message?: unknown }).message;
      if (
        typeof message === 'string' &&
        (/\bjj\b.*\b(not found|unavailable|not installed|enoent)\b/i.test(message) ||
          /command not found/i.test(message) ||
          /unsupported operation/i.test(message))
      ) {
        return true;
      }
      current = (current as { cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return false;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function writeFileAtomic(targetPath: string, data: Uint8Array | string): Promise<void> {
  const dir = path.dirname(targetPath);
  await fs.mkdir(dir, { recursive: true });
  const tmpPath = `${targetPath}.${randomUUID()}.tmp`;
  let handle: fs.FileHandle | null = null;
  try {
    handle = await fs.open(tmpPath, 'w', 0o600);
    await handle.writeFile(data);
    await handle.sync();
    await handle.close();
    handle = null;

    for (let attempt = 0; ; attempt += 1) {
      try {
        await fs.rename(tmpPath, targetPath);
        return;
      } catch (renameErr) {
        if (attempt < ATOMIC_RENAME_MAX_RETRIES && isTransientRenameError(renameErr)) {
          await delay(ATOMIC_RENAME_RETRY_DELAY_MS);
          continue;
        }
        throw renameErr;
      }
    }
  } catch (err) {
    if (handle) {
      try {
        await handle.close();
      } catch {
        // Preserve original write/sync/rename error
      }
    }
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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateIndex(parsed: unknown): VoidNativeIndex {
  if (!isPlainObject(parsed)) {
    throw new VaultError('Invalid decrypted index.age payload.', 'INVALID_INDEX_FORMAT');
  }
  if (
    parsed.version !== 1 ||
    !isPlainObject(parsed.entries) ||
    !isPlainObject(parsed.tombstones)
  ) {
    throw new VaultError('Invalid or unsupported index.age schema version.', 'INVALID_INDEX_FORMAT');
  }

  for (const [key, value] of Object.entries(parsed.entries)) {
    if (!OPAQUE_UUID_RE.test(key)) {
      throw new VaultError(
        `Invalid index entry key '${key}': expected UUID format.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (!isPlainObject(value)) {
      throw new VaultError(
        `Invalid index entry '${key}': expected object.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (
      typeof value.uuid !== 'string' ||
      !OPAQUE_UUID_RE.test(value.uuid) ||
      value.uuid.toLowerCase() !== key.toLowerCase()
    ) {
      throw new VaultError(
        `Invalid index entry '${key}': uuid mismatch or invalid format.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (
      typeof value.path !== 'string' ||
      typeof value.type !== 'string' ||
      !Array.isArray(value.tags) ||
      !value.tags.every((t) => typeof t === 'string') ||
      typeof value.updatedAt !== 'number' ||
      !Number.isFinite(value.updatedAt) ||
      typeof value.brokerable !== 'boolean'
    ) {
      throw new VaultError(
        `Invalid index entry '${key}': malformed required fields.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (
      value.blobUuid !== undefined &&
      (typeof value.blobUuid !== 'string' || !OPAQUE_UUID_RE.test(value.blobUuid))
    ) {
      throw new VaultError(
        `Invalid index entry '${key}': malformed blobUuid.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (
      value.conflictOf !== undefined &&
      (typeof value.conflictOf !== 'string' || !OPAQUE_UUID_RE.test(value.conflictOf))
    ) {
      throw new VaultError(
        `Invalid index entry '${key}': malformed conflictOf.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (value.conflictReason !== undefined && typeof value.conflictReason !== 'string') {
      throw new VaultError(
        `Invalid index entry '${key}': malformed conflictReason.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (value.payloadHash !== undefined && typeof value.payloadHash !== 'string') {
      throw new VaultError(
        `Invalid index entry '${key}': malformed payloadHash.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (value.payloadUnavailable !== undefined && typeof value.payloadUnavailable !== 'boolean') {
      throw new VaultError(
        `Invalid index entry '${key}': malformed payloadUnavailable.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (value.deviceId !== undefined && typeof value.deviceId !== 'string') {
      throw new VaultError(
        `Invalid index entry '${key}': malformed deviceId.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (value.policy !== undefined && !isValidBrokerPolicy(value.policy)) {
      throw new VaultError(
        `Invalid index entry '${key}': malformed BrokerPolicy.`,
        'INVALID_INDEX_FORMAT'
      );
    }
  }

  for (const [key, value] of Object.entries(parsed.tombstones)) {
    if (!OPAQUE_UUID_RE.test(key)) {
      throw new VaultError(
        `Invalid index tombstone key '${key}': expected UUID format.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (!isPlainObject(value)) {
      throw new VaultError(
        `Invalid index tombstone '${key}': expected object.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (
      typeof value.uuid !== 'string' ||
      !OPAQUE_UUID_RE.test(value.uuid) ||
      value.uuid.toLowerCase() !== key.toLowerCase() ||
      typeof value.deletedAt !== 'number' ||
      !Number.isFinite(value.deletedAt)
    ) {
      throw new VaultError(
        `Invalid index tombstone '${key}': malformed fields.`,
        'INVALID_INDEX_FORMAT'
      );
    }
    if (value.deviceId !== undefined && typeof value.deviceId !== 'string') {
      throw new VaultError(
        `Invalid index tombstone '${key}': malformed deviceId.`,
        'INVALID_INDEX_FORMAT'
      );
    }
  }

  return parsed as unknown as VoidNativeIndex;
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
  private vcsAdapter: VcsSyncAdapter;
  private readonly fallbackVcsAdapter?: VcsSyncAdapter;
  private readonly resolveIdentityFn?: (ctx: AccessContext) => Promise<IdentityRef> | IdentityRef;
  private readonly getRecipientsFn?: () => Promise<RecipientInfo[]> | RecipientInfo[];
  private readonly preferredVcs: VcsKind;
  private readonly autoCommit: boolean;
  private readonly deviceId?: string;
  private readonly generateUuid: () => string;
  private readonly maxBinarySizeBytes: number;
  private readonly cryptoSuite: string;
  private readonly readRevisionIndex?: (
    revision: 'base' | 'local' | 'remote'
  ) => Promise<VoidNativeIndex | Uint8Array | null>;
  private readonly readRevisionEntry?: (
    revision: 'base' | 'local' | 'remote',
    uuid: string
  ) => Promise<Uint8Array | null>;
  private readonly loadTrustedPoliciesFn?: () =>
    | Promise<Record<string, BrokerPolicy>>
    | Record<string, BrokerPolicy>;
  private readonly saveTrustedPoliciesFn?: (
    policies: Record<string, BrokerPolicy>
  ) => Promise<void> | void;
  private readonly now: () => number;

  private cachedIndex: VoidNativeIndex | null = null;
  private inFlightIndexLoad: Promise<VoidNativeIndex> | null = null;
  private readonly trustedPolicies = new Map<string, BrokerPolicy>();
  private trustedPoliciesLoaded = false;
  private trustedPoliciesLoadPromise: Promise<void> | null = null;
  private readonly pendingPolicyEscalations = new Map<string, PolicyEscalation>();
  private lastMergeConflicts: IndexMergeConflict[] = [];
  private readonly activeBuffers = new Set<Uint8Array>();
  private readonly activeStreamAborters = new Set<() => void>();

  constructor(options: VoidNativeBackendOptions) {
    this.id = options.id;
    this.repoPath = options.repoPath;
    this.cryptoProvider = options.cryptoProvider;
    this.vcsAdapter = options.vcsAdapter;
    this.fallbackVcsAdapter = options.fallbackVcsAdapter;
    this.resolveIdentityFn = options.resolveIdentity;
    this.getRecipientsFn = options.getRecipients;
    this.preferredVcs = options.preferredVcs ?? 'jj';
    this.autoCommit = options.autoCommit ?? true;
    this.deviceId = options.deviceId;
    this.generateUuid = options.generateUuid ?? (() => randomUUID());
    this.maxBinarySizeBytes = options.maxBinarySizeBytes ?? DEFAULT_MAX_BINARY_SIZE_BYTES;
    this.cryptoSuite = options.cryptoSuite ?? DEFAULT_CRYPTO_SUITE;
    this.readRevisionIndex = options.readRevisionIndex;
    this.readRevisionEntry = options.readRevisionEntry;
    this.loadTrustedPoliciesFn = options.loadTrustedPolicies;
    this.saveTrustedPoliciesFn = options.saveTrustedPolicies;
    this.now = options.now ?? (() => Date.now());

    if (options.localTrustedPolicies) {
      for (const [uuid, policy] of Object.entries(options.localTrustedPolicies)) {
        this.trustedPolicies.set(uuid.toLowerCase(), clonePolicy(policy));
      }
    }
  }

  /**
   * Initializes a new VoidNative vault directory layout, public `vault.json`,
   * encrypted empty `index.age`, and VCS repository (defaulting to `jj`, with
   * automatic fallback to `fallbackVcsAdapter` when `jj` is unavailable).
   */
  async init(options?: VcsInitOptions): Promise<void> {
    await this.ensureTrustedPoliciesLoaded();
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
    try {
      await this.vcsAdapter.init(this.repoPath, initOpts);
    } catch (err) {
      if (this.fallbackVcsAdapter && isVcsUnavailableError(err)) {
        await this.fallbackVcsAdapter.init(this.repoPath, {
          ...initOpts,
          preferredVcs: this.fallbackVcsAdapter.kind,
        });
        this.vcsAdapter = this.fallbackVcsAdapter;
      } else {
        throw err;
      }
    }
    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.init);
  }

  async list(): Promise<VaultEntrySummary[]> {
    await this.ensureTrustedPoliciesLoaded();
    const index = await this.loadIndex({});
    return Object.values(index.entries).map((entry) => {
      const activePolicy = this.resolveActivePolicy(entry.uuid, entry);
      return {
        id: entry.uuid,
        path: entry.path,
        type: entry.type,
        tags: [...entry.tags],
        updatedAt: entry.updatedAt,
        brokerable: activePolicy?.brokerable === true,
        vaultId: this.id,
      };
    });
  }

  async get(id: string, ctx: AccessContext): Promise<VaultEntry> {
    await this.ensureTrustedPoliciesLoaded();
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
      brokerable: activePolicy?.brokerable === true,
      vaultId: this.id,
      secret: payload.secret,
      metadata: { ...payload.metadata },
      body: payload.body,
      ...(payload.totpUri !== undefined ? { totpUri: payload.totpUri } : {}),
      ...(payload.attachmentRef !== undefined ? { attachmentRef: payload.attachmentRef } : {}),
      ...(activePolicy !== undefined ? { policy: clonePolicy(activePolicy) } : {}),
    };
  }

  async put(entry: VaultEntry, ctx: AccessContext): Promise<void> {
    await this.ensureTrustedPoliciesLoaded();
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
    const tombstone = index.tombstones[uuid];
    const recipients = await this.resolveWriteRecipients();
    const requestedUpdatedAt =
      typeof entry.updatedAt === 'number' && Number.isFinite(entry.updatedAt) && entry.updatedAt > 0
        ? entry.updatedAt
        : 0;
    const updatedAt = Math.max(requestedUpdatedAt, now, tombstone ? tombstone.deletedAt + 1 : 0);

    const effectivePolicy =
      entry.policy !== undefined
        ? clonePolicy(entry.policy)
        : existing?.policy !== undefined
          ? clonePolicy(existing.policy)
          : undefined;
    const conflictOf = existing?.conflictOf;
    const conflictReason = existing?.conflictReason;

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
      ...(entry.totpUri !== undefined && entry.totpUri.trim() ? { totpUri: entry.totpUri.trim() } : {}),
      ...(entry.attachmentRef !== undefined ? { attachmentRef: entry.attachmentRef } : {}),
      ...(existing?.blobUuid !== undefined ? { blobUuid: existing.blobUuid } : {}),
      ...(effectivePolicy !== undefined ? { policy: clonePolicy(effectivePolicy) } : {}),
      ...(conflictOf !== undefined ? { conflictOf } : {}),
      ...(conflictReason !== undefined ? { conflictReason } : {}),
    };

    const payloadHash = computeEntryPayloadHash({
      secret: payload.secret,
      metadata: payload.metadata,
      body: payload.body,
      totpUri: payload.totpUri,
      attachmentRef: payload.attachmentRef,
      blobUuid: payload.blobUuid,
    });

    await this.writeEncryptedEntry(uuid, payload, recipients);

    const nextIndexEntry: VoidNativeIndexEntry = {
      uuid,
      path: entry.path,
      type: entry.type,
      tags: [...entry.tags],
      updatedAt,
      brokerable: effectivePolicy ? effectivePolicy.brokerable : Boolean(entry.brokerable),
      ...(effectivePolicy !== undefined ? { policy: clonePolicy(effectivePolicy) } : {}),
      ...(existing?.blobUuid !== undefined ? { blobUuid: existing.blobUuid } : {}),
      payloadHash,
      ...(conflictOf !== undefined ? { conflictOf } : {}),
      ...(conflictReason !== undefined ? { conflictReason } : {}),
      ...(this.deviceId !== undefined ? { deviceId: this.deviceId } : {}),
    };

    index.entries[uuid] = nextIndexEntry;
    delete index.tombstones[uuid];
    index.updatedAt = Math.max(index.updatedAt, updatedAt, now);

    let trustedChanged = false;
    if (entry.policy !== undefined) {
      this.trustedPolicies.set(uuid, clonePolicy(entry.policy));
      trustedChanged = true;
    } else if (existing?.policy === undefined) {
      if (!entry.brokerable) {
        if (this.trustedPolicies.delete(uuid)) {
          trustedChanged = true;
        }
      } else {
        this.trustedPolicies.set(uuid, {
          ...createDefaultDenyPolicy(),
          brokerable: true,
        });
        trustedChanged = true;
      }
    }
    this.pendingPolicyEscalations.delete(uuid);

    await this.writeEncryptedIndex(index, recipients);
    this.cachedIndex = index;

    if (trustedChanged) {
      await this.persistTrustedPolicies();
    }

    if (this.autoCommit) {
      await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.put);
    }
  }

  /**
   * Commit accumulated changes after a batch write sequence (when `autoCommit: false`).
   */
  async commitBatch(message: string = OPAQUE_COMMIT_MESSAGES.put): Promise<void> {
    await this.vcsAdapter.commit(this.repoPath, message);
  }

  async delete(id: string, ctx: AccessContext): Promise<void> {
    await this.ensureTrustedPoliciesLoaded();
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
    const trustedChanged = this.trustedPolicies.delete(uuid);

    const recipients = await this.resolveWriteRecipients();
    await this.writeEncryptedIndex(index, recipients);
    this.cachedIndex = index;

    if (trustedChanged) {
      await this.persistTrustedPolicies();
    }

    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.delete);
  }

  async move(
    fromId: string,
    toPath: string,
    ctx: AccessContext = {},
    options?: { force?: boolean }
  ): Promise<void> {
    await this.ensureTrustedPoliciesLoaded();
    const index = await this.loadIndex(ctx);
    const uuid = this.resolveEntryUuid(index, fromId);
    if (!uuid) {
      throw new EntryNotFoundError(fromId, this.id);
    }
    assertOpaqueUuid(uuid);

    const normalizedToPath = toPath
      .replace(/\\/g, '/')
      .trim()
      .replace(/\/+/g, '/')
      .replace(/^\/+|\/+$/g, '');
    if (!normalizedToPath) {
      throw new VaultError('Destination path cannot be empty.', 'INVALID_ENTRY_PATH');
    }
    for (const seg of normalizedToPath.split('/')) {
      if (!seg.trim() || seg === '.' || seg === '..') {
        throw new VaultError(`Invalid destination path segment: ${toPath}`, 'INVALID_ENTRY_PATH');
      }
    }

    const existing = index.entries[uuid];
    if (existing.path === normalizedToPath) {
      return;
    }

    const collidingEntry = Object.values(index.entries).find(
      (entry) => entry.uuid !== uuid && entry.path === normalizedToPath
    );
    if (collidingEntry && !options?.force) {
      throw new VaultError(
        `Entry already exists at destination: ${normalizedToPath}`,
        'ENTRY_EXISTS'
      );
    }

    const now = this.now();
    const recipients = await this.resolveWriteRecipients();
    let trustedChanged = false;

    if (collidingEntry) {
      const collideUuid = assertOpaqueUuid(collidingEntry.uuid);
      await unlinkIfExists(this.entryPath(collideUuid));
      if (collidingEntry.blobUuid !== undefined) {
        const blobUuid = assertOpaqueUuid(collidingEntry.blobUuid);
        await unlinkIfExists(this.blobPath(blobUuid));
      }
      delete index.entries[collideUuid];
      index.tombstones[collideUuid] = {
        uuid: collideUuid,
        deletedAt: now,
        ...(this.deviceId !== undefined ? { deviceId: this.deviceId } : {}),
      };
      this.pendingPolicyEscalations.delete(collideUuid);
      if (this.trustedPolicies.delete(collideUuid)) {
        trustedChanged = true;
      }
    }

    const payload = await this.readEncryptedEntry(uuid, ctx);
    const updatedPayload: VoidNativeEntryPayload = {
      ...payload,
      path: normalizedToPath,
      updatedAt: now,
    };
    await this.writeEncryptedEntry(uuid, updatedPayload, recipients);

    index.entries[uuid] = {
      ...existing,
      path: normalizedToPath,
      updatedAt: now,
      ...(this.deviceId !== undefined ? { deviceId: this.deviceId } : {}),
    };
    index.updatedAt = Math.max(index.updatedAt, now);

    await this.writeEncryptedIndex(index, recipients);
    this.cachedIndex = index;

    if (trustedChanged) {
      await this.persistTrustedPolicies();
    }

    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.move);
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
    const blobFilePath = this.blobPath(safeBlobUuid);
    const maxCiphertextBytes = this.maxBinarySizeBytes + AGE_CIPHERTEXT_OVERHEAD_BYTES;
    const stat = await fs.stat(blobFilePath);
    if (stat.size > maxCiphertextBytes) {
      throw new PolicyViolationError(
        `Encrypted binary attachment exceeds maximum allowed ciphertext size (${maxCiphertextBytes} bytes).`
      );
    }

    const ciphertext = await fs.readFile(blobFilePath);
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
    const activeStreamAborters = this.activeStreamAborters;
    let offset = 0;
    const chunkSize = 64 * 1024;
    let zeroized = false;
    let aborted = false;

    let stream!: Readable;
    const cleanup = (): void => {
      activeStreamAborters.delete(abortStream);
      if (!zeroized) {
        zeroize(plaintext);
        activeBuffers.delete(plaintext);
        zeroized = true;
      }
    };

    const abortStream = (): void => {
      if (aborted) {
        return;
      }
      aborted = true;
      cleanup();
      stream.destroy(new VaultError('Vault locked or volatile state purged.', 'VAULT_LOCKED'));
    };

    stream = new Readable({
      read() {
        try {
          if (aborted || zeroized) {
            return;
          }
          if (offset >= plaintext.byteLength) {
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

    activeStreamAborters.add(abortStream);
    return stream;
  }

  async writeBinaryStream(
    id: string,
    stream: NodeJS.ReadableStream,
    ctx: AccessContext
  ): Promise<void> {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let combined: Buffer | null = null;
    let aborted = false;

    const assertNotAborted = (): void => {
      if (aborted) {
        throw new VaultError('Vault locked or volatile state purged.', 'VAULT_LOCKED');
      }
    };

    const abortWrite = (): void => {
      aborted = true;
      for (const chunk of chunks) {
        zeroize(chunk);
      }
      if (combined) {
        zeroize(combined);
      }
    };
    this.activeStreamAborters.add(abortWrite);

    try {
      const index = await this.loadIndex(ctx);
      assertNotAborted();
      const uuid = this.resolveEntryUuid(index, id);
      if (!uuid) {
        throw new EntryNotFoundError(id, this.id);
      }
      assertOpaqueUuid(uuid);

      for await (const rawChunk of stream) {
        assertNotAborted();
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
        assertNotAborted();
      }

      assertNotAborted();
      combined = Buffer.concat(chunks, totalBytes);
      this.activeBuffers.add(combined);

      const existing = index.entries[uuid];
      const blobUuid = assertOpaqueUuid(existing.blobUuid ?? this.generateUuid());
      const recipients = await this.resolveWriteRecipients();
      assertNotAborted();
      const ciphertext = await this.cryptoProvider.encrypt(combined, recipients);
      assertNotAborted();

      await writeFileAtomic(this.blobPath(blobUuid), ciphertext);

      const now = this.now();
      const entryPayload = await this.readEncryptedEntry(uuid, ctx);
      assertNotAborted();
      entryPayload.blobUuid = blobUuid;
      entryPayload.updatedAt = Math.max(entryPayload.updatedAt, now);
      await this.writeEncryptedEntry(uuid, entryPayload, recipients);

      existing.blobUuid = blobUuid;
      existing.payloadHash = computeEntryPayloadHash({
        secret: entryPayload.secret,
        metadata: entryPayload.metadata,
        body: entryPayload.body,
        totpUri: entryPayload.totpUri,
        attachmentRef: entryPayload.attachmentRef,
        blobUuid,
      });
      existing.updatedAt = Math.max(existing.updatedAt, now);
      index.updatedAt = Math.max(index.updatedAt, now);

      assertNotAborted();
      await this.writeEncryptedIndex(index, recipients);
      this.cachedIndex = index;

      if (this.autoCommit) {
        await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.binary);
      }
    } finally {
      this.activeStreamAborters.delete(abortWrite);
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
    await this.ensureTrustedPoliciesLoaded();

    let preSyncLocalIndex: VoidNativeIndex | null = null;
    if (this.cachedIndex) {
      preSyncLocalIndex = structuredClone(this.cachedIndex);
    } else {
      try {
        preSyncLocalIndex = await this.readIndexFromDisk({});
      } catch (err) {
        if (!isEnoent(err)) {
          throw err;
        }
      }
    }

    // Snapshot pre-sync local index ciphertext and entry ciphertexts so we can:
    // (a) skip redundant YubiKey index decrypts when index.age is byte-identical, and
    // (b) recover the true local secret for concurrent_edit conflict copies.
    let preSyncLocalIndexBytes: Uint8Array | null = null;
    try {
      preSyncLocalIndexBytes = await fs.readFile(this.indexPath());
    } catch (err) {
      if (!isEnoent(err)) {
        throw err;
      }
    }

    const preSyncLocalCiphertexts = new Map<string, Uint8Array>();
    if (preSyncLocalIndex) {
      for (const uuid of Object.keys(preSyncLocalIndex.entries)) {
        try {
          const safeUuid = assertOpaqueUuid(uuid);
          const bytes = await fs.readFile(this.entryPath(safeUuid));
          preSyncLocalCiphertexts.set(safeUuid, bytes);
        } catch (err) {
          if (!isEnoent(err)) {
            throw err;
          }
        }
      }
    }

    try {
      const syncResult = await this.vcsAdapter.sync(this.repoPath);
      const hasVcsConflicts = Boolean(syncResult?.conflicts && syncResult.conflicts.length > 0);
      if (syncResult && !syncResult.ok && !hasVcsConflicts) {
        throw new VcsSyncError(
          syncResult.message || `VCS sync failed (${syncResult.kind}).`
        );
      }

      const hasExplicitReadRevisionIndex = Boolean(this.readRevisionIndex);
      const hasVcsRevisionReader = Boolean(this.vcsAdapter.readFileAtRevision);
      const hasRevisionReader = hasExplicitReadRevisionIndex || hasVcsRevisionReader;

      let baseIndex: VoidNativeIndex | null = null;
      let localIndex: VoidNativeIndex | null = preSyncLocalIndex;
      let remoteIndex: VoidNativeIndex | null = null;

      if (hasExplicitReadRevisionIndex) {
        baseIndex = await this.loadRevisionIndex('base');
        const revLocal = await this.loadRevisionIndex('local');
        if (revLocal) {
          localIndex = revLocal;
        }
        remoteIndex = await this.loadRevisionIndex('remote');
      } else if (hasVcsRevisionReader) {
        // Fast path: inspect raw ciphertext bytes before triggering YubiKey decrypts.
        const remoteBytes = await this.vcsAdapter.readFileAtRevision!(
          this.repoPath,
          'remote',
          INDEX_FILE
        );
        const localBytes = await this.vcsAdapter.readFileAtRevision!(
          this.repoPath,
          'local',
          INDEX_FILE
        );
        const bytesEqual = (a: Uint8Array | null, b: Uint8Array | null): boolean =>
          Boolean(a && b && Buffer.compare(a, b) === 0);

        if (!hasVcsConflicts && !remoteBytes) {
          // Empty remote / no tracking branch yet -> keep local cache (0 extra YubiKey touches).
          this.cachedIndex = localIndex;
          return;
        }

        let postSyncDiskBytes: Uint8Array | null = null;
        try {
          postSyncDiskBytes = await fs.readFile(this.indexPath());
        } catch (err) {
          if (!isEnoent(err)) throw err;
        }

        if (
          !hasVcsConflicts &&
          bytesEqual(localBytes, remoteBytes) &&
          bytesEqual(preSyncLocalIndexBytes, remoteBytes) &&
          bytesEqual(preSyncLocalIndexBytes, postSyncDiskBytes)
        ) {
          // Already up to date (nothing changed locally or remotely) -> 0 extra YubiKey touches!
          this.cachedIndex = localIndex;
          return;
        }

        if (
          !hasVcsConflicts &&
          bytesEqual(localBytes, remoteBytes) &&
          !bytesEqual(preSyncLocalIndexBytes, postSyncDiskBytes)
        ) {
          // Fast-forward already updated disk and HEAD to match origin -> reload once from disk!
          this.cachedIndex = postSyncDiskBytes
            ? await this.decryptIndexBytes(postSyncDiskBytes, {})
            : null;
          return;
        }

        const baseBytes = await this.vcsAdapter.readFileAtRevision!(
          this.repoPath,
          'base',
          INDEX_FILE
        );

        if (!hasVcsConflicts && remoteBytes && bytesEqual(baseBytes, localBytes)) {
          // Pure fast-forward from remote: refresh from disk only if disk bytes differ from pre-sync.
          if (bytesEqual(preSyncLocalIndexBytes, postSyncDiskBytes)) {
            this.cachedIndex = localIndex;
            return;
          }
          this.cachedIndex = postSyncDiskBytes
            ? await this.decryptIndexBytes(postSyncDiskBytes, {})
            : null;
          return;
        }

        if (baseBytes) {
          baseIndex = await this.decryptIndexBytes(baseBytes, {});
        }
        if (localBytes) {
          localIndex =
            preSyncLocalIndex && bytesEqual(preSyncLocalIndexBytes, localBytes)
              ? preSyncLocalIndex
              : await this.decryptIndexBytes(localBytes, {});
        }
        if (remoteBytes) {
          remoteIndex =
            localIndex && bytesEqual(localBytes, remoteBytes)
              ? localIndex
              : await this.decryptIndexBytes(remoteBytes, {});
        }
      } else {
        if (hasVcsConflicts) {
          throw new VcsSyncError(
            `VCS sync reported conflicts (${syncResult.conflicts!.join(', ')}) and no revision reader is available to resolve index.age.`
          );
        }
        let postSyncDiskBytes: Uint8Array | null = null;
        try {
          postSyncDiskBytes = await fs.readFile(this.indexPath());
        } catch (err) {
          if (!isEnoent(err)) throw err;
        }
        if (
          preSyncLocalIndex &&
          preSyncLocalIndexBytes &&
          postSyncDiskBytes &&
          Buffer.compare(preSyncLocalIndexBytes, postSyncDiskBytes) === 0
        ) {
          this.cachedIndex = preSyncLocalIndex;
          return;
        }
        this.cachedIndex = null;
        remoteIndex = postSyncDiskBytes
          ? await this.decryptIndexBytes(postSyncDiskBytes, {})
          : await this.readIndexFromDisk({});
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

      await this.materializeConflictCopies(
        mergeResult.conflicts,
        mergeResult.merged,
        preSyncLocalCiphertexts
      );

      const trustedChanged = await this.cleanupTombstonedFiles(
        baseIndex,
        localIndex,
        remoteIndex,
        mergeResult.merged
      );
      if (trustedChanged) {
        await this.persistTrustedPolicies();
      }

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
        if (this.vcsAdapter.push) {
          const pushRes = await this.vcsAdapter.push(this.repoPath);
          if (!pushRes.ok) {
            throw new VcsSyncError(
              pushRes.message || `VCS push failed after merge (${pushRes.kind}).`
            );
          }
        }
      } else if (hasVcsConflicts) {
        // Conflict was resolved cleanly without index changes: still finalize & push.
        this.cachedIndex = mergeResult.merged;
        await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.sync);
        if (this.vcsAdapter.push) {
          const pushRes = await this.vcsAdapter.push(this.repoPath);
          if (!pushRes.ok) {
            throw new VcsSyncError(
              pushRes.message || `VCS push failed after conflict resolution (${pushRes.kind}).`
            );
          }
        }
      } else {
        this.cachedIndex = mergeResult.merged;
      }
    } finally {
      preSyncLocalCiphertexts.clear();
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
    // First abort/destroy active streams so readers error out and writers abort
    // before buffers are zeroized (never emitting zeros or writing zeroed ciphertext).
    const aborters = Array.from(this.activeStreamAborters);
    this.activeStreamAborters.clear();
    for (const abort of aborters) {
      try {
        abort();
      } catch {
        // Ensure remaining aborters and buffer zeroization always run
      }
    }

    for (const buf of this.activeBuffers) {
      zeroize(buf);
    }
    this.activeBuffers.clear();
    this.cachedIndex = null;
    this.inFlightIndexLoad = null;
    this.lastMergeConflicts = [];
  }

  hasCachedIndex(): boolean {
    return this.cachedIndex !== null;
  }

  getCachedEntryPolicy(id: string): BrokerPolicy | undefined {
    if (!this.cachedIndex) {
      return undefined;
    }
    const uuid = this.resolveEntryUuid(this.cachedIndex, id);
    if (!uuid) {
      return undefined;
    }
    const indexEntry = this.cachedIndex.entries[uuid];
    if (!indexEntry) {
      return undefined;
    }
    return this.resolveActivePolicy(uuid, indexEntry);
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
    await this.ensureTrustedPoliciesLoaded();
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

    await this.persistTrustedPolicies();
    await this.vcsAdapter.commit(this.repoPath, OPAQUE_COMMIT_MESSAGES.policy);
  }

  async rejectPolicyEscalation(uuid: string): Promise<void> {
    await this.ensureTrustedPoliciesLoaded();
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
    await this.persistTrustedPolicies();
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

  private async ensureTrustedPoliciesLoaded(): Promise<void> {
    if (this.trustedPoliciesLoaded) {
      return;
    }
    if (!this.loadTrustedPoliciesFn) {
      this.trustedPoliciesLoaded = true;
      return;
    }
    if (!this.trustedPoliciesLoadPromise) {
      this.trustedPoliciesLoadPromise = (async () => {
        const loaded = await this.loadTrustedPoliciesFn!();
        if (isPlainObject(loaded)) {
          for (const [uuid, policy] of Object.entries(loaded)) {
            if (!OPAQUE_UUID_RE.test(uuid) || !isValidBrokerPolicy(policy)) {
              continue;
            }
            const normalized = uuid.toLowerCase();
            if (!this.trustedPolicies.has(normalized)) {
              this.trustedPolicies.set(normalized, clonePolicy(policy));
            }
          }
        }
        this.trustedPoliciesLoaded = true;
      })();
    }
    try {
      await this.trustedPoliciesLoadPromise;
    } finally {
      this.trustedPoliciesLoadPromise = null;
    }
  }

  private async persistTrustedPolicies(): Promise<void> {
    if (!this.saveTrustedPoliciesFn) {
      return;
    }
    const snapshot: Record<string, BrokerPolicy> = {};
    for (const [uuid, policy] of this.trustedPolicies.entries()) {
      snapshot[uuid] = clonePolicy(policy);
    }
    await this.saveTrustedPoliciesFn(snapshot);
  }

  private resolveActivePolicy(
    uuid: string,
    indexEntry: VoidNativeIndexEntry,
    payload?: VoidNativeEntryPayload
  ): BrokerPolicy | undefined {
    const normalized = uuid.toLowerCase();
    if (this.trustedPolicies.has(normalized)) {
      return clonePolicy(this.trustedPolicies.get(normalized)!);
    }
    if (this.pendingPolicyEscalations.has(normalized)) {
      return indexEntry.policy ? clonePolicy(indexEntry.policy) : createDefaultDenyPolicy();
    }
    if (indexEntry.policy !== undefined) {
      return clonePolicy(indexEntry.policy);
    }
    if (payload?.policy !== undefined) {
      const reasons = isPolicyEscalation(undefined, payload.policy);
      if (reasons.length > 0) {
        return createDefaultDenyPolicy();
      }
      return clonePolicy(payload.policy);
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
    if (this.inFlightIndexLoad) {
      return this.inFlightIndexLoad;
    }
    const loadPromise = this.readIndexFromDisk(ctx)
      .then((index) => {
        this.cachedIndex = index;
        return index;
      })
      .finally(() => {
        if (this.inFlightIndexLoad === loadPromise) {
          this.inFlightIndexLoad = null;
        }
      });
    this.inFlightIndexLoad = loadPromise;
    return loadPromise;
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
    if (this.readRevisionIndex) {
      const result = await this.readRevisionIndex(revision);
      if (result === null) {
        return null;
      }
      if (result instanceof Uint8Array) {
        return this.decryptIndexBytes(result, {});
      }
      return validateIndex(result);
    }
    if (this.vcsAdapter.readFileAtRevision) {
      const bytes = await this.vcsAdapter.readFileAtRevision(this.repoPath, revision, INDEX_FILE);
      if (bytes === null) {
        return null;
      }
      return this.decryptIndexBytes(bytes, {});
    }
    return null;
  }

  private async readEntryAtRevision(
    revision: 'base' | 'local' | 'remote',
    uuid: string
  ): Promise<Uint8Array | null> {
    const safeUuid = assertOpaqueUuid(uuid);
    if (this.readRevisionEntry) {
      try {
        return await this.readRevisionEntry(revision, safeUuid);
      } catch (err) {
        if (isEnoent(err)) {
          return null;
        }
        throw err;
      }
    }
    if (this.vcsAdapter.readFileAtRevision) {
      try {
        return await this.vcsAdapter.readFileAtRevision(
          this.repoPath,
          revision,
          `${ENTRIES_DIR}/${safeUuid}.age`
        );
      } catch (err) {
        if (isEnoent(err)) {
          return null;
        }
        throw err;
      }
    }
    return null;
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
    merged: VoidNativeIndex,
    preSyncLocalCiphertexts: Map<string, Uint8Array>
  ): Promise<void> {
    let recipients: RecipientInfo[] | null = null;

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

      const losingSide: 'local' | 'remote' = conflict.keptSide === 'remote' ? 'local' : 'remote';
      let losingCiphertext = await this.readEntryAtRevision(losingSide, originalUuid);
      if (!losingCiphertext && losingSide === 'local') {
        losingCiphertext = preSyncLocalCiphertexts.get(originalUuid) ?? null;
      }

      if (!losingCiphertext) {
        conflictEntry.payloadUnavailable = true;
        conflict.reason = `${conflict.reason} WARNING: Losing ${losingSide} entry ciphertext could not be retrieved; conflict copy payload is unavailable.`;
        continue;
      }

      const identity = await this.resolveIdentity({});
      const plaintext = await this.cryptoProvider.decrypt(losingCiphertext, identity, {});
      let loserPayload: VoidNativeEntryPayload;
      try {
        const decoded = Buffer.from(plaintext).toString('utf8');
        loserPayload = validateEntryPayload(JSON.parse(decoded));
      } finally {
        zeroize(plaintext);
      }

      const rewritten: VoidNativeEntryPayload = {
        ...loserPayload,
        uuid: conflictUuid,
        path: conflictEntry.path,
        conflictOf: originalUuid,
        conflictReason: conflictEntry.conflictReason ?? 'concurrent_edit',
      };
      if (conflictEntry.policy !== undefined) {
        rewritten.policy = clonePolicy(conflictEntry.policy);
      } else {
        delete rewritten.policy;
      }

      if (!recipients) {
        recipients = await this.resolveWriteRecipients();
      }
      await this.writeEncryptedEntry(conflictUuid, rewritten, recipients);
      conflictEntry.payloadHash = computeEntryPayloadHash({
        secret: rewritten.secret,
        metadata: rewritten.metadata,
        body: rewritten.body,
        totpUri: rewritten.totpUri,
        attachmentRef: rewritten.attachmentRef,
        blobUuid: rewritten.blobUuid,
      });
      delete conflictEntry.payloadUnavailable;
    }
  }

  private async cleanupTombstonedFiles(
    baseIndex: VoidNativeIndex | null,
    localIndex: VoidNativeIndex | null,
    remoteIndex: VoidNativeIndex | null,
    merged: VoidNativeIndex
  ): Promise<boolean> {
    const referencedBlobs = new Set<string>();
    for (const entry of Object.values(merged.entries)) {
      if (entry.blobUuid && OPAQUE_UUID_RE.test(entry.blobUuid)) {
        referencedBlobs.add(entry.blobUuid.toLowerCase());
      }
    }

    let trustedChanged = false;
    for (const uuid of Object.keys(merged.tombstones)) {
      if (merged.entries[uuid] || !OPAQUE_UUID_RE.test(uuid)) {
        continue;
      }
      const safeUuid = uuid.toLowerCase();
      await unlinkIfExists(this.entryPath(safeUuid));

      const candidateBlobUuids = new Set<string>();
      for (const idx of [baseIndex, localIndex, remoteIndex]) {
        const blobUuid = idx?.entries[safeUuid]?.blobUuid;
        if (blobUuid && OPAQUE_UUID_RE.test(blobUuid)) {
          candidateBlobUuids.add(blobUuid.toLowerCase());
        }
      }
      for (const blobUuid of candidateBlobUuids) {
        if (!referencedBlobs.has(blobUuid)) {
          await unlinkIfExists(this.blobPath(blobUuid));
        }
      }

      this.pendingPolicyEscalations.delete(safeUuid);
      if (this.trustedPolicies.delete(safeUuid)) {
        trustedChanged = true;
      }
    }

    return trustedChanged;
  }
}
