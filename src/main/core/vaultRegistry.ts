import {
  PolicyViolationError,
  UnsupportedOperationError,
  VaultError,
  VaultNotFoundError,
} from './errors';
import type {
  AccessContext,
  MoveBatchResult,
  MoveOperation,
  ParsedVaultHandle,
  RecipientInfo,
  SshAuthMode,
  VaultBackend,
  VaultDescriptor,
  VaultEntry,
  VaultEntrySummary,
  VcsKind,
} from './types';

export const VAULT_HANDLE_SCHEME = 'void://';

export interface VaultAuditEvent {
  eventType: 'vault_read' | 'vault_write' | 'policy_deny';
  decision: 'approved' | 'denied' | 'error';
  vaultId: string;
  targetHandle: string;
  caller?: string;
  callerPid?: number;
  operation: 'get' | 'put' | 'delete' | 'move' | 'read_binary' | 'write_binary';
  errorCode?: string;
}

export type VaultAuditHook = (event: VaultAuditEvent) => void | Promise<void>;

export interface VaultRegistryOptions {
  onAuditEvent?: VaultAuditHook;
}

export interface VaultRegisterOptions {
  alias?: string;
  isDefault?: boolean;
  readOnly?: boolean;
  vcs?: VcsKind;
  path?: string;
  needsRotation?: boolean;
  identityFileNames?: string[];
  remoteUrl?: string;
  sshAuthMode?: SshAuthMode;
}

interface RegisteredVault {
  backend: VaultBackend;
  alias: string;
  readOnly: boolean;
  vcs?: VcsKind;
  path?: string;
  needsRotation?: boolean;
  identityFileNames?: string[];
  remoteUrl?: string;
  sshAuthMode?: SshAuthMode;
}

const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;
const MAX_URI_DECODE_PASSES = 3;

function decodeIteratively(
  value: string,
  errorCode: string,
  contextLabel: string,
  onDecoded: (decoded: string) => void
): void {
  let current = value;
  for (let pass = 0; pass < MAX_URI_DECODE_PASSES; pass++) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch (err) {
      throw new VaultError(`Malformed URI encoding in ${contextLabel}: ${value}`, errorCode, err);
    }
    if (next === current) {
      return;
    }
    onDecoded(next);
    current = next;
  }
  try {
    if (decodeURIComponent(current) !== current) {
      throw new VaultError(`Excessive URI encoding in ${contextLabel}: ${value}`, errorCode);
    }
  } catch (err) {
    if (err instanceof VaultError) {
      throw err;
    }
    throw new VaultError(`Malformed URI encoding in ${contextLabel}: ${value}`, errorCode, err);
  }
}

function isInvalidVaultIdValue(value: string): boolean {
  return (
    value.length === 0 ||
    value === '.' ||
    value === '..' ||
    /[\s/\\:?#]/.test(value) ||
    CONTROL_CHAR_PATTERN.test(value)
  );
}

function validateVaultId(vaultId: string): void {
  if (typeof vaultId !== 'string' || vaultId.length === 0) {
    throw new VaultError('Vault ID must be a non-empty string.', 'INVALID_VAULT_ID');
  }
  if (isInvalidVaultIdValue(vaultId)) {
    throw new VaultError(`Invalid vault ID: ${vaultId}`, 'INVALID_VAULT_ID');
  }
  decodeIteratively(vaultId, 'INVALID_VAULT_ID', 'vault ID', (decoded) => {
    if (isInvalidVaultIdValue(decoded)) {
      throw new VaultError(`Invalid vault ID: ${vaultId}`, 'INVALID_VAULT_ID');
    }
  });
}

function isInvalidSegmentValue(segment: string): boolean {
  return (
    segment.length === 0 ||
    segment === '.' ||
    segment === '..' ||
    /[/\\:?#]/.test(segment) ||
    CONTROL_CHAR_PATTERN.test(segment)
  );
}

function validateEntryPath(entryPath: string): void {
  if (typeof entryPath !== 'string' || entryPath.length === 0) {
    throw new VaultError('Entry path must be a non-empty string.', 'INVALID_HANDLE');
  }
  if (/[\\:?#]/.test(entryPath) || CONTROL_CHAR_PATTERN.test(entryPath)) {
    throw new VaultError(`Invalid characters in entry path: ${entryPath}`, 'INVALID_HANDLE');
  }
  if (entryPath.startsWith('/') || entryPath.endsWith('/')) {
    throw new VaultError(`Entry path must not start or end with '/': ${entryPath}`, 'INVALID_HANDLE');
  }
  const segments = entryPath.split('/');
  for (const segment of segments) {
    if (isInvalidSegmentValue(segment)) {
      throw new VaultError(`Invalid path segment in entry path: ${entryPath}`, 'INVALID_HANDLE');
    }
    decodeIteratively(segment, 'INVALID_HANDLE', 'entry path', (decoded) => {
      if (isInvalidSegmentValue(decoded)) {
        throw new VaultError(`Path traversal detected in entry path: ${entryPath}`, 'INVALID_HANDLE');
      }
    });
  }
}

export class VaultRegistry {
  private readonly vaults = new Map<string, RegisteredVault>();
  private defaultVaultId: string | null = null;
  private onAuditEvent?: VaultAuditHook;

  constructor(options: VaultRegistryOptions = {}) {
    this.onAuditEvent = options.onAuditEvent;
  }

  setAuditHook(hook: VaultAuditHook | undefined): void {
    this.onAuditEvent = hook;
  }

  register(backend: VaultBackend, options: VaultRegisterOptions = {}): void {
    validateVaultId(backend.id);
    if (this.vaults.has(backend.id)) {
      throw new VaultError(`Vault is already registered: ${backend.id}`, 'DUPLICATE_VAULT_ID');
    }
    this.vaults.set(backend.id, {
      backend,
      alias: options.alias ?? backend.id,
      readOnly: Boolean(options.readOnly),
      vcs: options.vcs,
      path: options.path,
      ...(options.needsRotation !== undefined ? { needsRotation: Boolean(options.needsRotation) } : {}),
      ...(options.identityFileNames !== undefined ? { identityFileNames: [...options.identityFileNames] } : {}),
      ...(options.remoteUrl !== undefined ? { remoteUrl: options.remoteUrl } : {}),
      ...(options.sshAuthMode !== undefined ? { sshAuthMode: options.sshAuthMode } : {}),
    });
    if (options.isDefault || this.defaultVaultId === null) {
      this.defaultVaultId = backend.id;
    }
  }

  unregister(vaultId: string): boolean {
    const record = this.vaults.get(vaultId);
    if (!record) {
      return false;
    }
    this.vaults.delete(vaultId);
    if (this.defaultVaultId === vaultId) {
      const next = this.vaults.keys().next();
      this.defaultVaultId = next.done ? null : next.value;
    }
    if (typeof record.backend.purgeVolatileState === 'function') {
      try {
        record.backend.purgeVolatileState();
      } catch (err) {
        console.error(`Failed to purge volatile state for vault '${vaultId}' on unregister:`, err);
      }
    }
    return true;
  }

  unmount(vaultId: string): boolean {
    return this.unregister(vaultId);
  }

  has(vaultId: string): boolean {
    return this.vaults.has(vaultId);
  }

  get(vaultId: string): VaultBackend {
    return this.getRecord(vaultId).backend;
  }

  getDefault(): VaultBackend | null {
    if (this.defaultVaultId === null) {
      return null;
    }
    return this.vaults.get(this.defaultVaultId)?.backend ?? null;
  }

  setDefault(vaultId: string): void {
    if (!this.vaults.has(vaultId)) {
      throw new VaultNotFoundError(vaultId);
    }
    this.defaultVaultId = vaultId;
  }

  listVaults(): VaultDescriptor[] {
    const descriptors: VaultDescriptor[] = [];
    for (const [id, record] of this.vaults.entries()) {
      descriptors.push({
        id,
        alias: record.alias,
        kind: record.backend.kind,
        supportsEncryptedIndex: record.backend.supportsEncryptedIndex,
        supportsNativePQ: record.backend.supportsNativePQ,
        readOnly: record.readOnly,
        isDefault: id === this.defaultVaultId,
        ...(record.vcs !== undefined ? { vcs: record.vcs } : {}),
        ...(record.path !== undefined ? { path: record.path } : {}),
        ...(record.needsRotation !== undefined ? { needsRotation: record.needsRotation } : {}),
        ...(record.identityFileNames !== undefined ? { identityFileNames: [...record.identityFileNames] } : {}),
        ...(record.remoteUrl !== undefined ? { remoteUrl: record.remoteUrl } : {}),
        ...(record.sshAuthMode !== undefined ? { sshAuthMode: record.sshAuthMode } : {}),
      });
    }
    return descriptors;
  }

  formatHandle(vaultId: string, entryPath: string): string {
    validateVaultId(vaultId);
    validateEntryPath(entryPath);
    return `${VAULT_HANDLE_SCHEME}${vaultId}/${entryPath}`;
  }

  parseHandle(handle: string): ParsedVaultHandle {
    if (typeof handle !== 'string' || !handle.startsWith(VAULT_HANDLE_SCHEME)) {
      throw new VaultError(`Invalid vault handle scheme: ${String(handle)}`, 'INVALID_HANDLE');
    }
    const remainder = handle.slice(VAULT_HANDLE_SCHEME.length);
    const slashIndex = remainder.indexOf('/');
    if (slashIndex === -1) {
      throw new VaultError(`Vault handle is missing entry path: ${handle}`, 'INVALID_HANDLE');
    }
    const vaultId = remainder.slice(0, slashIndex);
    const entryPath = remainder.slice(slashIndex + 1);
    validateVaultId(vaultId);
    validateEntryPath(entryPath);
    return {
      vaultId,
      entryPath,
      raw: handle,
    };
  }

  resolveHandle(handle: string): { backend: VaultBackend; vaultId: string; entryPath: string } {
    const parsed = this.parseHandle(handle);
    const backend = this.get(parsed.vaultId);
    return {
      backend,
      vaultId: parsed.vaultId,
      entryPath: parsed.entryPath,
    };
  }

  async listEntries(vaultId?: string): Promise<VaultEntrySummary[]> {
    if (vaultId !== undefined) {
      const backend = this.get(vaultId);
      const entries = await backend.list();
      return entries.map((entry) => this.annotateSummary(vaultId, entry));
    }

    const targets = Array.from(this.vaults.entries());
    const results = await Promise.all(
      targets.map(async ([id, record]) => {
        const entries = await record.backend.list();
        return entries.map((entry) => this.annotateSummary(id, entry));
      })
    );
    return results.flat();
  }

  async getEntry(vaultId: string, id: string, ctx: AccessContext = {}): Promise<VaultEntry> {
    try {
      const backend = this.get(vaultId);
      const entry = await backend.get(id, ctx);
      const handle = this.tryFormatHandle(vaultId, entry.path || entry.id);
      this.emitAudit({
        eventType: 'vault_read',
        decision: 'approved',
        vaultId,
        targetHandle: handle ?? this.buildFallbackHandle(vaultId, id),
        caller: ctx.caller,
        callerPid: ctx.callerPid,
        operation: 'get',
      });
      return {
        ...entry,
        vaultId,
        handle,
      };
    } catch (err) {
      this.emitAuditError('vault_read', vaultId, id, ctx, 'get', err);
      throw err;
    }
  }

  async putEntry(vaultId: string, entry: VaultEntry, ctx: AccessContext = {}): Promise<void> {
    const logicalId = entry.path || entry.id;
    try {
      const record = this.getWritableRecord(vaultId);
      await record.backend.put(entry, ctx);
      this.emitAudit({
        eventType: 'vault_write',
        decision: 'approved',
        vaultId,
        targetHandle: this.tryFormatHandle(vaultId, logicalId) ?? this.buildFallbackHandle(vaultId, logicalId),
        caller: ctx.caller,
        callerPid: ctx.callerPid,
        operation: 'put',
      });
    } catch (err) {
      this.emitAuditError('vault_write', vaultId, logicalId, ctx, 'put', err);
      throw err;
    }
  }

  async deleteEntry(vaultId: string, id: string, ctx: AccessContext = {}): Promise<void> {
    try {
      const record = this.getWritableRecord(vaultId);
      await record.backend.delete(id, ctx);
      this.emitAudit({
        eventType: 'vault_write',
        decision: 'approved',
        vaultId,
        targetHandle: this.tryFormatHandle(vaultId, id) ?? this.buildFallbackHandle(vaultId, id),
        caller: ctx.caller,
        callerPid: ctx.callerPid,
        operation: 'delete',
      });
    } catch (err) {
      this.emitAuditError('vault_write', vaultId, id, ctx, 'delete', err);
      throw err;
    }
  }

  async moveEntry(
    vaultId: string,
    fromId: string,
    toPath: string,
    ctx: AccessContext = {},
    options?: { force?: boolean }
  ): Promise<void> {
    try {
      const record = this.getWritableRecord(vaultId);
      if (typeof record.backend.move !== 'function') {
        throw new UnsupportedOperationError(`move (vault '${vaultId}')`);
      }
      await record.backend.move(fromId, toPath, ctx, options);
      this.emitAudit({
        eventType: 'vault_write',
        decision: 'approved',
        vaultId,
        targetHandle: this.tryFormatHandle(vaultId, toPath) ?? this.buildFallbackHandle(vaultId, toPath),
        caller: ctx.caller,
        callerPid: ctx.callerPid,
        operation: 'move',
      });
    } catch (err) {
      this.emitAuditError('vault_write', vaultId, toPath || fromId, ctx, 'move', err);
      throw err;
    }
  }

  async moveEntries(
    vaultId: string,
    moves: MoveOperation[],
    ctx: AccessContext = {},
    options?: { force?: boolean }
  ): Promise<MoveBatchResult> {
    this.getWritableRecord(vaultId);
    const moved: MoveOperation[] = [];
    const failed: Array<{ from: string; to: string; error: string }> = [];

    for (const op of moves) {
      try {
        await this.moveEntry(vaultId, op.from, op.to, ctx, options);
        moved.push(op);
      } catch (err: any) {
        failed.push({
          from: op.from,
          to: op.to,
          error: err?.message || String(err),
        });
      }
    }

    return { moved, failed };
  }

  async readBinaryStream(
    vaultId: string,
    id: string,
    ctx: AccessContext = {}
  ): Promise<NodeJS.ReadableStream> {
    try {
      const backend = this.get(vaultId);
      const stream = await backend.readBinaryStream(id, ctx);
      this.emitAudit({
        eventType: 'vault_read',
        decision: 'approved',
        vaultId,
        targetHandle: this.tryFormatHandle(vaultId, id) ?? this.buildFallbackHandle(vaultId, id),
        caller: ctx.caller,
        callerPid: ctx.callerPid,
        operation: 'read_binary',
      });
      return stream;
    } catch (err) {
      this.emitAuditError('vault_read', vaultId, id, ctx, 'read_binary', err);
      throw err;
    }
  }

  async writeBinaryStream(
    vaultId: string,
    id: string,
    stream: NodeJS.ReadableStream,
    ctx: AccessContext = {}
  ): Promise<void> {
    try {
      const record = this.getWritableRecord(vaultId);
      await record.backend.writeBinaryStream(id, stream, ctx);
      this.emitAudit({
        eventType: 'vault_write',
        decision: 'approved',
        vaultId,
        targetHandle: this.tryFormatHandle(vaultId, id) ?? this.buildFallbackHandle(vaultId, id),
        caller: ctx.caller,
        callerPid: ctx.callerPid,
        operation: 'write_binary',
      });
    } catch (err) {
      this.emitAuditError('vault_write', vaultId, id, ctx, 'write_binary', err);
      throw err;
    }
  }

  async sync(vaultId?: string): Promise<void> {
    if (vaultId !== undefined) {
      await this.get(vaultId).sync();
      return;
    }
    const backends = Array.from(this.vaults.values(), (record) => record.backend);
    await Promise.all(backends.map((backend) => backend.sync()));
  }

  async getRecipients(vaultId: string): Promise<RecipientInfo[]> {
    return this.get(vaultId).getRecipients();
  }

  purgeAllVolatileState(): void {
    for (const [id, record] of this.vaults.entries()) {
      if (typeof record.backend.purgeVolatileState === 'function') {
        try {
          record.backend.purgeVolatileState();
        } catch (err) {
          console.error(`Failed to purge volatile state for vault '${id}':`, err);
        }
      }
    }
  }

  private getRecord(vaultId: string): RegisteredVault {
    const record = this.vaults.get(vaultId);
    if (!record) {
      throw new VaultNotFoundError(vaultId);
    }
    return record;
  }

  private getWritableRecord(vaultId: string): RegisteredVault {
    const record = this.getRecord(vaultId);
    if (record.readOnly) {
      throw new PolicyViolationError(`Vault '${vaultId}' is read-only.`);
    }
    return record;
  }

  private annotateSummary(vaultId: string, entry: VaultEntrySummary): VaultEntrySummary {
    return {
      ...entry,
      vaultId,
      handle: this.tryFormatHandle(vaultId, entry.path || entry.id),
    };
  }

  private tryFormatHandle(vaultId: string, entryPath: string): string | undefined {
    try {
      return this.formatHandle(vaultId, entryPath);
    } catch {
      return undefined;
    }
  }

  private buildFallbackHandle(vaultId: string, id: string): string {
    return `${VAULT_HANDLE_SCHEME}${vaultId}/${id}`;
  }

  private emitAudit(event: VaultAuditEvent): void {
    const hook = this.onAuditEvent;
    if (!hook) return;
    try {
      const maybePromise = hook(event);
      if (maybePromise && typeof (maybePromise as Promise<void>).catch === 'function') {
        (maybePromise as Promise<void>).catch((err) => {
          console.error('Vault audit hook rejected:', err);
        });
      }
    } catch (err) {
      console.error('Vault audit hook threw:', err);
    }
  }

  private emitAuditError(
    fallbackEventType: 'vault_read' | 'vault_write',
    vaultId: string,
    id: string,
    ctx: AccessContext,
    operation: VaultAuditEvent['operation'],
    err: unknown
  ): void {
    const isPolicy = err instanceof PolicyViolationError;
    const errorCode =
      err instanceof VaultError
        ? err.code
        : err && typeof err === 'object' && 'code' in err && typeof (err as { code?: unknown }).code === 'string'
          ? (err as { code: string }).code
          : undefined;
    this.emitAudit({
      eventType: isPolicy ? 'policy_deny' : fallbackEventType,
      decision: isPolicy ? 'denied' : 'error',
      vaultId,
      targetHandle: this.tryFormatHandle(vaultId, id) ?? this.buildFallbackHandle(vaultId, id),
      caller: ctx.caller,
      callerPid: ctx.callerPid,
      operation,
      ...(errorCode ? { errorCode } : {}),
    });
  }
}
