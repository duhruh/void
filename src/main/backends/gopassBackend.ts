import { spawn, type ChildProcess } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { PassThrough } from 'stream';
import {
  deleteSecret,
  moveSecret,
  executeGopassBinary,
  getGopassPath,
  insertSecret,
  listMounts,
  listSecrets,
  showSecret,
  syncSecrets,
  type MountInfo,
  type SecretData,
} from '../gopass';
import { VaultError } from '../core/errors';
import type {
  AccessContext,
  EntryType,
  RecipientInfo,
  VaultBackend,
  VaultEntry,
  VaultEntrySummary,
} from '../core/types';

export const DEFAULT_MAX_BINARY_BYTES = 50 * 1024 * 1024; // 50 MB

const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.7z',
  '.dmg',
  '.exe',
  '.bin',
  '.p12',
  '.pfx',
  '.der',
  '.crt',
  '.cer',
]);

const KEY_EXTENSIONS = new Set(['.pem', '.key', '.ppk', '.asc', '.gpg']);

export interface GopassBackendDeps {
  listSecrets: () => Promise<string[]>;
  showSecret: (secretPath: string) => Promise<SecretData>;
  insertSecret: (
    secretPath: string,
    password: string,
    metadata?: Record<string, string>,
    rawBody?: string,
    totpUri?: string
  ) => Promise<void>;
  deleteSecret: (secretPath: string) => Promise<void>;
  moveSecret: (fromPath: string, toPath: string, force?: boolean) => Promise<void>;
  syncSecrets: () => Promise<void>;
  listMounts: () => Promise<MountInfo[]>;
  executeGopassBinary: (args: string[], stdinData?: string | Buffer) => Promise<Buffer>;
  spawnGopass: (args: string[]) => ChildProcess;
  existsSync: (targetPath: string) => boolean;
  readFileSync: (targetPath: string, encoding: BufferEncoding) => string;
}

export interface GopassBackendOptions {
  id?: string;
  storePath?: string;
  storePrefix?: string;
  maxBinaryBytes?: number;
  /** Optional per-child environment overrides (e.g. isolated GNUPGHOME). Never mutates process.env. */
  envOverrides?: Record<string, string>;
  deps?: Partial<GopassBackendDeps>;
}

function defaultSpawnGopass(args: string[], envOverrides?: Record<string, string>): ChildProcess {
  const env = {
    ...process.env,
    ...(envOverrides || {}),
    GOPASS_NO_COLOR: 'true',
    GOPASS_NON_INTERACTIVE: 'true',
  };
  // Use stdio: 'ignore' for stdin so `gopass cat <secret>` never enters insert-from-stdin mode and hangs.
  return spawn(getGopassPath(), args, {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
}

function createDefaultDeps(
  overrides?: Partial<GopassBackendDeps>,
  envOverrides?: Record<string, string>
): GopassBackendDeps {
  return {
    listSecrets: envOverrides ? () => listSecrets(envOverrides) : listSecrets,
    showSecret: envOverrides ? (p) => showSecret(p, envOverrides) : showSecret,
    insertSecret,
    deleteSecret,
    moveSecret,
    syncSecrets,
    listMounts,
    executeGopassBinary: envOverrides
      ? (args, stdinData) => executeGopassBinary(args, stdinData, envOverrides)
      : executeGopassBinary,
    spawnGopass: (args) => defaultSpawnGopass(args, envOverrides),
    existsSync: fs.existsSync,
    readFileSync: fs.readFileSync,
    ...overrides,
  };
}

function normalizeStorePrefix(prefix?: string): string {
  if (!prefix) return '';
  return prefix.trim().replace(/^\/+|\/+$/g, '');
}

function validateRelativeEntryId(id: string): string {
  const normalized = id.trim().replace(/^\/+|\/+$/g, '');
  if (!normalized || normalized.includes('\0') || normalized.includes('\\')) {
    throw new VaultError(`Invalid entry id: ${id}`, 'INVALID_ENTRY_ID');
  }
  const segments = normalized.split('/');
  for (const segment of segments) {
    if (!segment || segment === '.' || segment === '..') {
      throw new VaultError(`Path traversal detected in entry id: ${id}`, 'INVALID_ENTRY_ID');
    }
  }
  return normalized;
}

/**
 * Infer a structured EntryType from a gopass entry path and optional parsed SecretData.
 */
export function inferGopassEntryType(
  secretPath: string,
  data?: Partial<SecretData>
): EntryType {
  const lowerPath = secretPath.toLowerCase();
  const ext = path.extname(lowerPath);
  const metadata = data?.metadata ?? {};
  const metaKeys = Object.keys(metadata).map((k) => k.toLowerCase());
  const contentDisp = Object.entries(metadata).find(
    ([k]) => k.toLowerCase() === 'content-disposition'
  )?.[1];

  if (
    BINARY_EXTENSIONS.has(ext) ||
    (contentDisp && contentDisp.toLowerCase().includes('attachment'))
  ) {
    return 'binary';
  }

  const explicitType = Object.entries(metadata).find(
    ([k]) => k.toLowerCase() === 'type'
  )?.[1]?.toLowerCase();
  if (
    explicitType === 'login' ||
    explicitType === 'note' ||
    explicitType === 'binary' ||
    explicitType === 'api_credential' ||
    explicitType === 'key'
  ) {
    return explicitType;
  }

  const combinedText = `${data?.password ?? ''}\n${data?.rawBody ?? ''}`;
  if (
    KEY_EXTENSIONS.has(ext) ||
    /(^|\/)(ssh|pgp|gpg|keys)\//.test(lowerPath) ||
    metaKeys.some((k) => k === 'ssh_key' || k === 'private_key' || k === 'pgp_key') ||
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(combinedText)
  ) {
    return 'key';
  }

  if (
    /(^|\/)(api|tokens?)\//.test(lowerPath) ||
    metaKeys.some((k) =>
      k === 'api_key' ||
      k === 'apikey' ||
      k === 'api-key' ||
      k === 'token' ||
      k === 'access_token' ||
      k === 'client_secret' ||
      k === 'bearer_token'
    )
  ) {
    return 'api_credential';
  }

  if (
    data !== undefined &&
    (!data.password || data.password.trim().length === 0) &&
    Boolean(data.rawBody && data.rawBody.trim().length > 0)
  ) {
    return 'note';
  }

  return 'login';
}

function classifyAgeRecipient(line: string): RecipientInfo {
  const lower = line.toLowerCase();
  if (lower.startsWith('age1pq1') || lower.startsWith('age1tagpq1')) {
    return {
      id: line,
      kind: 'age-pq',
      algorithm: lower.startsWith('age1tagpq1') ? 'MLKEM768-X25519-TAG' : 'MLKEM768-X25519',
      isPostQuantum: true,
    };
  }
  if (lower.startsWith('age1tag1')) {
    return {
      id: line,
      kind: 'age-plugin',
      algorithm: 'tag',
      isPostQuantum: false,
      isHardwareBacked: true,
    };
  }
  // Standard native X25519 age recipients are 62 chars: `age1` + 58 bech32 chars.
  // Plugin recipients carry a plugin prefix between `age1` and the second `1` separator.
  const pluginMatch = /^age1([a-z0-9-]+)1[a-z0-9]+$/i.exec(line);
  if (pluginMatch && lower.startsWith('age1') && pluginMatch[1].length > 0 && line.length !== 62) {
    return {
      id: line,
      kind: 'age-plugin',
      algorithm: pluginMatch[1],
      isHardwareBacked: true,
    };
  }
  return {
    id: line,
    kind: 'age',
    algorithm: 'X25519',
    isPostQuantum: false,
  };
}

function parseRecipientLines(content: string): string[] {
  return content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
}

function parseTags(metadata: Record<string, string>): string[] {
  const raw = Object.entries(metadata).find(([k]) => k.toLowerCase() === 'tags')?.[1];
  if (!raw) return [];
  return raw
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
}

/**
 * VaultBackend adapter wrapping Void's existing `gopass` CLI integration.
 * Supports legacy GPG stores, gopass+age stores, and optional mount prefix scoping.
 */
export class GopassBackend implements VaultBackend {
  readonly id: string;
  readonly kind = 'gopass' as const;
  readonly supportsEncryptedIndex = false;
  readonly supportsNativePQ = false;

  private readonly storePath?: string;
  private readonly storePrefix: string;
  private readonly maxBinaryBytes: number;
  private readonly deps: GopassBackendDeps;
  private cachedSummaries: VaultEntrySummary[] | null = null;

  constructor(options: GopassBackendOptions = {}) {
    this.id = options.id || 'default';
    this.storePath = options.storePath || undefined;
    this.storePrefix = normalizeStorePrefix(options.storePrefix);
    this.maxBinaryBytes = options.maxBinaryBytes ?? DEFAULT_MAX_BINARY_BYTES;
    this.deps = createDefaultDeps(options.deps, options.envOverrides);
  }

  private toFullPath(id: string): string {
    const clean = validateRelativeEntryId(id);
    if (!this.storePrefix) {
      return clean;
    }
    return `${this.storePrefix}/${clean}`;
  }

  private fromFullPath(fullPath: string): string | null {
    const clean = fullPath.trim().replace(/^\/+|\/+$/g, '');
    if (!this.storePrefix) {
      return clean;
    }
    if (!clean.startsWith(`${this.storePrefix}/`)) {
      return null;
    }
    return clean.slice(this.storePrefix.length + 1);
  }

  async list(): Promise<VaultEntrySummary[]> {
    const rawPaths = await this.deps.listSecrets();
    const summaries: VaultEntrySummary[] = [];

    for (const fullPath of rawPaths) {
      const relativePath = this.fromFullPath(fullPath);
      if (!relativePath) continue;
      summaries.push({
        id: relativePath,
        path: relativePath,
        type: inferGopassEntryType(relativePath),
        tags: [],
        updatedAt: 0,
        brokerable: false,
        vaultId: this.id,
      });
    }

    this.cachedSummaries = summaries;
    return summaries.map((s) => ({ ...s, tags: [...s.tags] }));
  }

  async get(id: string, _ctx: AccessContext): Promise<VaultEntry> {
    const relativeId = validateRelativeEntryId(id);
    const fullPath = this.toFullPath(relativeId);
    const data = await this.deps.showSecret(fullPath);

    return {
      id: relativeId,
      path: relativeId,
      type: inferGopassEntryType(relativeId, data),
      tags: parseTags(data.metadata),
      updatedAt: 0,
      brokerable: false,
      vaultId: this.id,
      secret: data.password,
      metadata: { ...data.metadata },
      body: data.rawBody,
      ...(data.totpUri ? { totpUri: data.totpUri } : {}),
    };
  }

  async put(entry: VaultEntry, _ctx: AccessContext): Promise<void> {
    const targetId = entry.path || entry.id;
    const fullPath = this.toFullPath(targetId);
    if (entry.totpUri !== undefined) {
      await this.deps.insertSecret(fullPath, entry.secret, entry.metadata, entry.body, entry.totpUri);
    } else {
      await this.deps.insertSecret(fullPath, entry.secret, entry.metadata, entry.body);
    }
    this.cachedSummaries = null;
  }

  async delete(id: string, _ctx: AccessContext): Promise<void> {
    const fullPath = this.toFullPath(id);
    await this.deps.deleteSecret(fullPath);
    this.cachedSummaries = null;
  }

  async move(
    fromId: string,
    toPath: string,
    _ctx: AccessContext,
    options?: { force?: boolean }
  ): Promise<void> {
    const fullFrom = this.toFullPath(fromId);
    const fullTo = this.toFullPath(toPath);
    await this.deps.moveSecret(fullFrom, fullTo, Boolean(options?.force));
    this.cachedSummaries = null;
  }

  /**
   * Stream a binary secret directly from `gopass cat <path>` stdout in RAM.
   * Never writes plaintext to %TEMP% or uses `gopass fscopy`.
   */
  async readBinaryStream(id: string, ctx: AccessContext): Promise<NodeJS.ReadableStream> {
    const fullPath = this.toFullPath(id);
    const child = this.deps.spawnGopass(['cat', fullPath]);
    // Defensively close stdin if a custom spawner left a pipe open (prevents `gopass cat` insert-from-stdin hang).
    if (child.stdin && typeof child.stdin.end === 'function') {
      try {
        if (typeof child.stdin.on === 'function') {
          child.stdin.on('error', () => {
            // Ignore EPIPE if process exits early.
          });
        }
        child.stdin.end();
      } catch {
        // Ignore close errors.
      }
    }
    const output = new PassThrough();
    let stderr = '';
    let settled = false;
    let stdoutEnded = !child.stdout;
    let processClosed = false;
    let exitCode: number | null = null;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      output.destroy(err);
    };

    const finishIfReady = () => {
      if (settled || !processClosed) return;
      if (exitCode !== 0) {
        fail(
          new VaultError(
            `gopass cat exited with code ${exitCode}. ${stderr.trim()}`.trim(),
            'BINARY_READ_FAILED'
          )
        );
        return;
      }
      if (stdoutEnded) {
        settled = true;
        output.end();
      }
    };

    if (ctx.signal) {
      if (ctx.signal.aborted) {
        try {
          child.kill();
        } catch {
          // ignore kill failures
        }
        throw new VaultError('Binary read stream aborted.', 'ABORTED');
      }
      ctx.signal.addEventListener(
        'abort',
        () => {
          try {
            child.kill();
          } catch {
            // ignore kill failures
          }
          fail(new VaultError('Binary read stream aborted.', 'ABORTED'));
        },
        { once: true }
      );
    }

    if (child.stderr) {
      child.stderr.on('data', (chunk: Buffer | string) => {
        stderr += chunk.toString();
      });
    }

    child.on('error', (err: Error) => {
      fail(err);
    });

    child.on('close', (code: number | null) => {
      processClosed = true;
      exitCode = code;
      finishIfReady();
    });

    if (child.stdout) {
      child.stdout.once('end', () => {
        stdoutEnded = true;
        finishIfReady();
      });
      child.stdout.pipe(output, { end: false });
    } else {
      fail(new VaultError('gopass cat process did not provide stdout.', 'BINARY_READ_FAILED'));
    }

    return output;
  }

  /**
   * Buffer the incoming stream in RAM (bounded by `maxBinaryBytes`), pipe it directly
   * into `gopass insert --force <path>` stdin, read back via `gopass cat <path>` to verify
   * SHA-256 byte-for-byte equality, and zeroize all RAM buffers in `finally`.
   *
   * SECURITY NOTE: Never writes a plaintext temp file and never invokes `gopass fscopy`.
   * Throws `VaultError` (`BINARY_INTEGRITY_FAILED`) if the gopass CLI normalizes or alters bytes.
   */
  async writeBinaryStream(
    id: string,
    stream: NodeJS.ReadableStream,
    ctx: AccessContext
  ): Promise<void> {
    const fullPath = this.toFullPath(id);
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let payload: Buffer | null = null;
    let readBack: Buffer | null = null;

    try {
      for await (const chunk of stream as AsyncIterable<Buffer | string | Uint8Array>) {
        if (ctx.signal?.aborted) {
          throw new VaultError('Binary write stream aborted.', 'ABORTED');
        }
        const buf = Buffer.isBuffer(chunk)
          ? chunk
          : typeof chunk === 'string'
            ? Buffer.from(chunk, 'utf8')
            : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > this.maxBinaryBytes) {
          throw new VaultError(
            `Binary secret exceeds maximum allowed size (${this.maxBinaryBytes} bytes).`,
            'PAYLOAD_TOO_LARGE'
          );
        }
        chunks.push(buf);
      }

      payload = Buffer.concat(chunks, totalBytes);
      const expectedDigest = crypto.createHash('sha256').update(payload).digest();

      await this.deps.executeGopassBinary(['insert', '--force', fullPath], payload);

      readBack = await this.deps.executeGopassBinary(['cat', fullPath]);
      const actualDigest = crypto.createHash('sha256').update(readBack).digest();
      if (!crypto.timingSafeEqual(expectedDigest, actualDigest)) {
        throw new VaultError(
          `Binary integrity verification failed for '${id}': payload read back from gopass did not match SHA-256 of written bytes (CLI may have corrupted or normalized binary data).`,
          'BINARY_INTEGRITY_FAILED'
        );
      }

      this.cachedSummaries = null;
    } finally {
      for (const chunk of chunks) {
        chunk.fill(0);
      }
      if (payload) {
        payload.fill(0);
      }
      if (readBack) {
        readBack.fill(0);
      }
    }
  }

  async sync(): Promise<void> {
    await this.deps.syncSecrets();
    this.cachedSummaries = null;
  }

  async getRecipients(): Promise<RecipientInfo[]> {
    const resolvedPath = await this.resolveStorePath();
    if (!resolvedPath) {
      return [];
    }

    const recipients: RecipientInfo[] = [];

    const gpgIdPath = path.join(resolvedPath, '.gpg-id');
    if (this.deps.existsSync(gpgIdPath)) {
      try {
        const content = this.deps.readFileSync(gpgIdPath, 'utf8');
        for (const id of parseRecipientLines(content)) {
          recipients.push({
            id,
            kind: 'openpgp',
            isPostQuantum: false,
          });
        }
      } catch (err) {
        console.error('Failed to read .gpg-id:', err);
      }
    }

    const ageRecipientsPath = path.join(resolvedPath, '.age-recipients');
    if (this.deps.existsSync(ageRecipientsPath)) {
      try {
        const content = this.deps.readFileSync(ageRecipientsPath, 'utf8');
        for (const line of parseRecipientLines(content)) {
          recipients.push(classifyAgeRecipient(line));
        }
      } catch (err) {
        console.error('Failed to read .age-recipients:', err);
      }
    }

    return recipients;
  }

  purgeVolatileState(): void {
    this.cachedSummaries = null;
  }

  private async resolveStorePath(): Promise<string | null> {
    if (this.storePath) {
      return this.storePath;
    }
    try {
      const mounts = await this.deps.listMounts();
      if (this.storePrefix) {
        const match = mounts.find((m) => m.alias === this.storePrefix);
        return match?.path || null;
      }
      const root = mounts.find((m) => m.isRoot) || mounts[0];
      return root?.path || null;
    } catch {
      return null;
    }
  }
}
