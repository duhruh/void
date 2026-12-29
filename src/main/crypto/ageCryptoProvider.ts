import { execFile, spawn } from 'child_process';
import { randomBytes } from 'crypto';
import type { Stats } from 'fs';
import * as fs from 'fs/promises';
import * as path from 'path';
import { StringDecoder } from 'string_decoder';
import { CryptoProviderError } from '../core/errors';
import type {
  AccessContext,
  CryptoHealthCheck,
  CryptoHealthReport,
  CryptoProvider,
  IdentityRef,
  RecipientInfo,
} from '../core/types';
import {
  decryptWithAgePluginC2sp,
  isPluginOnlyIdentityContent,
  type DecryptWithAgePluginOptions,
} from './ageC2spDecryptor';
import {
  YUBIKEY_PQ_CAVEAT,
  detectAgePlugins,
  identifyIdentityPlugin,
  identifyRecipientPlugin,
  parseAgePluginPromptLine,
  type AgePluginInfo,
  type AgePromptHandler,
  type DetectAgePluginsDeps,
} from './agePlugins';

export type AgeBinaryName = 'age' | 'rage';

export interface AgeBinaryInfo {
  available: boolean;
  binary?: AgeBinaryName | string;
  version?: string;
  supportsPQ: boolean;
}

export interface AgeExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  error?: NodeJS.ErrnoException;
}

export interface AgeSpawnOptions {
  stdin: Uint8Array;
  env?: NodeJS.ProcessEnv;
  signal?: AbortSignal;
  timeoutMs?: number;
  killGraceMs?: number;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
  onStderrLine?: (line: string) => void;
}

export interface AgeSpawnResult {
  exitCode: number;
  stdout: Uint8Array;
  stderr: string;
  timedOut?: boolean;
  aborted?: boolean;
  outputLimitExceeded?: 'stdout' | 'stderr';
  error?: NodeJS.ErrnoException;
}

export interface AgeCommandRunner {
  exec: (
    binary: string,
    args: string[],
    options?: { timeoutMs?: number; signal?: AbortSignal }
  ) => Promise<AgeExecResult>;
  spawn: (binary: string, args: string[], options: AgeSpawnOptions) => Promise<AgeSpawnResult>;
}

export interface AgeFsDeps {
  readFile: (filePath: string, encoding: 'utf8') => Promise<string>;
  writeFile: (filePath: string, data: string, encoding: 'utf8') => Promise<void>;
  rename: (oldPath: string, newPath: string) => Promise<void>;
  unlink: (filePath: string) => Promise<void>;
  mkdir: (dirPath: string, options: { recursive: boolean }) => Promise<string | undefined>;
  exists: (filePath: string) => Promise<boolean>;
  stat: (filePath: string) => Promise<Pick<Stats, 'isFile'>>;
}

export interface AgeCryptoProviderConfig {
  binary?: string;
  recipientsFilePath?: string;
  identityPaths?: string[];
  pluginIdentities?: string[];
  promptHandler?: AgePromptHandler;
  encryptTimeoutMs?: number;
  decryptTimeoutMs?: number;
  probeTimeoutMs?: number;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
  runner?: AgeCommandRunner;
  pluginDetector?: (deps?: DetectAgePluginsDeps) => Promise<AgePluginInfo[]>;
  c2spDecryptor?: (options: DecryptWithAgePluginOptions) => Promise<Uint8Array>;
  useC2spForPlugins?: boolean;
  fsDeps?: Partial<AgeFsDeps>;
  platform?: NodeJS.Platform;
}

const DEFAULT_PROBE_TIMEOUT_MS = 5000;
const DEFAULT_ENCRYPT_TIMEOUT_MS = 30_000;
const DEFAULT_DECRYPT_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_STDOUT_BYTES = 52 * 1024 * 1024; // 52 MiB
export const DEFAULT_MAX_STDERR_BYTES = 1 * 1024 * 1024; // 1 MiB
export const DEFAULT_SIGKILL_GRACE_MS = 2000;
const MAX_INLINE_RECIPIENT_ARGS_BYTES = 16 * 1024; // Stay safely under Windows 32 KB CreateProcess limit.

export function zeroizeBuffer(buf: Uint8Array | Buffer | null | undefined): void {
  if (!buf || buf.byteLength === 0) {
    return;
  }
  buf.fill(0);
}

const defaultFsDeps: AgeFsDeps = {
  readFile: (filePath, encoding) => fs.readFile(filePath, { encoding }),
  writeFile: (filePath, data, encoding) => fs.writeFile(filePath, data, { encoding, mode: 0o600 }),
  rename: (oldPath, newPath) => fs.rename(oldPath, newPath),
  unlink: (filePath) => fs.unlink(filePath),
  mkdir: (dirPath, options) => fs.mkdir(dirPath, options),
  exists: async (filePath) => {
    try {
      await fs.access(filePath);
      return true;
    } catch {
      return false;
    }
  },
  stat: (filePath) => fs.stat(filePath),
};

function mergeFsDeps(overrides?: Partial<AgeFsDeps>): AgeFsDeps {
  return {
    ...defaultFsDeps,
    ...overrides,
  };
}

function defaultExec(
  binary: string,
  args: string[],
  options: { timeoutMs?: number; signal?: AbortSignal } = {}
): Promise<AgeExecResult> {
  return new Promise((resolve) => {
    execFile(
      binary,
      args,
      {
        timeout: options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS,
        signal: options.signal,
        windowsHide: true,
        encoding: 'utf8',
      },
      (error, stdout, stderr) => {
        if (error) {
          const errno = error as NodeJS.ErrnoException & { status?: number };
          resolve({
            exitCode: typeof errno.code === 'number' ? errno.code : (errno.status ?? 1),
            stdout: typeof stdout === 'string' ? stdout : '',
            stderr: typeof stderr === 'string' ? stderr : '',
            error: errno,
          });
          return;
        }
        resolve({
          exitCode: 0,
          stdout: typeof stdout === 'string' ? stdout : '',
          stderr: typeof stderr === 'string' ? stderr : '',
        });
      }
    );
  });
}

export function defaultSpawn(
  binary: string,
  args: string[],
  options: AgeSpawnOptions
): Promise<AgeSpawnResult> {
  const maxStdoutBytes = options.maxStdoutBytes ?? DEFAULT_MAX_STDOUT_BYTES;
  const maxStderrBytes = options.maxStderrBytes ?? DEFAULT_MAX_STDERR_BYTES;
  const killGraceMs = options.killGraceMs ?? DEFAULT_SIGKILL_GRACE_MS;

  return new Promise((resolve) => {
    const child = spawn(binary, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      env: options.env ?? process.env,
    });

    const stdoutChunks: Buffer[] = [];
    let stdoutBytes = 0;
    const stderrChunks: string[] = [];
    let stderrBytes = 0;
    const stderrDecoder = new StringDecoder('utf8');
    let stderrRemainder = '';
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let outputLimitExceeded: 'stdout' | 'stderr' | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    let killed = false;

    const zeroizeStdoutChunks = (): void => {
      for (const chunk of stdoutChunks) {
        zeroizeBuffer(chunk);
      }
      stdoutChunks.length = 0;
      stdoutBytes = 0;
    };

    const finish = (result: AgeSpawnResult): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
      if (options.signal && onAbort) {
        options.signal.removeEventListener('abort', onAbort);
      }
      resolve(result);
    };

    const killChild = (): void => {
      if (killed) return;
      killed = true;
      try {
        child.kill('SIGTERM');
      } catch {
        // Process already exited.
      }
      if (killGraceMs >= 0 && !settled) {
        killTimer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // Process already exited.
          }
        }, killGraceMs);
        if (typeof killTimer.unref === 'function') {
          killTimer.unref();
        }
      }
    };

    const timer =
      options.timeoutMs && options.timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            killChild();
          }, options.timeoutMs)
        : undefined;

    let onAbort: (() => void) | undefined;
    if (options.signal) {
      if (options.signal.aborted) {
        aborted = true;
        killChild();
      } else {
        onAbort = () => {
          aborted = true;
          killChild();
        };
        options.signal.addEventListener('abort', onAbort, { once: true });
      }
    }

    child.stdout.on('data', (chunk: Buffer) => {
      if (outputLimitExceeded === 'stdout') {
        zeroizeBuffer(chunk);
        return;
      }
      if (stdoutBytes + chunk.byteLength > maxStdoutBytes) {
        outputLimitExceeded = 'stdout';
        zeroizeBuffer(chunk);
        zeroizeStdoutChunks();
        killChild();
        return;
      }
      stdoutChunks.push(chunk);
      stdoutBytes += chunk.byteLength;
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (outputLimitExceeded === 'stderr') {
        return;
      }
      const nextBytes = stderrBytes + chunk.byteLength;
      const effectiveChunk =
        nextBytes > maxStderrBytes
          ? chunk.subarray(0, Math.max(0, maxStderrBytes - stderrBytes))
          : chunk;
      stderrBytes += effectiveChunk.byteLength;

      if (effectiveChunk.byteLength > 0) {
        const text = stderrDecoder.write(effectiveChunk);
        if (text.length > 0) {
          stderrChunks.push(text);
          if (options.onStderrLine) {
            stderrRemainder += text;
            const lines = stderrRemainder.split(/\r?\n/);
            stderrRemainder = lines.pop() ?? '';
            for (const line of lines) {
              options.onStderrLine(line);
            }
          }
        }
      }

      if (nextBytes > maxStderrBytes) {
        outputLimitExceeded = 'stderr';
        stderrRemainder = '';
        zeroizeStdoutChunks();
        killChild();
      }
    });

    child.on('error', (error: NodeJS.ErrnoException) => {
      zeroizeStdoutChunks();
      finish({
        exitCode: 1,
        stdout: new Uint8Array(0),
        stderr: stderrChunks.join(''),
        timedOut,
        aborted,
        ...(outputLimitExceeded ? { outputLimitExceeded } : {}),
        error,
      });
    });

    child.on('close', (code) => {
      const trailing = stderrDecoder.end();
      if (trailing.length > 0 && outputLimitExceeded !== 'stderr') {
        stderrChunks.push(trailing);
        if (options.onStderrLine) {
          stderrRemainder += trailing;
        }
      }
      if (options.onStderrLine && stderrRemainder.length > 0 && outputLimitExceeded !== 'stderr') {
        options.onStderrLine(stderrRemainder);
        stderrRemainder = '';
      }

      if (outputLimitExceeded) {
        zeroizeStdoutChunks();
        finish({
          exitCode: code ?? 1,
          stdout: new Uint8Array(0),
          stderr: stderrChunks.join(''),
          timedOut,
          aborted,
          outputLimitExceeded,
        });
        return;
      }

      const combined = new Uint8Array(stdoutBytes);
      let offset = 0;
      for (const chunk of stdoutChunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
        zeroizeBuffer(chunk);
      }
      stdoutChunks.length = 0;
      stdoutBytes = 0;

      finish({
        exitCode: code ?? 1,
        stdout: combined,
        stderr: stderrChunks.join(''),
        timedOut,
        aborted,
      });
    });

    if (!aborted) {
      child.stdin.on('error', () => {
        // Ignore EPIPE if process exits early (e.g., invalid recipient).
      });
      child.stdin.end(Buffer.from(options.stdin.buffer, options.stdin.byteOffset, options.stdin.byteLength));
    } else {
      child.stdin.destroy();
    }
  });
}

const defaultCommandRunner: AgeCommandRunner = {
  exec: defaultExec,
  spawn: defaultSpawn,
};

interface ParsedSemver {
  tuple: [number, number, number];
  prerelease?: string;
}

function parseSemver(version: string | undefined): ParsedSemver | null {
  if (!version) {
    return null;
  }
  const match = version.match(/v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?/);
  if (!match) {
    return null;
  }
  return {
    tuple: [Number(match[1]), Number(match[2]), Number(match[3] ?? '0')],
    ...(match[4] ? { prerelease: match[4] } : {}),
  };
}

function compareSemver(a: [number, number, number], b: [number, number, number]): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] - b[1];
  return a[2] - b[2];
}

function extractVersion(output: string): string | undefined {
  const match = output.match(/v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)/);
  return match ? match[1] : undefined;
}

const PQ_HELP_TOKEN_RE = /\b(age1pq1|ml-?kem[-_ ]?768|mlkem768x25519|post-quantum)\b/i;
const PQ_HELP_NEGATED_BEFORE_RE =
  /(?:\bnon-|\b(?:no|not|without|lack(?:s|ing)?|disable[sd]?|does\s+not\s+support|doesn't\s+support|don't\s+support|unsupported)\s+(?:\w+\s+){0,2})(?:age1pq1|ml-?kem[-_ ]?768|mlkem768x25519|post-quantum)\b/i;
const PQ_HELP_NEGATED_AFTER_RE =
  /\b(?:age1pq1|ml-?kem[-_ ]?768|mlkem768x25519|post-quantum)\b(?:\s+\w+){0,3}\s+(?:not\s+supported|unsupported|disabled|unavailable)\b/i;

function helpTextAdvertisesPQ(helpText: string, requireExplicitAge1pq1 = false): boolean {
  const tokenRe = requireExplicitAge1pq1 ? /\bage1pq1\b/i : PQ_HELP_TOKEN_RE;
  for (const line of helpText.split(/\r?\n/)) {
    if (!tokenRe.test(line)) {
      continue;
    }
    if (PQ_HELP_NEGATED_BEFORE_RE.test(line) || PQ_HELP_NEGATED_AFTER_RE.test(line)) {
      continue;
    }
    return true;
  }
  return false;
}

/**
 * Determines whether the detected `age`/`rage` binary version natively supports
 * hybrid post-quantum recipients (`age1pq1...`, ML-KEM-768 + X25519).
 */
export function supportsAgePQVersion(
  binary: string,
  version?: string,
  helpText?: string
): boolean {
  const parsed = parseSemver(version);
  const baseName = path.basename(binary).toLowerCase().replace(/\.exe$/, '');

  // Treat prerelease builds at the exact PQ floor carefully: require explicit age1pq1 in helpText.
  if (parsed?.prerelease) {
    const floor: [number, number, number] | null =
      baseName === 'age' ? [1, 3, 0] : baseName === 'rage' ? [0, 13, 0] : null;
    if (floor && compareSemver(parsed.tuple, floor) === 0) {
      return Boolean(helpText && helpTextAdvertisesPQ(helpText, true));
    }
  }

  if (helpText && helpTextAdvertisesPQ(helpText)) {
    return true;
  }
  if (!parsed) {
    return false;
  }
  if (baseName === 'age') {
    const cmp = compareSemver(parsed.tuple, [1, 3, 0]);
    return cmp > 0 || (cmp === 0 && !parsed.prerelease);
  }
  if (baseName === 'rage') {
    const cmp = compareSemver(parsed.tuple, [0, 13, 0]);
    return cmp > 0 || (cmp === 0 && !parsed.prerelease);
  }
  return false;
}

// Strict lowercase bech32 charset (BIP-173): excludes 1, b, i, o.
const VALID_RECIPIENT_BODY = /^[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{4,}$/;
const CONTROL_CHARS_RE = /[\r\n\0]/;

function isValidBech32Case(value: string): boolean {
  return value === value.toLowerCase() || value === value.toUpperCase();
}

/**
 * Parses a single line from an `.age-recipients` file into a structured `RecipientInfo`.
 * Ignores blank lines and `#` comment lines; supports inline trailing comments (`# label`).
 * Enforces strict bech32 charset and BIP-173 single-case normalization.
 */
export function parseAgeRecipient(line: string): RecipientInfo | null {
  if (typeof line !== 'string' || CONTROL_CHARS_RE.test(line)) {
    return null;
  }
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return null;
  }

  let recipientPart = trimmed;
  let label: string | undefined;
  const commentIndex = trimmed.indexOf('#');
  if (commentIndex !== -1) {
    recipientPart = trimmed.slice(0, commentIndex).trim();
    const rawLabel = trimmed.slice(commentIndex + 1).trim();
    if (rawLabel) {
      label = rawLabel;
    }
  }

  if (!recipientPart || /\s/.test(recipientPart) || !isValidBech32Case(recipientPart)) {
    return null;
  }

  const normalized = recipientPart.toLowerCase();
  const labelProp = label ? { label } : {};

  if (normalized.startsWith('age1tagpq1')) {
    const body = normalized.slice('age1tagpq1'.length);
    if (!VALID_RECIPIENT_BODY.test(body)) {
      return null;
    }
    return {
      id: normalized,
      ...labelProp,
      kind: 'age-pq',
      algorithm: 'mlkem768-p256-tag',
      isPostQuantum: true,
      isHardwareBacked: true,
    };
  }

  if (normalized.startsWith('age1tag1')) {
    const body = normalized.slice('age1tag1'.length);
    if (!VALID_RECIPIENT_BODY.test(body)) {
      return null;
    }
    return {
      id: normalized,
      ...labelProp,
      kind: 'age-plugin',
      algorithm: 'p256-tag',
      isPostQuantum: false,
      isHardwareBacked: true,
    };
  }

  if (normalized.startsWith('age1pq1')) {
    const body = normalized.slice('age1pq1'.length);
    if (!VALID_RECIPIENT_BODY.test(body)) {
      return null;
    }
    return {
      id: normalized,
      ...labelProp,
      kind: 'age-pq',
      algorithm: 'mlkem768-x25519',
      isPostQuantum: true,
      isHardwareBacked: false,
    };
  }

  const pluginName = identifyRecipientPlugin(normalized);
  if (pluginName) {
    const prefix = `age1${pluginName.replace(/-/g, '')}1`;
    const body = normalized.slice(prefix.length);
    if (!VALID_RECIPIENT_BODY.test(body)) {
      return null;
    }
    return {
      id: normalized,
      ...labelProp,
      kind: 'age-plugin',
      algorithm: pluginName,
      isPostQuantum: false,
      isHardwareBacked: true,
    };
  }

  if (normalized.startsWith('age1')) {
    const body = normalized.slice('age1'.length);
    if (!VALID_RECIPIENT_BODY.test(body)) {
      return null;
    }
    return {
      id: normalized,
      ...labelProp,
      kind: 'age',
      algorithm: 'x25519',
      isPostQuantum: false,
      isHardwareBacked: false,
    };
  }

  return null;
}

function validateRecipientForSerialization(recipient: RecipientInfo): RecipientInfo {
  if (!recipient || typeof recipient.id !== 'string') {
    throw new CryptoProviderError('Invalid age recipient: missing id.');
  }
  if (CONTROL_CHARS_RE.test(recipient.id) || recipient.id.includes('#') || /\s/.test(recipient.id)) {
    throw new CryptoProviderError('Invalid age recipient: contains disallowed whitespace, comment, or control characters.');
  }
  if (recipient.label !== undefined) {
    if (typeof recipient.label !== 'string' || CONTROL_CHARS_RE.test(recipient.label)) {
      throw new CryptoProviderError('Invalid age recipient label: must not contain newline or NUL characters.');
    }
  }
  const parsed = parseAgeRecipient(recipient.id);
  if (!parsed) {
    throw new CryptoProviderError(`Invalid age recipient: ${recipient.id}`);
  }
  return {
    ...parsed,
    ...(recipient.label ? { label: recipient.label } : {}),
  };
}

export function parseAgeRecipientsFile(content: string): RecipientInfo[] {
  if (typeof content !== 'string' || content.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const recipients: RecipientInfo[] = [];
  for (const line of content.split(/\r?\n/)) {
    const parsed = parseAgeRecipient(line);
    if (parsed && !seen.has(parsed.id)) {
      seen.add(parsed.id);
      recipients.push(parsed);
    }
  }
  return recipients;
}

export function formatAgeRecipientsFile(recipients: RecipientInfo[]): string {
  const lines = recipients.map((recipient) => {
    const validated = validateRecipientForSerialization(recipient);
    return validated.label ? `${validated.id} # ${validated.label}` : validated.id;
  });
  return `${lines.join('\n')}\n`;
}

export async function readRecipientsFile(
  filePath: string,
  fsDepsOverrides?: Partial<AgeFsDeps>
): Promise<RecipientInfo[]> {
  const fsDeps = mergeFsDeps(fsDepsOverrides);
  const content = await fsDeps.readFile(filePath, 'utf8');
  return parseAgeRecipientsFile(content);
}

export async function writeRecipientsFile(
  filePath: string,
  recipients: RecipientInfo[],
  fsDepsOverrides?: Partial<AgeFsDeps>
): Promise<void> {
  if (!Array.isArray(recipients) || recipients.length === 0) {
    throw new CryptoProviderError('Cannot write an empty .age-recipients file.');
  }
  const content = formatAgeRecipientsFile(recipients);

  const fsDeps = mergeFsDeps(fsDepsOverrides);
  const dir = path.dirname(filePath);
  await fsDeps.mkdir(dir, { recursive: true });

  const tmpPath = `${filePath}.tmp.${process.pid}.${randomBytes(8).toString('hex')}`;

  try {
    await fsDeps.writeFile(tmpPath, content, 'utf8');
    await fsDeps.rename(tmpPath, filePath);
  } catch (err) {
    try {
      await fsDeps.unlink(tmpPath);
    } catch {
      // Best-effort cleanup.
    }
    throw new CryptoProviderError(`Failed to write recipients file atomically: ${filePath}`, err);
  }
}

function sanitizeStderr(stderr: string): string {
  return stderr.trim().split(/\r?\n/).slice(-5).join(' ').slice(0, 500);
}

export class AgeCryptoProvider implements CryptoProvider {
  readonly kind = 'age' as const;

  private readonly runner: AgeCommandRunner;
  private readonly fsDeps: AgeFsDeps;
  private readonly pluginDetector: (deps?: DetectAgePluginsDeps) => Promise<AgePluginInfo[]>;
  private readonly configuredBinary?: string;
  private readonly recipientsFilePath?: string;
  private readonly identityPaths: string[];
  private readonly pluginIdentities: string[];
  private readonly encryptTimeoutMs: number;
  private readonly decryptTimeoutMs: number;
  private readonly probeTimeoutMs: number;
  private readonly maxStdoutBytes: number;
  private readonly maxStderrBytes: number;
  private readonly platform: NodeJS.Platform;
  private readonly c2spDecryptor: (options: DecryptWithAgePluginOptions) => Promise<Uint8Array>;
  private readonly useC2spForPlugins: boolean;
  private promptHandler?: AgePromptHandler;
  private cachedBinaryInfo: AgeBinaryInfo | null = null;

  constructor(config: AgeCryptoProviderConfig = {}) {
    this.configuredBinary = config.binary;
    this.recipientsFilePath = config.recipientsFilePath;
    this.identityPaths = [...(config.identityPaths ?? [])];
    this.pluginIdentities = [...(config.pluginIdentities ?? [])];
    this.promptHandler = config.promptHandler;
    this.encryptTimeoutMs = config.encryptTimeoutMs ?? DEFAULT_ENCRYPT_TIMEOUT_MS;
    this.decryptTimeoutMs = config.decryptTimeoutMs ?? DEFAULT_DECRYPT_TIMEOUT_MS;
    this.probeTimeoutMs = config.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
    this.maxStdoutBytes = config.maxStdoutBytes ?? DEFAULT_MAX_STDOUT_BYTES;
    this.maxStderrBytes = config.maxStderrBytes ?? DEFAULT_MAX_STDERR_BYTES;
    this.runner = config.runner ?? defaultCommandRunner;
    this.pluginDetector = config.pluginDetector ?? detectAgePlugins;
    this.c2spDecryptor = config.c2spDecryptor ?? decryptWithAgePluginC2sp;
    this.useC2spForPlugins = config.useC2spForPlugins ?? true;
    this.fsDeps = mergeFsDeps(config.fsDeps);
    this.platform = config.platform ?? process.platform;
  }

  get supportsPQ(): boolean {
    return Boolean(this.cachedBinaryInfo?.supportsPQ);
  }

  setPromptHandler(handler: AgePromptHandler | undefined): void {
    this.promptHandler = handler;
  }

  clearCache(): void {
    this.cachedBinaryInfo = null;
  }

  async detectBinary(forceRefresh = false): Promise<AgeBinaryInfo> {
    if (this.cachedBinaryInfo && !forceRefresh) {
      return this.cachedBinaryInfo;
    }

    const candidates = this.configuredBinary ? [this.configuredBinary] : ['age', 'rage'];
    for (const candidate of candidates) {
      const versionResult = await this.runner.exec(candidate, ['--version'], {
        timeoutMs: this.probeTimeoutMs,
      });
      if (versionResult.error?.code === 'ENOENT') {
        continue;
      }
      if (versionResult.exitCode !== 0 || versionResult.error) {
        continue;
      }

      const version = extractVersion(`${versionResult.stdout}\n${versionResult.stderr}`);
      let supportsPQ = supportsAgePQVersion(candidate, version);

      if (!supportsPQ) {
        const helpResult = await this.runner.exec(candidate, ['--help'], {
          timeoutMs: this.probeTimeoutMs,
        });
        if (helpResult.exitCode === 0 && !helpResult.error) {
          supportsPQ = supportsAgePQVersion(
            candidate,
            version,
            `${helpResult.stdout}\n${helpResult.stderr}`
          );
        }
      }

      const info: AgeBinaryInfo = {
        available: true,
        binary: candidate,
        ...(version ? { version } : {}),
        supportsPQ,
      };
      this.cachedBinaryInfo = info;
      return info;
    }

    const missing: AgeBinaryInfo = {
      available: false,
      supportsPQ: false,
    };
    this.cachedBinaryInfo = null;
    return missing;
  }

  async readRecipients(filePath: string): Promise<RecipientInfo[]> {
    return readRecipientsFile(filePath, this.fsDeps);
  }

  async writeRecipients(filePath: string, recipients: RecipientInfo[]): Promise<void> {
    return writeRecipientsFile(filePath, recipients, this.fsDeps);
  }

  async encrypt(plaintext: Uint8Array, recipients: RecipientInfo[]): Promise<Uint8Array> {
    if (!Array.isArray(recipients) || recipients.length === 0) {
      throw new CryptoProviderError('At least one age recipient is required to encrypt.');
    }

    const validatedRecipients = recipients.map((recipient) => validateRecipientForSerialization(recipient));

    const binaryInfo = await this.detectBinary();
    if (!binaryInfo.available || !binaryInfo.binary) {
      throw new CryptoProviderError(
        'No age-compatible binary (age or rage) was found on PATH. Install age v1.3+ for hybrid PQ support.'
      );
    }

    const hasPQRecipient = validatedRecipients.some((r) => r.kind === 'age-pq');
    if (hasPQRecipient && !binaryInfo.supportsPQ) {
      throw new CryptoProviderError(
        `Detected ${binaryInfo.binary}${binaryInfo.version ? ` v${binaryInfo.version}` : ''} does not support hybrid post-quantum recipients (age1pq1...). Upgrade to age v1.3+ or a PQ-capable rage build.`
      );
    }

    const inlineArgsBytes = validatedRecipients.reduce((sum, r) => sum + r.id.length + 4, 0);
    if (inlineArgsBytes > MAX_INLINE_RECIPIENT_ARGS_BYTES) {
      // Avoid OS argv limits (e.g., Windows 32 KB CreateProcess limit with 16+ ~2 KB age1pq1 keys).
      const os = await import('os');
      const tmpRecipientsPath = path.join(
        os.tmpdir(),
        `void-age-recipients-${process.pid}-${randomBytes(8).toString('hex')}.txt`
      );
      try {
        await this.fsDeps.writeFile(tmpRecipientsPath, formatAgeRecipientsFile(validatedRecipients), 'utf8');
        return await this.runEncrypt(binaryInfo.binary, ['--encrypt', '-R', tmpRecipientsPath], plaintext);
      } finally {
        try {
          await this.fsDeps.unlink(tmpRecipientsPath);
        } catch {
          // Best-effort cleanup of public-key recipients file.
        }
      }
    }

    const args = [
      '--encrypt',
      ...validatedRecipients.flatMap((recipient) => ['-r', recipient.id]),
    ];
    return this.runEncrypt(binaryInfo.binary, args, plaintext);
  }

  /**
   * Encrypts plaintext using an on-disk `.age-recipients` file via `-R <path>`,
   * avoiding OS command-line length limits (e.g. Windows 32 KB `argv` limit with
   * ~16+ ~2,000-char `age1pq1...` recipients).
   */
  async encryptWithRecipientsFile(
    plaintext: Uint8Array,
    recipientsFilePath: string
  ): Promise<Uint8Array> {
    if (typeof recipientsFilePath !== 'string' || CONTROL_CHARS_RE.test(recipientsFilePath)) {
      throw new CryptoProviderError('Invalid recipients file path.');
    }
    const trimmedPath = recipientsFilePath.trim();
    if (!trimmedPath || trimmedPath === '-' || trimmedPath.startsWith('-')) {
      throw new CryptoProviderError('Invalid recipients file path: must not be empty or start with "-".');
    }

    const recipients = await this.readRecipients(trimmedPath);
    if (recipients.length === 0) {
      throw new CryptoProviderError(`No valid recipients found in ${trimmedPath}.`);
    }

    const binaryInfo = await this.detectBinary();
    if (!binaryInfo.available || !binaryInfo.binary) {
      throw new CryptoProviderError(
        'No age-compatible binary (age or rage) was found on PATH. Install age v1.3+ for hybrid PQ support.'
      );
    }

    const hasPQRecipient = recipients.some((r) => r.kind === 'age-pq');
    if (hasPQRecipient && !binaryInfo.supportsPQ) {
      throw new CryptoProviderError(
        `Detected ${binaryInfo.binary}${binaryInfo.version ? ` v${binaryInfo.version}` : ''} does not support hybrid post-quantum recipients (age1pq1...). Upgrade to age v1.3+ or a PQ-capable rage build.`
      );
    }

    return this.runEncrypt(binaryInfo.binary, ['--encrypt', '-R', trimmedPath], plaintext);
  }

  private async runEncrypt(
    binary: string,
    args: string[],
    plaintext: Uint8Array
  ): Promise<Uint8Array> {
    const transientPlaintext = new Uint8Array(plaintext.byteLength);
    transientPlaintext.set(plaintext);

    try {
      const result = await this.runner.spawn(binary, args, {
        stdin: transientPlaintext,
        timeoutMs: this.encryptTimeoutMs,
        maxStdoutBytes: this.maxStdoutBytes,
        maxStderrBytes: this.maxStderrBytes,
      });

      if (result.outputLimitExceeded) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `age encryption aborted: ${result.outputLimitExceeded} output exceeded maximum limit.`
        );
      }

      if (result.error?.code === 'ENOENT') {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `Encryption binary '${binary}' could not be executed.`,
          result.error
        );
      }

      if (result.timedOut) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `age encryption timed out after ${this.encryptTimeoutMs}ms.`
        );
      }

      if (result.error || result.exitCode !== 0) {
        zeroizeBuffer(result.stdout);
        const detail = sanitizeStderr(result.stderr);
        throw new CryptoProviderError(
          `age encryption failed${detail ? `: ${detail}` : ` (exit code ${result.exitCode}).`}`,
          result.error
        );
      }

      if (result.stdout.byteLength === 0) {
        throw new CryptoProviderError('age encryption returned empty ciphertext.');
      }

      return result.stdout;
    } finally {
      zeroizeBuffer(transientPlaintext);
    }
  }

  private async validateIdentityArg(identity: IdentityRef): Promise<string> {
    if (!identity || typeof identity.id !== 'string') {
      throw new CryptoProviderError('A valid age identity reference is required to decrypt.');
    }

    const raw = identity.metadata?.identityFile ?? identity.id;
    if (typeof raw !== 'string') {
      throw new CryptoProviderError('A valid age identity reference is required to decrypt.');
    }
    if (CONTROL_CHARS_RE.test(raw) || CONTROL_CHARS_RE.test(identity.id)) {
      throw new CryptoProviderError('Invalid age identity: control characters are not allowed.');
    }

    const identityArg = raw.trim();
    if (identityArg.length === 0) {
      throw new CryptoProviderError('A valid age identity reference is required to decrypt.');
    }
    if (identityArg === '-' || identityArg.startsWith('-')) {
      throw new CryptoProviderError(
        `Invalid age identity '${identityArg}': values starting with '-' are rejected to prevent flag injection.`
      );
    }
    if (identityArg.toLowerCase().startsWith('plugin:')) {
      throw new CryptoProviderError(
        `Synthetic plugin reference '${identityArg}' is not a decryptable identity file. Configure an identity or plugin stub file path.`
      );
    }
    if (identityArg.toUpperCase().startsWith('AGE-SECRET-KEY-')) {
      throw new CryptoProviderError(
        'Inline AGE-SECRET-KEY-* values cannot be passed to age -i (would expose private key in process argv). Store the key in a file with 0600 permissions.'
      );
    }
    if (identityArg.toUpperCase().startsWith('AGE-PLUGIN-')) {
      const isFile = await this.isExistingRegularFile(identityArg);
      if (!isFile) {
        throw new CryptoProviderError(
          `Inline AGE-PLUGIN-* identity '${identityArg}' does not resolve to an existing regular file on disk.`
        );
      }
    }

    return identityArg;
  }

  private async isExistingRegularFile(filePath: string): Promise<boolean> {
    try {
      const st = await this.fsDeps.stat(filePath);
      return st.isFile();
    } catch {
      return false;
    }
  }

  async decrypt(
    ciphertext: Uint8Array,
    identity: IdentityRef,
    ctx: AccessContext = {}
  ): Promise<Uint8Array> {
    const identityArg = await this.validateIdentityArg(identity);

    if (ctx.signal?.aborted) {
      throw new CryptoProviderError('age decryption was aborted before starting.');
    }

    // If the identity file contains only AGE-PLUGIN-* hardware stubs, decrypt natively
    // via our C2SP `identity-v1` host so interactive PIN/Touch/Confirm prompts flow
    // through Void Gatekeeper instead of failing on headless stderr.
    let useC2spPluginHost = false;
    if (this.useC2spForPlugins) {
      try {
        const st = await this.fsDeps.stat(identityArg);
        if (st.isFile()) {
          const content = await this.fsDeps.readFile(identityArg, 'utf8');
          useC2spPluginHost = isPluginOnlyIdentityContent(content);
        }
      } catch {
        // Fall through to standard age CLI error reporting if unreadable.
      }
    }

    if (useC2spPluginHost) {
      return this.c2spDecryptor({
        ciphertext,
        identityFilePath: identityArg,
        promptHandler: this.promptHandler,
        signal: ctx.signal,
        timeoutMs: this.decryptTimeoutMs,
      });
    }

    const binaryInfo = await this.detectBinary();
    if (!binaryInfo.available || !binaryInfo.binary) {
      throw new CryptoProviderError(
        'No age-compatible binary (age or rage) was found on PATH. Install age v1.3+ to decrypt.'
      );
    }

    const args = ['--decrypt', '-i', identityArg];

    const transientCiphertext = new Uint8Array(ciphertext.byteLength);
    transientCiphertext.set(ciphertext);

    const abortController = new AbortController();
    const touchAbortController = new AbortController();
    const onCallerAbort = (): void => abortController.abort();
    const onAbortForTouch = (): void => touchAbortController.abort();
    abortController.signal.addEventListener('abort', onAbortForTouch, { once: true });
    if (ctx.signal) {
      ctx.signal.addEventListener('abort', onCallerAbort, { once: true });
    }

    let promptRejected = false;
    let unsupportedPromptKind: 'request-secret' | 'confirm' | undefined;
    let promptError: unknown;
    let promptChain: Promise<void> = Promise.resolve();

    const failUnsupportedInteractive = (kind: 'request-secret' | 'confirm'): void => {
      if (!unsupportedPromptKind) {
        unsupportedPromptKind = kind;
      }
      abortController.abort();
    };

    const onStderrLine = (line: string): void => {
      const pluginHint = identity.plugin ?? identifyIdentityPlugin(identity.id) ?? undefined;
      const parsedPrompt = parseAgePluginPromptLine(line, pluginHint);
      if (!parsedPrompt) {
        return;
      }

      // Never silently discard secrets or hang waiting on stdin: headless `age` stderr
      // has no interactive C2SP plugin host or AGE_PASSPHRASE_FD transport.
      if (parsedPrompt.kind === 'request-secret') {
        failUnsupportedInteractive('request-secret');
        return;
      }

      if (parsedPrompt.kind === 'confirm') {
        if (!this.promptHandler) {
          failUnsupportedInteractive('confirm');
          return;
        }
        promptChain = promptChain.then(async () => {
          try {
            const response = await this.promptHandler!(parsedPrompt, abortController.signal);
            if (response?.accepted === false) {
              promptRejected = true;
              abortController.abort();
              return;
            }
            failUnsupportedInteractive('confirm');
          } catch (err) {
            promptError = err;
            abortController.abort();
          }
        });
        return;
      }

      if (!this.promptHandler) {
        return;
      }

      promptChain = promptChain.then(async () => {
        try {
          await this.promptHandler!(
            parsedPrompt,
            parsedPrompt.kind === 'touch' ? touchAbortController.signal : abortController.signal
          );
        } catch (err) {
          promptError = err;
          abortController.abort();
        }
      });
    };

    try {
      const result = await this.runner.spawn(binaryInfo.binary, args, {
        stdin: transientCiphertext,
        signal: abortController.signal,
        timeoutMs: this.decryptTimeoutMs,
        maxStdoutBytes: this.maxStdoutBytes,
        maxStderrBytes: this.maxStderrBytes,
        onStderrLine,
      });

      await promptChain;

      if (promptRejected) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError('Decryption cancelled: plugin confirmation was rejected.');
      }

      if (unsupportedPromptKind) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `Interactive age prompt ('${unsupportedPromptKind}') cannot be answered over headless stderr. ` +
            'Use Void Gatekeeper (C2SP plugin host / AGE_PASSPHRASE_FD) or a hardware plugin stub with a TTY.'
        );
      }

      if (promptError !== undefined) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError('age plugin prompt handler failed.', promptError);
      }

      if (result.outputLimitExceeded) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `age decryption aborted: ${result.outputLimitExceeded} output exceeded maximum limit.`
        );
      }

      if (result.error?.code === 'ENOENT') {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `Decryption binary '${binaryInfo.binary}' could not be executed.`,
          result.error
        );
      }

      if (result.timedOut) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `age decryption timed out after ${this.decryptTimeoutMs}ms (hardware plugin touch may have timed out).`
        );
      }

      if (result.aborted || abortController.signal.aborted) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError('age decryption was aborted.');
      }

      if (result.error || result.exitCode !== 0) {
        zeroizeBuffer(result.stdout);
        const detail = sanitizeStderr(result.stderr);
        if (/no identity matched|unknown identity|invalid identity/i.test(detail)) {
          throw new CryptoProviderError(`Invalid or unmatched age identity: ${detail}`, result.error);
        }
        throw new CryptoProviderError(
          `age decryption failed${detail ? `: ${detail}` : ` (exit code ${result.exitCode}).`}`,
          result.error
        );
      }

      return result.stdout;
    } finally {
      touchAbortController.abort();
      abortController.signal.removeEventListener('abort', onAbortForTouch);
      if (ctx.signal) {
        ctx.signal.removeEventListener('abort', onCallerAbort);
      }
      zeroizeBuffer(transientCiphertext);
    }
  }

  async detectPlugins(): Promise<AgePluginInfo[]> {
    return this.pluginDetector({ platform: this.platform });
  }

  async listAvailablePlugins(): Promise<AgePluginInfo[]> {
    const plugins = await this.detectPlugins();
    return plugins.filter((p) => p.available);
  }

  async listIdentities(): Promise<IdentityRef[]> {
    const identities: IdentityRef[] = [];
    const seen = new Set<string>();

    const add = (ref: IdentityRef): void => {
      if (seen.has(ref.id)) return;
      seen.add(ref.id);
      identities.push(ref);
    };

    for (const identityPath of this.identityPaths) {
      if (
        !identityPath ||
        CONTROL_CHARS_RE.test(identityPath) ||
        identityPath.trim().startsWith('-') ||
        identityPath.trim().toLowerCase().startsWith('plugin:') ||
        identityPath.trim().toUpperCase().startsWith('AGE-SECRET-KEY-')
      ) {
        continue;
      }
      const exists = await this.fsDeps.exists(identityPath);
      if (!exists) {
        continue;
      }
      add({
        id: identityPath,
        label: path.basename(identityPath),
        provider: 'age',
        metadata: { identityFile: identityPath },
      });
    }

    for (const pluginIdentity of this.pluginIdentities) {
      if (
        !pluginIdentity ||
        CONTROL_CHARS_RE.test(pluginIdentity) ||
        pluginIdentity.trim().startsWith('-') ||
        pluginIdentity.trim().toLowerCase().startsWith('plugin:') ||
        pluginIdentity.trim().toUpperCase().startsWith('AGE-SECRET-KEY-')
      ) {
        continue;
      }
      const exists = await this.fsDeps.exists(pluginIdentity);
      if (!exists) {
        continue;
      }
      const pluginName = identifyIdentityPlugin(path.basename(pluginIdentity));
      add({
        id: pluginIdentity,
        label: pluginName ? `age-plugin-${pluginName}` : path.basename(pluginIdentity),
        provider: 'age',
        ...(pluginName ? { plugin: pluginName, isHardwareBacked: true } : {}),
        metadata: { identityFile: pluginIdentity },
      });
    }

    return identities;
  }

  async healthCheck(): Promise<CryptoHealthReport> {
    const checks: CryptoHealthCheck[] = [];
    const binaryInfo = await this.detectBinary(true);

    if (!binaryInfo.available) {
      checks.push({
        id: 'binary-availability',
        severity: 'risk',
        message: 'Neither `age` nor `rage` was found on PATH.',
        remediation:
          'Install age v1.3+ (https://github.com/FiloSottile/age) for native hybrid post-quantum (age1pq1...) support.',
      });
    } else {
      checks.push({
        id: 'binary-availability',
        severity: 'pass',
        message: `Found ${binaryInfo.binary}${binaryInfo.version ? ` v${binaryInfo.version}` : ''}.`,
      });
    }

    if (binaryInfo.available && binaryInfo.supportsPQ) {
      checks.push({
        id: 'pq-capability',
        severity: 'pass',
        message: `${binaryInfo.binary} supports hybrid post-quantum recipients (ML-KEM-768 + X25519 / age1pq1...).`,
      });
    } else if (binaryInfo.available) {
      checks.push({
        id: 'pq-capability',
        severity: 'warn',
        message: `${binaryInfo.binary}${binaryInfo.version ? ` v${binaryInfo.version}` : ''} does not report hybrid post-quantum (age1pq1...) support.`,
        remediation: 'Upgrade to age v1.3+ or rage v0.13+ to enable ML-KEM-768 + X25519 recipients.',
      });
    }

    const plugins = await this.detectPlugins();
    const pluginMap = new Map<string, AgePluginInfo>(plugins.map((p) => [p.name, p]));
    const availablePlugins = plugins.filter((p) => p.available);

    if (availablePlugins.length > 0) {
      checks.push({
        id: 'hardware-plugins',
        severity: 'pass',
        message: `Detected hardware plugins: ${availablePlugins.map((p) => p.binary).join(', ')}.`,
      });
    } else {
      checks.push({
        id: 'hardware-plugins',
        severity: 'info',
        message: 'No age hardware plugins (yubikey, fido2-hmac, tpm, se) detected on PATH.',
        remediation: 'Install age-plugin-yubikey, age-plugin-fido2-hmac, age-plugin-tpm, or age-plugin-se for hardware-backed keys.',
      });
    }

    let recipients: RecipientInfo[] = [];
    let hasRecipientsFile = false;

    if (this.recipientsFilePath) {
      const exists = await this.fsDeps.exists(this.recipientsFilePath);
      if (!exists) {
        checks.push({
          id: 'recipients-file',
          severity: 'warn',
          message: `Recipients file not found at ${this.recipientsFilePath}.`,
          remediation: 'Create .age-recipients with at least two recipients (primary + offline recovery).',
        });
      } else {
        hasRecipientsFile = true;
        try {
          recipients = await this.readRecipients(this.recipientsFilePath);
        } catch (err) {
          checks.push({
            id: 'recipients-file',
            severity: 'risk',
            message: `Failed to read recipients file: ${err instanceof Error ? err.message : String(err)}`,
          });
        }
      }
    }

    const yubikeyInfo = pluginMap.get('yubikey');
    const hasYubiKeyOrTaggedPQRecipient = recipients.some(
      (r) => identifyRecipientPlugin(r.id) === 'yubikey' || r.algorithm === 'mlkem768-p256-tag'
    );
    if (yubikeyInfo?.available || hasYubiKeyOrTaggedPQRecipient) {
      checks.push({
        id: 'yubikey-pq-caveat',
        severity: hasYubiKeyOrTaggedPQRecipient ? 'warn' : 'info',
        message: YUBIKEY_PQ_CAVEAT,
        remediation:
          'Keep a separate offline hybrid PQ (age1pq1...) recovery recipient in .age-recipients until native ML-KEM YubiKeys ship.',
      });
    }

    if (hasRecipientsFile) {
      if (recipients.length === 0) {
        checks.push({
          id: 'recipient-redundancy',
          severity: 'risk',
          message: 'No valid recipients found in .age-recipients.',
          remediation: 'Add at least two valid age recipients to avoid permanent lockout.',
        });
      } else if (recipients.length === 1) {
        checks.push({
          id: 'recipient-redundancy',
          severity: 'warn',
          message: 'Only 1 recipient configured (single point of failure).',
          remediation: 'Add a backup/recovery recipient (e.g., offline hybrid PQ key or secondary hardware key).',
        });
      } else {
        checks.push({
          id: 'recipient-redundancy',
          severity: 'pass',
          message: `${recipients.length} recipients configured for redundancy.`,
        });
      }

      const hasPQRecipient = recipients.some((r) => r.isPostQuantum);
      if (recipients.length > 0) {
        if (hasPQRecipient) {
          checks.push({
            id: 'recipients-pq',
            severity: 'pass',
            message: 'Recipients include hybrid post-quantum (age1pq1... / age1tagpq1...) protection.',
          });
        } else {
          checks.push({
            id: 'recipients-pq',
            severity: 'warn',
            message: 'No hybrid post-quantum (age1pq1... / age1tagpq1...) recipient found in .age-recipients.',
            remediation: 'Add an age1pq1... recipient generated with age v1.3+ to protect against harvest-now-decrypt-later threats.',
          });
        }
      }

      const missingRequiredPlugins = new Set<string>();
      for (const recipient of recipients) {
        const pluginName = identifyRecipientPlugin(recipient.id);
        if (!pluginName) continue;
        const info = pluginMap.get(pluginName);
        if (info && !info.available) {
          missingRequiredPlugins.add(pluginName);
        }
      }
      for (const pluginName of missingRequiredPlugins) {
        const info = pluginMap.get(pluginName);
        if (!info) continue;
        checks.push({
          id: `missing-plugin-${pluginName}`,
          severity: 'risk',
          message: `Recipients reference ${info.binary}, but the binary is not installed.`,
          remediation: info.setupGuide,
        });
      }
    }

    return {
      provider: this.kind,
      available: binaryInfo.available,
      ...(binaryInfo.version ? { version: binaryInfo.version } : {}),
      supportsPQ: binaryInfo.supportsPQ,
      checks,
    };
  }
}
