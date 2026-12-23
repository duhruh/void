import { execFile, spawn } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';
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
  onStderrLine?: (line: string) => void;
}

export interface AgeSpawnResult {
  exitCode: number;
  stdout: Uint8Array;
  stderr: string;
  timedOut?: boolean;
  aborted?: boolean;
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
  runner?: AgeCommandRunner;
  pluginDetector?: (deps?: DetectAgePluginsDeps) => Promise<AgePluginInfo[]>;
  fsDeps?: Partial<AgeFsDeps>;
  platform?: NodeJS.Platform;
}

const DEFAULT_PROBE_TIMEOUT_MS = 5000;
const DEFAULT_ENCRYPT_TIMEOUT_MS = 30_000;
const DEFAULT_DECRYPT_TIMEOUT_MS = 60_000;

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

function defaultSpawn(
  binary: string,
  args: string[],
  options: AgeSpawnOptions
): Promise<AgeSpawnResult> {
  return new Promise((resolve) => {
    const child = spawn(binary, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      env: options.env ?? process.env,
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: string[] = [];
    let stderrRemainder = '';
    let settled = false;
    let timedOut = false;
    let aborted = false;

    const finish = (result: AgeSpawnResult): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (options.signal && onAbort) {
        options.signal.removeEventListener('abort', onAbort);
      }
      resolve(result);
    };

    const killChild = (): void => {
      try {
        child.kill('SIGTERM');
      } catch {
        // Process already exited.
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
      stdoutChunks.push(chunk);
    });

    child.stderr.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stderrChunks.push(text);
      if (options.onStderrLine) {
        stderrRemainder += text;
        const lines = stderrRemainder.split(/\r?\n/);
        stderrRemainder = lines.pop() ?? '';
        for (const line of lines) {
          options.onStderrLine(line);
        }
      }
    });

    child.on('error', (error: NodeJS.ErrnoException) => {
      for (const chunk of stdoutChunks) {
        zeroizeBuffer(chunk);
      }
      finish({
        exitCode: 1,
        stdout: new Uint8Array(0),
        stderr: stderrChunks.join(''),
        timedOut,
        aborted,
        error,
      });
    });

    child.on('close', (code) => {
      if (options.onStderrLine && stderrRemainder.length > 0) {
        options.onStderrLine(stderrRemainder);
        stderrRemainder = '';
      }
      const total = stdoutChunks.reduce((sum, c) => sum + c.byteLength, 0);
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const chunk of stdoutChunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
        zeroizeBuffer(chunk);
      }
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

function parseSemver(version: string | undefined): [number, number, number] | null {
  if (!version) {
    return null;
  }
  const match = version.match(/v?(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) {
    return null;
  }
  return [Number(match[1]), Number(match[2]), Number(match[3] ?? '0')];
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

/**
 * Determines whether the detected `age`/`rage` binary version natively supports
 * hybrid post-quantum recipients (`age1pq1...`, ML-KEM-768 + X25519).
 */
export function supportsAgePQVersion(
  binary: string,
  version?: string,
  helpText?: string
): boolean {
  if (helpText && /\b(age1pq1|ml-?kem[-_ ]?768|mlkem768x25519|post-quantum)\b/i.test(helpText)) {
    return true;
  }
  const parsed = parseSemver(version);
  if (!parsed) {
    return false;
  }
  const baseName = path.basename(binary).toLowerCase().replace(/\.exe$/, '');
  if (baseName === 'age') {
    return compareSemver(parsed, [1, 3, 0]) >= 0;
  }
  if (baseName === 'rage') {
    return compareSemver(parsed, [0, 12, 0]) >= 0;
  }
  return false;
}

const VALID_RECIPIENT_BODY = /^[a-z0-9]{4,}$/;

/**
 * Parses a single line from an `.age-recipients` file into a structured `RecipientInfo`.
 * Ignores blank lines and `#` comment lines; supports inline trailing comments (`# label`).
 */
export function parseAgeRecipient(line: string): RecipientInfo | null {
  if (typeof line !== 'string') {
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

  if (!recipientPart || /\s/.test(recipientPart)) {
    return null;
  }

  const normalized = recipientPart.toLowerCase();
  const labelProp = label ? { label } : {};

  if (normalized.startsWith('age1pq1')) {
    const body = normalized.slice('age1pq1'.length);
    if (!VALID_RECIPIENT_BODY.test(body)) {
      return null;
    }
    return {
      id: recipientPart,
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
      id: recipientPart,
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
      id: recipientPart,
      ...labelProp,
      kind: 'age',
      algorithm: 'x25519',
      isPostQuantum: false,
      isHardwareBacked: false,
    };
  }

  return null;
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
  const lines = recipients.map((recipient) =>
    recipient.label ? `${recipient.id} # ${recipient.label}` : recipient.id
  );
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
  for (const recipient of recipients) {
    if (!parseAgeRecipient(recipient.id)) {
      throw new CryptoProviderError(`Invalid age recipient: ${recipient.id}`);
    }
  }

  const fsDeps = mergeFsDeps(fsDepsOverrides);
  const dir = path.dirname(filePath);
  await fsDeps.mkdir(dir, { recursive: true });

  const tmpPath = `${filePath}.tmp.${process.pid}.${randomBytes(8).toString('hex')}`;
  const content = formatAgeRecipientsFile(recipients);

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
  private readonly platform: NodeJS.Platform;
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
    this.runner = config.runner ?? defaultCommandRunner;
    this.pluginDetector = config.pluginDetector ?? detectAgePlugins;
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
    this.cachedBinaryInfo = missing;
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

    const validatedRecipients: RecipientInfo[] = [];
    for (const recipient of recipients) {
      const parsed = parseAgeRecipient(recipient.id);
      if (!parsed) {
        throw new CryptoProviderError(`Invalid age recipient: ${recipient.id}`);
      }
      validatedRecipients.push(parsed);
    }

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

    const args = [
      '--encrypt',
      ...validatedRecipients.flatMap((recipient) => ['-r', recipient.id]),
    ];

    const transientPlaintext = new Uint8Array(plaintext.byteLength);
    transientPlaintext.set(plaintext);

    try {
      const result = await this.runner.spawn(binaryInfo.binary, args, {
        stdin: transientPlaintext,
        timeoutMs: this.encryptTimeoutMs,
      });

      if (result.error?.code === 'ENOENT') {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError(
          `Encryption binary '${binaryInfo.binary}' could not be executed.`,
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

  async decrypt(
    ciphertext: Uint8Array,
    identity: IdentityRef,
    ctx: AccessContext = {}
  ): Promise<Uint8Array> {
    if (!identity || typeof identity.id !== 'string' || identity.id.trim().length === 0) {
      throw new CryptoProviderError('A valid age identity reference is required to decrypt.');
    }

    if (ctx.signal?.aborted) {
      throw new CryptoProviderError('age decryption was aborted before starting.');
    }

    const binaryInfo = await this.detectBinary();
    if (!binaryInfo.available || !binaryInfo.binary) {
      throw new CryptoProviderError(
        'No age-compatible binary (age or rage) was found on PATH. Install age v1.3+ to decrypt.'
      );
    }

    const identityArg = identity.metadata?.identityFile?.trim() || identity.id.trim();
    const args = ['--decrypt', '-i', identityArg];

    const transientCiphertext = new Uint8Array(ciphertext.byteLength);
    transientCiphertext.set(ciphertext);

    const abortController = new AbortController();
    const onCallerAbort = (): void => abortController.abort();
    if (ctx.signal) {
      ctx.signal.addEventListener('abort', onCallerAbort, { once: true });
    }

    let promptRejected = false;
    let promptError: unknown;
    const pendingPrompts: Promise<void>[] = [];

    const onStderrLine = (line: string): void => {
      if (!this.promptHandler) {
        return;
      }
      const pluginHint = identity.plugin ?? identifyIdentityPlugin(identity.id) ?? undefined;
      const parsedPrompt = parseAgePluginPromptLine(line, pluginHint);
      if (!parsedPrompt) {
        return;
      }
      const task = this.promptHandler(parsedPrompt, abortController.signal)
        .then((response) => {
          if (parsedPrompt.kind === 'confirm' && response?.accepted === false) {
            promptRejected = true;
            abortController.abort();
          }
        })
        .catch((err) => {
          promptError = err;
          abortController.abort();
        });
      pendingPrompts.push(task);
    };

    try {
      const result = await this.runner.spawn(binaryInfo.binary, args, {
        stdin: transientCiphertext,
        signal: abortController.signal,
        timeoutMs: this.decryptTimeoutMs,
        onStderrLine,
      });

      if (pendingPrompts.length > 0) {
        await Promise.allSettled(pendingPrompts);
      }

      if (promptRejected) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError('Decryption cancelled: plugin confirmation was rejected.');
      }

      if (promptError !== undefined) {
        zeroizeBuffer(result.stdout);
        throw new CryptoProviderError('age plugin prompt handler failed.', promptError);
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
      if (ctx.signal) {
        ctx.signal.removeEventListener('abort', onCallerAbort);
      }
      zeroizeBuffer(transientCiphertext);
    }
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
      const pluginName = identifyIdentityPlugin(pluginIdentity);
      add({
        id: pluginIdentity,
        label: pluginName ? `age-plugin-${pluginName}` : pluginIdentity,
        provider: 'age',
        ...(pluginName ? { plugin: pluginName, isHardwareBacked: true } : {}),
      });
    }

    const plugins = await this.pluginDetector({ platform: this.platform });
    for (const plugin of plugins) {
      if (!plugin.available) {
        continue;
      }
      add({
        id: `plugin:${plugin.name}`,
        label: plugin.binary,
        provider: 'age',
        plugin: plugin.name,
        isHardwareBacked: true,
        metadata: {
          binary: plugin.binary,
          ...(plugin.version ? { version: plugin.version } : {}),
        },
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
        remediation: 'Upgrade to age v1.3+ or a PQ-capable rage build to enable ML-KEM-768 + X25519 recipients.',
      });
    }

    const plugins = await this.pluginDetector({ platform: this.platform });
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

    const yubikeyInfo = pluginMap.get('yubikey');
    if (yubikeyInfo?.available) {
      checks.push({
        id: 'yubikey-pq-caveat',
        severity: 'warn',
        message: YUBIKEY_PQ_CAVEAT,
        remediation:
          'Keep a separate offline hybrid PQ (age1pq1...) recovery recipient in .age-recipients until native ML-KEM YubiKeys ship.',
      });
    }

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
        let recipients: RecipientInfo[] = [];
        try {
          recipients = await this.readRecipients(this.recipientsFilePath);
        } catch (err) {
          checks.push({
            id: 'recipients-file',
            severity: 'risk',
            message: `Failed to read recipients file: ${err instanceof Error ? err.message : String(err)}`,
          });
        }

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
              message: 'Recipients include hybrid post-quantum (age1pq1...) protection.',
            });
          } else {
            checks.push({
              id: 'recipients-pq',
              severity: 'warn',
              message: 'No hybrid post-quantum (age1pq1...) recipient found in .age-recipients.',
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
