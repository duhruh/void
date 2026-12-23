import { execFile } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs/promises';
import * as path from 'path';
import { parseAgeRecipient } from './ageCryptoProvider';
import { identifyIdentityPlugin, type AgePluginName } from './agePlugins';
import type { IdentityFileInspectionResult } from '../core/types';

export const DEFAULT_KEYGEN_TIMEOUT_MS = 10_000;
export const MAX_IDENTITY_FILE_BYTES = 1 * 1024 * 1024; // 1 MiB

const SECRET_KEY_LINE_RE = /^AGE-SECRET-KEY-(?:PQ-)?1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/i;
const PUBLIC_KEY_COMMENT_RE = /^#\s*public key:\s*(\S+)\s*$/i;
const PLUGIN_IDENTITY_PREFIX_RE = /^AGE-PLUGIN-([A-Z0-9-]+)-/i;
const INTERACTIVE_PLUGINS: ReadonlySet<string> = new Set(['yubikey', 'fido2-hmac']);
const CONTROL_CHARS_RE = /[\r\n\0]/;

export interface AgeKeygenExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  error?: NodeJS.ErrnoException;
}

export type AgeKeygenRunner = (
  binary: string,
  args: string[],
  options?: { timeoutMs?: number }
) => Promise<AgeKeygenExecResult>;

export interface AgeKeygenDeps {
  runner?: AgeKeygenRunner;
  timeoutMs?: number;
}

export interface AgeKeygenBinaryInfo {
  available: boolean;
  binary?: string;
}

export interface GeneratedAgePqKeypair {
  recipient: string;
  secretKey: string;
  createdAt: string;
}

export interface FormatKeyFileOptions {
  recipient: string;
  secretKey: string;
  vaultAlias?: string;
  createdAt?: string;
}

function zeroize(buf: Buffer | Uint8Array | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

function defaultKeygenRunner(
  binary: string,
  args: string[],
  options: { timeoutMs?: number } = {}
): Promise<AgeKeygenExecResult> {
  return new Promise((resolve) => {
    execFile(
      binary,
      args,
      {
        timeout: options.timeoutMs ?? DEFAULT_KEYGEN_TIMEOUT_MS,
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

function sanitizeCommentValue(raw: string | undefined, fallback: string): string {
  const cleaned = (raw ?? '')
    .replace(/[\r\n\0]+/g, ' ')
    .trim()
    .slice(0, 64);
  return cleaned || fallback;
}

/**
 * Atomically writes a key file with owner-only permissions (0600 on POSIX).
 * Always zeroizes transient UTF-8 buffers before returning.
 */
export async function writeKeyFileAtomic(filePath: string, content: string): Promise<void> {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.tmp-${randomBytes(6).toString('hex')}`
  );
  const buf = Buffer.from(content, 'utf8');
  try {
    await fs.writeFile(tmpPath, buf, { mode: 0o600 });
    await fs.rename(tmpPath, filePath);
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {});
    throw err;
  } finally {
    zeroize(buf);
  }
}

/**
 * Detects `age-keygen` (preferred) or `rage-keygen` on PATH.
 */
export async function detectAgeKeygenBinary(
  deps: AgeKeygenDeps = {}
): Promise<AgeKeygenBinaryInfo> {
  const runner = deps.runner ?? defaultKeygenRunner;
  const timeoutMs = deps.timeoutMs ?? DEFAULT_KEYGEN_TIMEOUT_MS;

  for (const candidate of ['age-keygen', 'rage-keygen']) {
    const attempt = await runner(candidate, ['--version'], { timeoutMs });
    if (attempt.error?.code === 'ENOENT') {
      continue;
    }
    if (attempt.exitCode === 0 && !attempt.error) {
      return { available: true, binary: candidate };
    }
    const helpAttempt = await runner(candidate, ['--help'], { timeoutMs });
    if (helpAttempt.error?.code !== 'ENOENT' && helpAttempt.exitCode === 0 && !helpAttempt.error) {
      return { available: true, binary: candidate };
    }
  }

  return { available: false };
}

/**
 * Generates a hybrid post-quantum (`ML-KEM-768 + X25519`) age keypair using `age-keygen -pq`.
 * Works on both `age` v1.3.x (where `-pq` opts in) and v1.4.x+ (where PQ is default).
 */
export async function generateAgePqKeypair(
  deps: AgeKeygenDeps = {}
): Promise<GeneratedAgePqKeypair> {
  const runner = deps.runner ?? defaultKeygenRunner;
  const timeoutMs = deps.timeoutMs ?? DEFAULT_KEYGEN_TIMEOUT_MS;
  const binInfo = await detectAgeKeygenBinary(deps);

  if (!binInfo.available || !binInfo.binary) {
    throw new Error(
      'age-keygen was not found on PATH. Install or upgrade age to v1.3+ to generate post-quantum keys.'
    );
  }

  const result = await runner(binInfo.binary, ['-pq'], { timeoutMs });
  if (result.error?.code === 'ENOENT') {
    throw new Error(
      `${binInfo.binary} could not be executed. Install or upgrade age to v1.3+ to generate post-quantum keys.`
    );
  }
  if (result.error || result.exitCode !== 0) {
    const stderr = (result.stderr || '').trim();
    if (/flag provided but not defined.*pq|unknown.*pq|unexpected argument.*pq/i.test(stderr)) {
      throw new Error(
        `Installed ${binInfo.binary} does not support post-quantum (-pq) keys. Upgrade age to v1.3+ and try again.`
      );
    }
    throw new Error(
      stderr
        ? `Failed to generate post-quantum age key: ${stderr}`
        : `Failed to generate post-quantum age key (exit code ${result.exitCode}).`
    );
  }

  // `age-keygen` may emit the public key comment on either stdout or stderr depending on version.
  const combinedLines = `${result.stdout}\n${result.stderr}`.split(/\r?\n/);
  let recipient = '';
  let secretKey = '';

  for (const rawLine of combinedLines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    const pubMatch = trimmed.match(PUBLIC_KEY_COMMENT_RE);
    if (pubMatch && !recipient) {
      const parsed = parseAgeRecipient(pubMatch[1]);
      if (parsed && parsed.isPostQuantum) {
        recipient = parsed.id;
      }
      continue;
    }

    if (SECRET_KEY_LINE_RE.test(trimmed) && !secretKey) {
      secretKey = trimmed.toUpperCase();
    }
  }

  if (!recipient || !secretKey) {
    throw new Error(
      `${binInfo.binary} did not return a valid hybrid post-quantum (age1pq1...) keypair. Upgrade age to v1.3+ and try again.`
    );
  }

  if (!secretKey.startsWith('AGE-SECRET-KEY-PQ-1')) {
    throw new Error(
      `${binInfo.binary} generated a classical key instead of a post-quantum key (AGE-SECRET-KEY-PQ-1...). Upgrade age to v1.3+ and try again.`
    );
  }

  return {
    recipient,
    secretKey,
    createdAt: new Date().toISOString(),
  };
}

/**
 * Formats a standard `age` identity file for a user's primary local PQ key.
 */
export function formatPrimaryKeyFile(options: FormatKeyFileOptions): string {
  const vaultLabel = sanitizeCommentValue(options.vaultAlias, 'void');
  const created = sanitizeCommentValue(options.createdAt, new Date().toISOString());
  return [
    `# Void Primary Age PQ Identity Key (${vaultLabel})`,
    '# Keep this file private on this machine. Never commit it to Git or jj.',
    `# created: ${created}`,
    `# public key: ${options.recipient}`,
    options.secretKey,
    '',
  ].join('\n');
}

/**
 * Formats a self-documenting Offline Recovery Kit that is simultaneously
 * human-readable and directly usable as an `age --decrypt -i <file>` identity.
 */
export function formatOfflineRecoveryKit(options: FormatKeyFileOptions): string {
  const vaultLabel = sanitizeCommentValue(options.vaultAlias, 'void');
  const created = sanitizeCommentValue(options.createdAt, new Date().toISOString());
  return [
    '# ============================================================================',
    `# VOID OFFLINE RECOVERY KEY KIT (${vaultLabel})`,
    '# ============================================================================',
    '#',
    '# STORE THIS FILE OFFLINE (USB drive, encrypted safe, or printed paper copy).',
    '# NEVER commit this file to Git, jj, cloud-synced plaintext folders, or chat.',
    '# Void does NOT store this recovery key in its app configuration.',
    '#',
    '# How to recover your vault if you lose your primary key:',
    '#   1. In Void: Manage Vaults -> Identities & Keys -> Attach Identity File',
    '#   2. Or via CLI: age --decrypt -i <this-file> <encrypted-file.age>',
    '#',
    `# created: ${created}`,
    `# public key: ${options.recipient}`,
    options.secretKey,
    '',
  ].join('\n');
}

function normalizePluginName(raw: string): AgePluginName | string {
  const identified = identifyIdentityPlugin(raw);
  if (identified) {
    return identified;
  }
  const match = raw.trim().toUpperCase().match(PLUGIN_IDENTITY_PREFIX_RE);
  if (match) {
    return match[1].toLowerCase();
  }
  return 'unknown';
}

/**
 * Safely inspects an `age` identity file without ever returning secret key material
 * or the raw filesystem path to the caller.
 */
export async function inspectIdentityFile(
  filePath: string,
  deps: AgeKeygenDeps = {}
): Promise<IdentityFileInspectionResult> {
  const fileName = typeof filePath === 'string' && filePath.trim() ? path.basename(filePath.trim()) : 'identity';

  if (typeof filePath !== 'string' || !filePath.trim() || CONTROL_CHARS_RE.test(filePath)) {
    return {
      ok: false,
      fileName,
      derivedRecipients: [],
      isPostQuantum: false,
      error: 'Invalid identity file path.',
    };
  }

  let fileBuffer: Buffer | null = null;
  let content = '';
  try {
    const stat = await fs.stat(filePath);
    if (!stat.isFile()) {
      return {
        ok: false,
        fileName,
        derivedRecipients: [],
        isPostQuantum: false,
        error: 'Selected identity path is not a regular file.',
      };
    }
    if (stat.size > MAX_IDENTITY_FILE_BYTES) {
      return {
        ok: false,
        fileName,
        derivedRecipients: [],
        isPostQuantum: false,
        error: 'Selected identity file is unexpectedly large (must be under 1 MiB).',
      };
    }
    fileBuffer = await fs.readFile(filePath);
    content = fileBuffer.toString('utf8');
  } catch (err) {
    return {
      ok: false,
      fileName,
      derivedRecipients: [],
      isPostQuantum: false,
      error: `Unable to read identity file: ${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    zeroize(fileBuffer);
  }

  let hasStandardSecretKey = false;
  let hasPqSecretKey = false;
  const pluginNames = new Set<string>();
  const commentRecipients = new Set<string>();

  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (trimmed.startsWith('#')) {
      const pubMatch = trimmed.match(PUBLIC_KEY_COMMENT_RE);
      if (pubMatch) {
        const parsed = parseAgeRecipient(pubMatch[1]);
        if (parsed) {
          commentRecipients.add(parsed.id);
        }
      }
      continue;
    }

    if (SECRET_KEY_LINE_RE.test(trimmed)) {
      hasStandardSecretKey = true;
      if (trimmed.toUpperCase().startsWith('AGE-SECRET-KEY-PQ-1')) {
        hasPqSecretKey = true;
      }
      continue;
    }

    if (trimmed.toUpperCase().startsWith('AGE-PLUGIN-')) {
      pluginNames.add(normalizePluginName(trimmed));
    }
  }

  if (!hasStandardSecretKey && pluginNames.size === 0) {
    return {
      ok: false,
      fileName,
      derivedRecipients: [],
      isPostQuantum: false,
      error: 'No valid age secret key or hardware plugin identity stub found in this file.',
    };
  }

  const derivedRecipients = new Set<string>();
  if (hasStandardSecretKey) {
    const runner = deps.runner ?? defaultKeygenRunner;
    const timeoutMs = deps.timeoutMs ?? DEFAULT_KEYGEN_TIMEOUT_MS;
    const binInfo = await detectAgeKeygenBinary(deps);

    if (binInfo.available && binInfo.binary) {
      const yResult = await runner(binInfo.binary, ['-y', filePath], { timeoutMs });
      if (!yResult.error && yResult.exitCode === 0) {
        for (const rawLine of yResult.stdout.split(/\r?\n/)) {
          const parsed = parseAgeRecipient(rawLine);
          if (parsed) {
            derivedRecipients.add(parsed.id);
          }
        }
      }
    }

    // Fall back to `# public key:` comment lines only when age-keygen isn't available or emitted nothing.
    if (derivedRecipients.size === 0) {
      for (const r of commentRecipients) {
        derivedRecipients.add(r);
      }
    }
  } else {
    // Plugin stubs cannot derive recipients via `age-keygen -y`, so use embedded `# public key:` comments if present.
    for (const r of commentRecipients) {
      derivedRecipients.add(r);
    }
  }

  const derivedList = Array.from(derivedRecipients);
  const isPostQuantum =
    hasPqSecretKey ||
    derivedList.some((r) => {
      const parsed = parseAgeRecipient(r);
      return Boolean(parsed?.isPostQuantum);
    });

  const firstPlugin = pluginNames.values().next().value as string | undefined;
  const requiresInteractivePlugin =
    !hasStandardSecretKey &&
    pluginNames.size > 0 &&
    Array.from(pluginNames).every((p) => INTERACTIVE_PLUGINS.has(p));

  return {
    ok: true,
    fileName,
    derivedRecipients: derivedList,
    isPostQuantum,
    ...(firstPlugin ? { pluginName: firstPlugin } : {}),
    requiresInteractivePlugin,
  };
}
