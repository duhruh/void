import { execFile, spawn } from 'child_process';
import { CryptoProviderError } from '../core/errors';
import type {
  AccessContext,
  CryptoHealthCheck,
  CryptoHealthReport,
  CryptoProvider,
  IdentityRef,
  RecipientInfo,
} from '../core/types';

export interface GpgExecResult {
  stdout: string;
  stderr: string;
  err: Error | null;
}

export interface GpgSpawnResult {
  stdout: Buffer;
  stderr: string;
  exitCode: number | null;
}

export interface OpenPgpRunner {
  execFile(args: string[], timeoutMs?: number): Promise<GpgExecResult>;
  spawn(args: string[], stdinData: Buffer, timeoutMs?: number, operationName?: string): Promise<GpgSpawnResult>;
}

export interface GpgCheckResult {
  available: boolean;
  version?: string;
  publicKeyCount: number;
  secretKeyCount: number;
  error?: string;
}

export interface GpgPublicKeySummary {
  keyId: string;
  uid: string;
}

const DEFAULT_EXEC_TIMEOUT_MS = 10_000;
const DEFAULT_SPAWN_TIMEOUT_MS = 45_000;

export function createDefaultOpenPgpRunner(gpgBinary = 'gpg'): OpenPgpRunner {
  return {
    execFile(args: string[], timeoutMs = DEFAULT_EXEC_TIMEOUT_MS): Promise<GpgExecResult> {
      return new Promise((resolve) => {
        execFile(gpgBinary, args, { timeout: timeoutMs }, (err, stdout, stderr) => {
          resolve({
            stdout: stdout || '',
            stderr: stderr || '',
            err: err || null,
          });
        });
      });
    },
    spawn(
      args: string[],
      stdinData: Buffer,
      timeoutMs = DEFAULT_SPAWN_TIMEOUT_MS,
      operationName = 'GPG operation'
    ): Promise<GpgSpawnResult> {
      return new Promise((resolve, reject) => {
        const child = spawn(gpgBinary, args);
        let settled = false;
        const timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            try {
              child.kill();
            } catch {
              // ignore kill errors on already-exited process
            }
            reject(
              new Error(
                'GPG operation timed out. Check if pinentry or your hardware key is waiting for confirmation.'
              )
            );
          }
        }, timeoutMs);

        const stdoutChunks: Buffer[] = [];
        const stderrChunks: Buffer[] = [];

        child.stdout.on('data', (data: Buffer | string) => {
          stdoutChunks.push(Buffer.isBuffer(data) ? data : Buffer.from(data));
        });

        child.stderr.on('data', (data: Buffer | string) => {
          stderrChunks.push(Buffer.isBuffer(data) ? data : Buffer.from(data));
        });

        child.on('error', (err: Error) => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            reject(new Error(`${operationName} failed to start: ${err.message || String(err)}`));
          }
        });

        child.on('close', (code: number | null) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({
            stdout: Buffer.concat(stdoutChunks),
            stderr: Buffer.concat(stderrChunks).toString('utf8'),
            exitCode: code,
          });
        });

        if (child.stdin) {
          if (typeof child.stdin.on === 'function') {
            child.stdin.on('error', () => {
              // Prevent unhandled EPIPE when gpg exits before consuming stdin.
            });
          }
          child.stdin.write(stdinData);
          child.stdin.end();
        }
      });
    },
  };
}

export function parseGpgColonKeys(
  stdout: string,
  recordPrefix: 'pub' | 'sec'
): GpgPublicKeySummary[] {
  const keys: GpgPublicKeySummary[] = [];
  const seenKeys = new Set<string>();
  let currentKeyId = '';

  const lines = stdout.split(/\r?\n/);
  for (const line of lines) {
    const parts = line.split(':');
    const type = parts[0];
    if (type === recordPrefix) {
      currentKeyId = parts[4] || '';
    } else if (type === 'uid' && currentKeyId) {
      const uid = parts[9] || '';
      if (uid && !seenKeys.has(currentKeyId)) {
        seenKeys.add(currentKeyId);
        keys.push({ keyId: currentKeyId, uid });
      }
    }
  }
  return keys;
}

export function countGpgColonKeys(output: string, prefix: 'pub' | 'sec'): number {
  return output
    .split(/\r?\n/)
    .filter((line) => line.startsWith(`${prefix}:`)).length;
}

/**
 * Thin CryptoProvider wrapping the system `gpg` CLI binary.
 * Introduces zero new OpenPGP libraries.
 */
export class OpenPgpCryptoProvider implements CryptoProvider {
  readonly kind = 'openpgp' as const;
  readonly supportsPQ = false;

  private readonly runner: OpenPgpRunner;

  constructor(runner?: OpenPgpRunner) {
    this.runner = runner ?? createDefaultOpenPgpRunner();
  }

  async encrypt(plaintext: Uint8Array, recipients: RecipientInfo[]): Promise<Uint8Array> {
    if (!recipients.length) {
      throw new CryptoProviderError('At least one OpenPGP recipient is required for encryption.');
    }

    const args = ['--encrypt', '--armor'];
    for (const recipient of recipients) {
      const id = typeof recipient?.id === 'string' ? recipient.id.trim() : '';
      if (!id || id.startsWith('-')) {
        throw new CryptoProviderError(`Invalid OpenPGP recipient identifier: ${String(recipient?.id)}`);
      }
      args.push('--recipient', id);
    }
    args.push('--trust-model', 'always', '--batch', '--no-tty', '--yes');

    const inputBuf = Buffer.from(plaintext);
    try {
      const result = await this.runner.spawn(
        args,
        inputBuf,
        DEFAULT_SPAWN_TIMEOUT_MS,
        'GPG encryption'
      );
      if (result.exitCode !== 0) {
        throw new CryptoProviderError(
          `GPG encryption failed (exit code ${result.exitCode}): ${result.stderr.trim()}`
        );
      }
      return new Uint8Array(result.stdout);
    } finally {
      inputBuf.fill(0);
    }
  }

  async decrypt(
    ciphertext: Uint8Array,
    _identity: IdentityRef,
    _ctx: AccessContext
  ): Promise<Uint8Array> {
    const inputBuf = Buffer.from(ciphertext);
    try {
      const result = await this.runner.spawn(
        ['--decrypt', '--batch', '--no-tty'],
        inputBuf,
        DEFAULT_SPAWN_TIMEOUT_MS,
        'GPG decryption'
      );
      if (result.exitCode !== 0) {
        throw new CryptoProviderError(
          `GPG decryption failed (exit code ${result.exitCode}): ${result.stderr.trim()}`
        );
      }
      return new Uint8Array(result.stdout);
    } finally {
      inputBuf.fill(0);
    }
  }

  async listIdentities(): Promise<IdentityRef[]> {
    const res = await this.runner.execFile(['--list-secret-keys', '--with-colons']);
    if (res.err) {
      return [];
    }
    return parseGpgColonKeys(res.stdout, 'sec').map((key) => ({
      id: key.keyId,
      label: key.uid,
      provider: 'openpgp',
      isPostQuantum: false,
    }));
  }

  async healthCheck(): Promise<CryptoHealthReport> {
    const status = await this.checkGpg();
    const checks: CryptoHealthCheck[] = [];

    if (!status.available) {
      checks.push({
        id: 'gpg-available',
        severity: 'risk',
        message: status.error || 'GPG binary not found or failed to execute.',
        remediation: 'Install GnuPG or migrate to an age-backed vault.',
      });
    } else {
      checks.push({
        id: 'gpg-available',
        severity: 'pass',
        message: `GPG available (${status.version || 'unknown version'}).`,
      });
      checks.push({
        id: 'gpg-pq',
        severity: 'info',
        message: 'OpenPGP provider does not report native post-quantum encryption support.',
      });
      checks.push({
        id: 'gpg-keys',
        severity: status.secretKeyCount > 0 ? 'pass' : 'warn',
        message: `Found ${status.publicKeyCount} public key(s) and ${status.secretKeyCount} secret key(s).`,
      });
    }

    return {
      provider: 'openpgp',
      available: status.available,
      ...(status.version ? { version: status.version } : {}),
      supportsPQ: false,
      checks,
    };
  }

  async checkGpg(): Promise<GpgCheckResult> {
    const versionRes = await this.runner.execFile(['--version'], DEFAULT_EXEC_TIMEOUT_MS);
    if (versionRes.err) {
      return {
        available: false,
        secretKeyCount: 0,
        publicKeyCount: 0,
        error: versionRes.err.message || 'GPG binary not found or failed to execute.',
      };
    }

    const firstLine = versionRes.stdout.split(/\r?\n/)[0]?.trim() || '';
    const pubRes = await this.runner.execFile(['--list-keys', '--with-colons'], DEFAULT_EXEC_TIMEOUT_MS);
    const secRes = await this.runner.execFile(['--list-secret-keys', '--with-colons'], DEFAULT_EXEC_TIMEOUT_MS);

    return {
      available: true,
      version: firstLine,
      publicKeyCount: pubRes.err ? 0 : countGpgColonKeys(pubRes.stdout, 'pub'),
      secretKeyCount: secRes.err ? 0 : countGpgColonKeys(secRes.stdout, 'sec'),
    };
  }

  async listPublicKeys(): Promise<GpgPublicKeySummary[]> {
    const res = await this.runner.execFile(['--list-keys', '--with-colons'], DEFAULT_EXEC_TIMEOUT_MS);
    if (res.err) {
      console.error('Failed to run gpg --list-keys:', res.err, res.stderr);
      return [];
    }
    return parseGpgColonKeys(res.stdout, 'pub');
  }

  async encryptBase64(payloadBase64: string, recipientKeyId: string): Promise<string> {
    const normalizedRecipient = typeof recipientKeyId === 'string' ? recipientKeyId.trim() : '';
    if (!normalizedRecipient || normalizedRecipient.startsWith('-')) {
      throw new CryptoProviderError(`Invalid OpenPGP recipient identifier: ${String(recipientKeyId)}`);
    }
    const args = [
      '--encrypt',
      '--armor',
      '--recipient',
      normalizedRecipient,
      '--trust-model',
      'always',
      '--batch',
      '--no-tty',
      '--yes',
    ];
    const inputBuf = Buffer.from(payloadBase64, 'base64');
    try {
      const result = await this.runner.spawn(
        args,
        inputBuf,
        DEFAULT_SPAWN_TIMEOUT_MS,
        'GPG encryption'
      );
      if (result.exitCode !== 0) {
        throw new Error(`GPG encryption failed (exit code ${result.exitCode}): ${result.stderr.trim()}`);
      }
      return result.stdout.toString('utf8');
    } finally {
      inputBuf.fill(0);
    }
  }
}
