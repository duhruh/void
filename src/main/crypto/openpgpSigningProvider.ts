import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CryptoProviderError } from '../core/errors';
import type {
  AccessContext,
  DetachedSignature,
  IdentityRef,
  SigningProvider,
} from '../core/types';
import {
  createDefaultOpenPgpRunner,
  type OpenPgpRunner,
} from './openpgpCryptoProvider';

const DEFAULT_SIGN_TIMEOUT_MS = 45_000;
const ARMORED_PUBKEY_HEADER = '-----BEGIN PGP PUBLIC KEY BLOCK-----';
const VALIDSIG_LINE_REGEX = /^\[GNUPG:\]\s+VALIDSIG\s+([0-9A-Fa-f]+)(?:\s+.*)?$/gm;

function normalizeKeyIdentifier(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('-')) {
    return null;
  }
  const normalized = trimmed.replace(/^0x/i, '').replace(/\s+/g, '').toUpperCase();
  if (!/^[0-9A-F]{8,64}$/.test(normalized)) {
    return null;
  }
  return normalized;
}

function hasValidSigForKey(statusOutput: string, expectedNormalizedKeyId?: string): boolean {
  VALIDSIG_LINE_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = VALIDSIG_LINE_REGEX.exec(statusOutput)) !== null) {
    if (!expectedNormalizedKeyId) {
      return true;
    }
    const lineParts = match[0].trim().split(/\s+/);
    // [GNUPG:] VALIDSIG <fpr> <date> <sig-ts> <exp-ts> <ver> <res> <pub-algo> <hash-algo> <class> <primary-fpr>
    const subkeyFpr = (lineParts[2] || '').toUpperCase();
    const primaryFpr = (lineParts[11] || '').toUpperCase();
    const candidates = [subkeyFpr, primaryFpr].filter(Boolean);
    for (const candidate of candidates) {
      if (candidate === expectedNormalizedKeyId || candidate.endsWith(expectedNormalizedKeyId)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Thin SigningProvider wrapping the system `gpg` CLI binary.
 * Zero new OpenPGP libraries.
 */
export class OpenPgpSigningProvider implements SigningProvider {
  readonly kind = 'openpgp' as const;

  private readonly runner: OpenPgpRunner;

  constructor(runner?: OpenPgpRunner) {
    this.runner = runner ?? createDefaultOpenPgpRunner();
  }

  async signDetached(
    payload: Uint8Array,
    identity: IdentityRef,
    _ctx: AccessContext
  ): Promise<DetachedSignature> {
    const args = ['--detach-sign', '--armor', '--yes'];
    const rawKeyId = identity?.id;
    let normalizedKeyId: string | undefined;
    if (rawKeyId !== undefined) {
      const trimmed = typeof rawKeyId === 'string' ? rawKeyId.trim() : '';
      if (!trimmed || trimmed.startsWith('-')) {
        throw new CryptoProviderError(`Invalid OpenPGP signing key identifier: ${String(rawKeyId)}`);
      }
      normalizedKeyId = trimmed;
      args.push('--local-user', normalizedKeyId);
    }

    const inputBuf = Buffer.from(payload);
    try {
      const result = await this.runner.spawn(
        args,
        inputBuf,
        DEFAULT_SIGN_TIMEOUT_MS,
        'GPG detached signing'
      );
      if (result.exitCode !== 0) {
        throw new CryptoProviderError(
          `GPG detached signing failed (exit code ${result.exitCode}): ${result.stderr.trim()}`
        );
      }

      return {
        algorithm: 'openpgp',
        signature: result.stdout.toString('utf8'),
        ...(normalizedKeyId ? { keyId: normalizedKeyId } : {}),
        armored: true,
        createdAt: Date.now(),
      };
    } finally {
      inputBuf.fill(0);
    }
  }

  /**
   * Verify a detached OpenPGP signature against the payload bytes and `pubKey`.
   * - If `pubKey` is an armored OpenPGP public key block, imports it into an isolated
   *   temporary keyring (`--homedir <tmpDir>`) and verifies strictly against that keyring.
   * - Otherwise treats `pubKey` as a hex key ID / fingerprint and requires the `VALIDSIG`
   *   status line to match `pubKey` (normalized uppercase).
   * Always removes the isolated temp directory and zeroizes payload buffers in `finally`.
   */
  async verifyDetached(
    payload: Uint8Array,
    sig: DetachedSignature,
    pubKey: string
  ): Promise<boolean> {
    if (!sig?.signature || sig.signature.trim().length === 0) {
      return false;
    }
    if (typeof pubKey !== 'string' || pubKey.trim().length === 0) {
      return false;
    }

    const isArmoredKey = pubKey.includes(ARMORED_PUBKEY_HEADER);
    const expectedKeyId = isArmoredKey ? undefined : normalizeKeyIdentifier(pubKey);
    if (!isArmoredKey && !expectedKeyId) {
      return false;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-gpg-'));
    try {
      try {
        fs.chmodSync(tmpDir, 0o700);
      } catch {
        // best-effort chmod (e.g., Windows ACLs)
      }
      const tmpSigPath = path.join(tmpDir, 'sig.asc');
      fs.writeFileSync(tmpSigPath, sig.signature, { encoding: 'utf8', flag: 'wx', mode: 0o600 });

      if (isArmoredKey) {
        const keyBuf = Buffer.from(pubKey, 'utf8');
        try {
          const importResult = await this.runner.spawn(
            ['--homedir', tmpDir, '--batch', '--no-tty', '--status-fd', '1', '--import'],
            keyBuf,
            DEFAULT_SIGN_TIMEOUT_MS,
            'GPG public key import'
          );
          if (importResult.exitCode !== 0) {
            return false;
          }
        } finally {
          keyBuf.fill(0);
        }
      }

      const verifyArgs = isArmoredKey
        ? ['--homedir', tmpDir, '--batch', '--no-tty', '--status-fd', '1', '--verify', tmpSigPath, '-']
        : ['--batch', '--no-tty', '--status-fd', '1', '--verify', tmpSigPath, '-'];

      const payloadBuf = Buffer.from(payload);
      try {
        const result = await this.runner.spawn(
          verifyArgs,
          payloadBuf,
          DEFAULT_SIGN_TIMEOUT_MS,
          'GPG verification'
        );
        if (result.exitCode !== 0) {
          return false;
        }
        return hasValidSigForKey(result.stdout.toString('utf8'), expectedKeyId ?? undefined);
      } finally {
        payloadBuf.fill(0);
      }
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    }
  }

  /**
   * Clearsign a UTF-8 text payload (used by `gpg:sign` IPC handler).
   */
  async clearsign(payload: string): Promise<string> {
    const inputBuf = Buffer.from(payload, 'utf8');
    try {
      const result = await this.runner.spawn(
        ['--clearsign', '--yes'],
        inputBuf,
        DEFAULT_SIGN_TIMEOUT_MS,
        'GPG signing'
      );
      if (result.exitCode !== 0) {
        throw new Error(`GPG signing failed (exit code ${result.exitCode}): ${result.stderr.trim()}`);
      }
      return result.stdout.toString('utf8');
    } finally {
      inputBuf.fill(0);
    }
  }

  /**
   * Create an armored detached signature for a base64-encoded payload
   * (used by `gpg:sign-detached` IPC handler).
   */
  async signDetachedBase64(payloadBase64: string): Promise<string> {
    const inputBuf = Buffer.from(payloadBase64, 'base64');
    try {
      const result = await this.runner.spawn(
        ['--detach-sign', '--armor', '--yes'],
        inputBuf,
        DEFAULT_SIGN_TIMEOUT_MS,
        'GPG detached signing'
      );
      if (result.exitCode !== 0) {
        throw new Error(
          `GPG detached signing failed (exit code ${result.exitCode}): ${result.stderr.trim()}`
        );
      }
      return result.stdout.toString('utf8');
    } finally {
      inputBuf.fill(0);
    }
  }
}
