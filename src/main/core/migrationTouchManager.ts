import { execFile } from 'child_process';
import { randomBytes } from 'crypto';
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import type { YubiKeyTouchPolicies } from '../securityPosture';
import type { MigrationSourceTouchAssessment } from './types';

export type MigrationTouchPolicyTarget = 'cached' | 'off' | 'on';

export interface MigrationTouchExecResult {
  stdout: string;
  stderr: string;
}

export type MigrationTouchExecFn = (
  file: string,
  args: string[],
  timeoutMs?: number
) => Promise<MigrationTouchExecResult>;

export interface SetMigrationDecTouchPolicyResult {
  ok: boolean;
  appliedPolicy: MigrationTouchPolicyTarget;
  method: 'ykman' | 'scdaemon';
  error?: string;
}

export interface EphemeralGpgBackupEnv {
  gnupgHome: string;
  cleanup: () => Promise<void>;
}

export interface EphemeralGpgDeps {
  execCommand?: MigrationTouchExecFn;
  tmpDir?: string;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const SCDAEMON_TIMEOUT_MS = 30_000;
const CACHED_ENTRIES_PER_TAP_ESTIMATE = 30;
const VALID_TARGETS = new Set<MigrationTouchPolicyTarget>(['cached', 'off', 'on']);

function defaultExec(
  file: string,
  args: string[],
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<MigrationTouchExecResult> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) {
        const enriched = Object.assign(err, {
          stdout: stdout?.toString() || '',
          stderr: stderr?.toString() || '',
        });
        reject(enriched);
      } else {
        resolve({
          stdout: stdout?.toString() || '',
          stderr: stderr?.toString() || '',
        });
      }
    });
  });
}

function scrubSecret(text: string, secret?: string): string {
  if (!text || !secret) return text;
  return text.split(secret).join('[REDACTED]');
}

function isEnoentError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as NodeJS.ErrnoException;
  return e.code === 'ENOENT' || String(e.message || '').includes('ENOENT');
}

function isValidAdminPin(pin: string): boolean {
  return pin.length >= 6 && pin.length <= 128 && !/[\r\n\0]/.test(pin);
}

/**
 * Classifies how the source GPG vault's YubiKey touch policy affects migration UX
 * and recommends the fastest safe migration strategy.
 */
export function assessSourceMigrationTouch(
  policies: YubiKeyTouchPolicies | null | undefined,
  entryCount: number
): MigrationSourceTouchAssessment {
  const safeCount = Math.max(0, Math.floor(entryCount));

  if (!policies || !policies.detected || policies.dec === 'off' || policies.dec === 'unknown') {
    const isOff = policies?.detected && policies.dec === 'off';
    return {
      hardwareCardDetected: Boolean(policies?.detected),
      decPolicy: policies?.detected ? policies.dec : 'unknown',
      ykmanAvailable: Boolean(policies?.ykmanAvailable),
      entryCount: safeCount,
      estimatedTapsDirect: 0,
      estimatedTapsAccelerated: 0,
      canAutoCache: false,
      isHardwareFixed: false,
      recommendedStrategy: 'direct',
      summary: isOff
        ? 'YubiKey OpenPGP decrypt touch is off — migration will run directly with 0 taps.'
        : 'No touch-gated YubiKey OpenPGP card detected — migration will run directly.',
    };
  }

  if (policies.dec === 'cached' || policies.dec === 'cached-fixed') {
    const est = safeCount > 0 ? Math.max(1, Math.ceil(safeCount / CACHED_ENTRIES_PER_TAP_ESTIMATE)) : 0;
    return {
      hardwareCardDetected: true,
      decPolicy: policies.dec,
      ykmanAvailable: policies.ykmanAvailable,
      entryCount: safeCount,
      estimatedTapsDirect: est,
      estimatedTapsAccelerated: est,
      canAutoCache: false,
      isHardwareFixed: policies.dec === 'cached-fixed',
      recommendedStrategy: 'cached-burst',
      summary:
        safeCount > 0
          ? `15s hardware touch caching (${policies.dec}) is active. Void's two-phase batch decrypts ~${CACHED_ENTRIES_PER_TAP_ESTIMATE}+ entries per tap (~${est} tap${est === 1 ? '' : 's'} for ${safeCount} entries).`
          : `15s hardware touch caching (${policies.dec}) is active.`,
    };
  }

  if (policies.dec === 'on') {
    const estAccelerated = policies.ykmanAvailable
      ? safeCount > 0
        ? Math.max(1, Math.ceil(safeCount / CACHED_ENTRIES_PER_TAP_ESTIMATE))
        : 0
      : 0;
    return {
      hardwareCardDetected: true,
      decPolicy: 'on',
      ykmanAvailable: policies.ykmanAvailable,
      entryCount: safeCount,
      estimatedTapsDirect: safeCount,
      estimatedTapsAccelerated: estAccelerated,
      canAutoCache: true,
      isHardwareFixed: false,
      recommendedStrategy: 'auto-cache',
      summary: policies.ykmanAvailable
        ? `YubiKey OpenPGP decrypt touch is "on" (${safeCount} taps without acceleration). Fast-Track temporarily switches it to "cached" (~${estAccelerated} tap${estAccelerated === 1 ? '' : 's'}) and automatically restores "on" afterward.`
        : `YubiKey OpenPGP decrypt touch is "on" (${safeCount} taps without acceleration). Fast-Track temporarily pauses touch via scdaemon (0 taps during migration) and automatically restores "on" afterward.`,
    };
  }

  // policies.dec === 'fixed'
  return {
    hardwareCardDetected: true,
    decPolicy: 'fixed',
    ykmanAvailable: policies.ykmanAvailable,
    entryCount: safeCount,
    estimatedTapsDirect: safeCount,
    estimatedTapsAccelerated: 0,
    canAutoCache: false,
    isHardwareFixed: true,
    recommendedStrategy: 'backup-key',
    summary: `YubiKey OpenPGP decrypt touch is hardware-locked to "fixed" (${safeCount} taps on this card). Import an offline GPG backup key for 0-tap migration, or migrate incrementally folder by folder.`,
  };
}

/**
 * Temporarily switches or restores the YubiKey OpenPGP `dec` touch policy strictly for migration.
 * - Uses `ykman` when an Admin PIN is supplied (releasing and re-priming `scdaemon` around it).
 * - Falls back to `scdaemon` (`SCD SETATTR UIF-2`) when `adminPin` is omitted or `ykman` is unavailable (for `off`/`on`).
 * - Always scrubs `adminPin` from returned error messages.
 */
export async function setMigrationDecTouchPolicy(
  target: MigrationTouchPolicyTarget,
  opts: { adminPin?: string } = {},
  deps: { execCommand?: MigrationTouchExecFn } = {}
): Promise<SetMigrationDecTouchPolicyResult> {
  if (!VALID_TARGETS.has(target)) {
    return {
      ok: false,
      appliedPolicy: target,
      method: 'scdaemon',
      error: `Invalid migration touch policy target: ${String(target)}`,
    };
  }

  const execFn = deps.execCommand ?? defaultExec;
  const adminPin = typeof opts.adminPin === 'string' ? opts.adminPin : '';

  if (adminPin.length > 0) {
    if (!isValidAdminPin(adminPin)) {
      return {
        ok: false,
        appliedPolicy: target,
        method: 'ykman',
        error: 'Admin PIN must be 6–128 characters and cannot contain newlines or null bytes.',
      };
    }

    // Best-effort release of scdaemon PC/SC lock so ykman can talk to the card.
    try {
      await execFn('gpg-connect-agent', ['SCD KILLSCD', '/bye'], DEFAULT_TIMEOUT_MS);
    } catch {
      // Ignore if scdaemon isn't running or doesn't support kill.
    }

    let ykmanMissing = false;
    try {
      await execFn(
        'ykman',
        ['openpgp', 'keys', 'set-touch', 'dec', target, '--admin-pin', adminPin, '--force'],
        DEFAULT_TIMEOUT_MS
      );
      // Re-prime scdaemon so subsequent gpg calls discover the card cleanly.
      try {
        await execFn('gpg-connect-agent', ['SCD SERIALNO', '/bye'], DEFAULT_TIMEOUT_MS);
      } catch {
        // Non-fatal: gpg will start scdaemon on demand.
      }
      return {
        ok: true,
        appliedPolicy: target,
        method: 'ykman',
      };
    } catch (err: any) {
      if (isEnoentError(err) && target !== 'cached') {
        ykmanMissing = true;
      } else {
        // Best-effort re-prime even on failure so the user's card stays usable.
        try {
          await execFn('gpg-connect-agent', ['SCD SERIALNO', '/bye'], DEFAULT_TIMEOUT_MS);
        } catch {
          // Ignore
        }
        const rawErr = String(
          err?.stderr || err?.stdout || err?.message || 'Failed to update YubiKey touch policy via ykman.'
        ).trim();
        return {
          ok: false,
          appliedPolicy: target,
          method: 'ykman',
          error: scrubSecret(rawErr, adminPin),
        };
      }
    }

    if (!ykmanMissing) {
      return {
        ok: false,
        appliedPolicy: target,
        method: 'ykman',
        error: 'Failed to update YubiKey touch policy.',
      };
    }
  }

  if (target === 'cached') {
    return {
      ok: false,
      appliedPolicy: target,
      method: 'scdaemon',
      error: 'Setting YubiKey touch policy to "cached" requires ykman and an OpenPGP Admin PIN.',
    };
  }

  // scdaemon fallback for 'off' (%00%20) or 'on' (%01%20). Prompts for Admin PIN via Void Pinentry.
  const uifValue = target === 'off' ? '%00%20' : '%01%20';
  try {
    await execFn('gpg-connect-agent', [`SCD SETATTR UIF-2 ${uifValue}`, '/bye'], SCDAEMON_TIMEOUT_MS);
    return {
      ok: true,
      appliedPolicy: target,
      method: 'scdaemon',
    };
  } catch (err: any) {
    const rawErr = String(
      err?.stderr || err?.stdout || err?.message || 'Failed to update YubiKey touch policy via scdaemon.'
    ).trim();
    return {
      ok: false,
      appliedPolicy: target,
      method: 'scdaemon',
      error: scrubSecret(rawErr, adminPin),
    };
  }
}

/**
 * Creates an isolated ephemeral GNUPGHOME, imports the user's offline GPG backup key,
 * verifies secret key material is present, and returns a cleanup function that kills
 * the ephemeral gpg-agent and deletes the temporary directory.
 */
export async function createEphemeralGpgBackupEnv(
  backupKeyPath: string,
  opts: { pinentryProgram?: string } = {},
  deps: EphemeralGpgDeps = {}
): Promise<EphemeralGpgBackupEnv> {
  const execFn = deps.execCommand ?? defaultExec;
  const baseTmp = deps.tmpDir || os.tmpdir();
  const gnupgHome = path.join(baseTmp, `void-gpg-mig-${randomBytes(8).toString('hex')}`);

  const cleanup = async (): Promise<void> => {
    try {
      await execFn('gpgconf', ['--homedir', gnupgHome, '--kill', 'all'], 5_000);
    } catch {
      // Best-effort agent shutdown.
    }
    try {
      await fs.rm(gnupgHome, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup.
    }
  };

  try {
    await fs.mkdir(gnupgHome, { recursive: true, mode: 0o700 });

    const confLines = [
      'default-cache-ttl 600',
      'max-cache-ttl 600',
    ];
    if (
      opts.pinentryProgram &&
      opts.pinentryProgram.trim().length > 0 &&
      !/[\r\n\0]/.test(opts.pinentryProgram)
    ) {
      confLines.push(`pinentry-program ${opts.pinentryProgram.trim()}`);
    }
    await fs.writeFile(path.join(gnupgHome, 'gpg-agent.conf'), `${confLines.join('\n')}\n`, {
      encoding: 'utf-8',
      mode: 0o600,
    });

    await execFn('gpg', ['--homedir', gnupgHome, '--batch', '--import', backupKeyPath], SCDAEMON_TIMEOUT_MS);

    const { stdout } = await execFn(
      'gpg',
      ['--homedir', gnupgHome, '--list-secret-keys', '--with-colons'],
      DEFAULT_TIMEOUT_MS
    );
    const hasSecretKey = stdout
      .split(/\r?\n/)
      .some((line) => line.startsWith('sec:') || line.startsWith('ssb:'));

    if (!hasSecretKey) {
      throw new Error(
        'The selected GPG backup key file does not contain any secret key material (sec/ssb).'
      );
    }

    return { gnupgHome, cleanup };
  } catch (err) {
    await cleanup();
    throw err;
  }
}
