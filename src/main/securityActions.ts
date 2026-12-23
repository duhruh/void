import * as fs from 'fs';
import * as path from 'path';
import { execFile } from 'child_process';
import { parseGpgAgentConf } from './securityPosture';
import {
  reloadGpgAgent,
  resolveGpgHomedir,
  writeFileNoBom,
} from './pinentryInstaller';

export const RECOMMENDED_MAX_DEFAULT_TTL = 300;
export const RECOMMENDED_MAX_TTL = 1800;
export const TARGET_DEFAULT_TTL = 60;
export const TARGET_MAX_TTL = 300;

export type SecurityExecFn = (
  file: string,
  args: string[]
) => Promise<{ stdout: string; stderr: string }>;

export interface PatchGpgAgentTtlOptions {
  targetDefaultTtl?: number;
  targetMaxTtl?: number;
  maxAllowedDefaultTtl?: number;
  maxAllowedMaxTtl?: number;
}

export interface PatchGpgAgentTtlResult {
  content: string;
  changed: boolean;
  defaultCacheTtl: number;
  maxCacheTtl: number;
}

export interface HardenGpgAgentTtlResult {
  ok: boolean;
  changed: boolean;
  defaultCacheTtl?: number;
  maxCacheTtl?: number;
  confPath?: string;
  reloaded?: boolean;
  error?: string;
}

export interface SetYubiKeyTouchPolicyRequest {
  policy: 'on' | 'fixed';
  adminPin: string;
  slot?: 'dec' | 'sig' | 'aut';
}

export interface SetYubiKeyTouchPolicyResult {
  ok: boolean;
  slot: 'dec' | 'sig' | 'aut';
  policy: 'on' | 'fixed';
  message?: string;
  error?: string;
}

const HARDENED_COMMENT = '# Hardened by Void';
const VALID_SLOTS = new Set(['dec', 'sig', 'aut']);
const VALID_POLICIES = new Set(['on', 'fixed']);

function defaultExec(
  file: string,
  args: string[],
  timeoutMs: number = 15_000
): Promise<{ stdout: string; stderr: string }> {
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

/**
 * Pure helper that patches `gpg-agent.conf` to enforce hardened PIN cache TTLs
 * without loosening stricter user settings or disturbing unrelated directives.
 */
export function patchGpgAgentTtlConf(
  existingContent: string,
  options: PatchGpgAgentTtlOptions = {}
): PatchGpgAgentTtlResult {
  const maxAllowedDefault = options.maxAllowedDefaultTtl ?? RECOMMENDED_MAX_DEFAULT_TTL;
  const maxAllowedMax = options.maxAllowedMaxTtl ?? RECOMMENDED_MAX_TTL;
  const targetDefault = options.targetDefaultTtl ?? TARGET_DEFAULT_TTL;
  const targetMax = options.targetMaxTtl ?? TARGET_MAX_TTL;

  const hasBom = existingContent.startsWith('\uFEFF');
  const cleaned = existingContent.replace(/^\uFEFF/, '');
  const eol = cleaned.includes('\r\n') ? '\r\n' : '\n';
  const current = parseGpgAgentConf(cleaned);

  const nextMax =
    current.maxCacheTtl > maxAllowedMax ? targetMax : current.maxCacheTtl;
  let nextDefault =
    current.defaultCacheTtl > maxAllowedDefault ? targetDefault : current.defaultCacheTtl;
  if (nextDefault > nextMax) {
    nextDefault = Math.min(targetDefault, nextMax);
  }

  const needWriteDefault =
    current.defaultCacheTtlExplicit || current.defaultCacheTtl !== nextDefault || nextDefault !== current.defaultCacheTtl;
  const needWriteMax =
    current.maxCacheTtlExplicit || current.maxCacheTtl !== nextMax || nextMax !== current.maxCacheTtl;

  const lines = cleaned.length > 0 ? cleaned.split(/\r?\n/) : [];
  let seenDefault = false;
  let seenMax = false;
  let changed = hasBom;

  const updatedLines: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    const isComment = trimmed.startsWith('#');
    if (!isComment) {
      const match = trimmed.match(/^(default-cache-ttl|max-cache-ttl)\s+(\d+)(?:\s+#.*)?$/i);
      if (match) {
        const directive = match[1].toLowerCase();
        const existingVal = parseInt(match[2], 10);
        if (directive === 'default-cache-ttl') {
          if (seenDefault) {
            changed = true;
            continue;
          }
          seenDefault = true;
          if (existingVal !== nextDefault) {
            changed = true;
            updatedLines.push(`default-cache-ttl ${nextDefault}`);
          } else {
            updatedLines.push(line);
          }
          continue;
        }
        if (directive === 'max-cache-ttl') {
          if (seenMax) {
            changed = true;
            continue;
          }
          seenMax = true;
          if (existingVal !== nextMax) {
            changed = true;
            updatedLines.push(`max-cache-ttl ${nextMax}`);
          } else {
            updatedLines.push(line);
          }
          continue;
        }
      }
    }
    updatedLines.push(line);
  }

  const missingDirectives: string[] = [];
  if (!seenDefault && needWriteDefault) {
    missingDirectives.push(`default-cache-ttl ${nextDefault}`);
  }
  if (!seenMax && needWriteMax) {
    missingDirectives.push(`max-cache-ttl ${nextMax}`);
  }

  if (missingDirectives.length > 0) {
    changed = true;
    while (updatedLines.length > 0 && updatedLines[updatedLines.length - 1] === '') {
      updatedLines.pop();
    }
    if (updatedLines.length > 0) {
      updatedLines.push('');
    }
    updatedLines.push(HARDENED_COMMENT);
    updatedLines.push(...missingDirectives);
    updatedLines.push('');
  }

  return {
    content: updatedLines.join(eol),
    changed,
    defaultCacheTtl: nextDefault,
    maxCacheTtl: nextMax,
  };
}

/**
 * Updates `gpg-agent.conf` with hardened PIN cache TTLs, validates the file via
 * `gpg-agent --gpgconf-test` (rolling back immediately on failure), and reloads `gpg-agent`.
 */
export async function hardenGpgAgentTtl(deps: {
  execCommand?: SecurityExecFn;
  homedirOverride?: string;
} = {}): Promise<HardenGpgAgentTtlResult> {
  const execFn = deps.execCommand ?? ((file, args) => defaultExec(file, args));
  const { gpgAvailable, homedir } = await resolveGpgHomedir(execFn, deps.homedirOverride);
  if (!gpgAvailable || !homedir) {
    return {
      ok: false,
      changed: false,
      error: 'GnuPG (gpgconf) was not detected on PATH.',
    };
  }

  const confPath = path.join(homedir, 'gpg-agent.conf');
  const hadConf = fs.existsSync(confPath);
  const originalBuf = hadConf ? fs.readFileSync(confPath) : Buffer.alloc(0);
  const patched = patchGpgAgentTtlConf(originalBuf.toString('utf-8'));

  if (!patched.changed) {
    return {
      ok: true,
      changed: false,
      defaultCacheTtl: patched.defaultCacheTtl,
      maxCacheTtl: patched.maxCacheTtl,
      confPath,
      reloaded: false,
    };
  }

  try {
    writeFileNoBom(confPath, patched.content);
  } catch (err: any) {
    return {
      ok: false,
      changed: false,
      confPath,
      error: `Failed to write gpg-agent.conf: ${err?.message || String(err)}`,
    };
  }

  try {
    await execFn('gpg-agent', ['--gpgconf-test']);
  } catch (err: any) {
    try {
      if (hadConf) {
        fs.writeFileSync(confPath, originalBuf);
      } else if (fs.existsSync(confPath)) {
        fs.unlinkSync(confPath);
      }
    } catch {
      // Best-effort rollback
    }
    return {
      ok: false,
      changed: false,
      confPath,
      error: err?.stderr || err?.message || 'gpg-agent.conf validation failed; rolled back.',
    };
  }

  let reloaded = false;
  try {
    await execFn('gpgconf', ['--reload', 'gpg-agent']);
    reloaded = true;
  } catch {
    try {
      await reloadGpgAgent(execFn);
      reloaded = true;
    } catch {
      reloaded = false;
    }
  }

  return {
    ok: true,
    changed: true,
    defaultCacheTtl: patched.defaultCacheTtl,
    maxCacheTtl: patched.maxCacheTtl,
    confPath,
    reloaded,
  };
}

function scrubSecret(text: string, secret: string): string {
  if (!text || !secret) return text;
  return text.split(secret).join('[REDACTED]');
}

/**
 * Sets a YubiKey OpenPGP slot touch policy via `ykman openpgp keys set-touch`.
 * The OpenPGP Admin PIN is never logged and is scrubbed from any returned error messages.
 */
export async function setYubiKeyTouchPolicy(
  options: SetYubiKeyTouchPolicyRequest,
  deps: { execCommand?: SecurityExecFn } = {}
): Promise<SetYubiKeyTouchPolicyResult> {
  const slot = (options?.slot ?? 'dec') as 'dec' | 'sig' | 'aut';
  const policy = options?.policy as 'on' | 'fixed';

  if (!VALID_SLOTS.has(slot)) {
    return {
      ok: false,
      slot: 'dec',
      policy: 'on',
      error: `Invalid YubiKey OpenPGP slot: ${String(options?.slot)}`,
    };
  }
  if (!VALID_POLICIES.has(policy)) {
    return {
      ok: false,
      slot,
      policy: 'on',
      error: `Invalid touch policy: ${String(options?.policy)}. Allowed values are "on" or "fixed".`,
    };
  }

  const adminPin = typeof options?.adminPin === 'string' ? options.adminPin : '';
  if (
    adminPin.length < 6 ||
    adminPin.length > 128 ||
    /[\r\n\0]/.test(adminPin)
  ) {
    return {
      ok: false,
      slot,
      policy,
      error: 'Admin PIN must be 6–128 characters and cannot contain newlines or null bytes.',
    };
  }

  const execFn = deps.execCommand ?? ((file, args) => defaultExec(file, args, 15_000));
  try {
    await execFn('ykman', [
      'openpgp',
      'keys',
      'set-touch',
      slot,
      policy,
      '--admin-pin',
      adminPin,
      '--force',
    ]);
    return {
      ok: true,
      slot,
      policy,
      message: `YubiKey OpenPGP ${slot} touch policy set to "${policy}".`,
    };
  } catch (err: any) {
    const rawError = String(err?.stderr || err?.stdout || err?.message || 'Failed to update YubiKey touch policy.').trim();
    return {
      ok: false,
      slot,
      policy,
      error: scrubSecret(rawError, adminPin),
    };
  }
}
