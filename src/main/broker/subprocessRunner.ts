import { spawn } from 'child_process';
import * as path from 'path';
import { StringDecoder } from 'string_decoder';
import type { CallerAttribution } from '../gatekeeper/types';
import type {
  BrokerExecRequestInput,
  BrokerExecResponseResult,
  BrokerInjectMode,
  CanonicalBrokerPolicy,
} from './types';

export const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export const DANGEROUS_ENV_VARS: ReadonlySet<string> = new Set([
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'NODE_OPTIONS',
  'PYTHONPATH',
  'RUBYOPT',
  'PERL5OPT',
  'BASH_ENV',
  'ENV',
  'PATH',
  'IFS',
  'COMSPEC',
  'PATHEXT',
]);

const DANGEROUS_ENV_VARS_UPPER: ReadonlySet<string> = new Set(
  Array.from(DANGEROUS_ENV_VARS, (name) => name.toUpperCase())
);

const SENSITIVE_BASE_ENV_KEYS_UPPER: ReadonlySet<string> = new Set([
  'LD_PRELOAD',
  'DYLD_INSERT_LIBRARIES',
  'NODE_OPTIONS',
  'BASH_ENV',
  'IFS',
  'VOID_PINENTRY_TOKEN',
  'VOID_GATEKEEPER_TOKEN',
]);

export const DEFAULT_SUBPROCESS_TIMEOUT_MS = 30_000;
export const MAX_SUBPROCESS_TIMEOUT_MS = 300_000;
export const DEFAULT_MAX_OUTPUT_BYTES = 5 * 1024 * 1024;
const TRUNCATION_NOTICE = '\n[output truncated]\n';
const REDACTED_MARKER = '[REDACTED]';

export interface ScrubChunkResult {
  text: string;
  replacements: number;
}

export interface ScrubberStreamLike {
  push(chunk: string): ScrubChunkResult;
  flush(): ScrubChunkResult;
}

export interface BrokerSubprocessAuditEvent {
  eventType: 'broker_request' | 'policy_deny';
  caller: CallerAttribution;
  targetHandle: string;
  decision: 'approved' | 'approved_once' | 'denied' | 'timeout' | 'error';
  touchVerified: boolean;
  metadata?: Record<string, string | number | boolean>;
}

export interface BrokerSubprocessLeaseCheckResult {
  valid: boolean;
  touchVerified: boolean;
  leaseId?: string;
}

export interface BrokerSubprocessConsentRequest {
  caller: CallerAttribution;
  targetHandle: string;
  allowedHosts: string[];
  injectMode: 'env_subprocess';
  requestedTtlSeconds: number;
  requireTouch?: boolean;
  reason?: string;
}

export interface BrokerSubprocessConsentResult {
  approved: boolean;
  touchVerified: boolean;
  leaseTtlSeconds?: number;
  decision?: 'approved' | 'approved_once' | 'approved_ttl' | 'denied' | 'cancelled' | 'timeout' | 'error';
  reason?: string;
}

export interface BrokerSubprocessDeps {
  getPolicy: (handle: string) => Promise<CanonicalBrokerPolicy | null>;
  hasValidLease?: (
    caller: CallerAttribution,
    handle: string,
    scope: string,
    injectMode: BrokerInjectMode
  ) => Promise<BrokerSubprocessLeaseCheckResult>;
  requestConsent?: (req: BrokerSubprocessConsentRequest) => Promise<BrokerSubprocessConsentResult>;
  resolveSecret: (handle: string, caller: CallerAttribution) => Promise<string>;
  recordAudit?: (event: BrokerSubprocessAuditEvent) => Promise<void> | void;
  createScrubberStream?: (secrets: string[]) => ScrubberStreamLike;
  baseEnv?: NodeJS.ProcessEnv;
  defaultTimeoutMs?: number;
  maxOutputBytes?: number;
  spawnImpl?: typeof spawn;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isValidVoidHandle(handle: string): boolean {
  if (typeof handle !== 'string') return false;
  if (!handle.startsWith('void://')) return false;
  if (/[\x00-\x1f\x7f\s]/.test(handle)) return false;
  const rest = handle.slice('void://'.length);
  const slashIdx = rest.indexOf('/');
  if (slashIdx <= 0 || slashIdx >= rest.length - 1) return false;
  const vault = rest.slice(0, slashIdx);
  const entry = rest.slice(slashIdx + 1);
  if (!vault || !entry) return false;
  return true;
}

export function isDangerousEnvVarName(name: string): boolean {
  return DANGEROUS_ENV_VARS_UPPER.has(name.toUpperCase());
}

export function buildSecretVariants(secrets: string[]): string[] {
  const variantSet = new Set<string>();
  for (const secret of secrets) {
    if (typeof secret !== 'string' || secret.length === 0) continue;
    const raw = secret;
    const urlEncoded = encodeURIComponent(secret);
    const buf = Buffer.from(secret, 'utf-8');
    const b64 = buf.toString('base64');
    const b64Unpadded = b64.replace(/=+$/, '');
    const b64Url = buf.toString('base64url');
    buf.fill(0);

    for (const candidate of [raw, urlEncoded, b64, b64Unpadded, b64Url]) {
      if (candidate.length >= 4) {
        variantSet.add(candidate);
      }
    }
  }
  return Array.from(variantSet).sort((a, b) => b.length - a.length);
}

/**
 * Chunk-boundary-safe sliding-window streaming secret scrubber.
 * Redacts raw, encodeURIComponent, base64, unpadded base64, and base64url variants
 * even when split across arbitrary tiny chunks (e.g. 2-5 bytes).
 */
export function createSlidingWindowScrubberStream(secrets: string[]): ScrubberStreamLike {
  const variants = buildSecretVariants(secrets);
  if (variants.length === 0) {
    return {
      push: (chunk: string) => ({ text: chunk, replacements: 0 }),
      flush: () => ({ text: '', replacements: 0 }),
    };
  }

  const maxVariantLen = variants[0].length;
  const pattern = new RegExp(variants.map(escapeRegExp).join('|'), 'g');
  let pending = '';

  const replaceComplete = (input: string): ScrubChunkResult => {
    let replacements = 0;
    pattern.lastIndex = 0;
    const text = input.replace(pattern, () => {
      replacements += 1;
      return REDACTED_MARKER;
    });
    return { text, replacements };
  };

  const trailingPrefixLength = (text: string): number => {
    const maxCheck = Math.min(text.length, maxVariantLen - 1);
    for (let k = maxCheck; k >= 1; k--) {
      const suffix = text.slice(text.length - k);
      for (const variant of variants) {
        if (variant.length > k && variant.startsWith(suffix)) {
          return k;
        }
      }
    }
    return 0;
  };

  return {
    push(chunk: string): ScrubChunkResult {
      if (!chunk) {
        return { text: '', replacements: 0 };
      }
      pending += chunk;
      const replaced = replaceComplete(pending);
      const holdLen = trailingPrefixLength(replaced.text);
      if (holdLen > 0) {
        const emitEnd = replaced.text.length - holdLen;
        pending = replaced.text.slice(emitEnd);
        return {
          text: replaced.text.slice(0, emitEnd),
          replacements: replaced.replacements,
        };
      }
      pending = '';
      return replaced;
    },
    flush(): ScrubChunkResult {
      if (!pending) {
        return { text: '', replacements: 0 };
      }
      const replaced = replaceComplete(pending);
      pending = '';
      return replaced;
    },
  };
}

function buildSanitizedBaseEnv(baseEnv: NodeJS.ProcessEnv): Record<string, string> {
  const sanitized: Record<string, string> = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (typeof value !== 'string') continue;
    const upper = key.toUpperCase();
    if (SENSITIVE_BASE_ENV_KEYS_UPPER.has(upper)) continue;
    if (upper.startsWith('VOID_SECRET_')) continue;
    sanitized[key] = value;
  }
  return sanitized;
}

function mapConsentDecisionToAudit(
  decision: BrokerSubprocessConsentResult['decision']
): BrokerSubprocessAuditEvent['decision'] {
  if (decision === 'timeout') return 'timeout';
  if (decision === 'error') return 'error';
  if (decision === 'approved_once') return 'approved_once';
  if (decision === 'approved' || decision === 'approved_ttl') return 'approved';
  return 'denied';
}

async function safeRecordAudit(
  deps: BrokerSubprocessDeps,
  event: BrokerSubprocessAuditEvent
): Promise<void> {
  if (!deps.recordAudit) return;
  try {
    await deps.recordAudit(event);
  } catch {
    // Audit hook errors must never break response handling or leak secrets.
  }
}

function createOutputAccumulator(maxBytes: number) {
  let text = '';
  let byteCount = 0;
  let truncated = false;

  return {
    append(chunk: string): void {
      if (!chunk || truncated) return;
      const chunkBytes = Buffer.byteLength(chunk, 'utf-8');
      if (byteCount + chunkBytes <= maxBytes) {
        text += chunk;
        byteCount += chunkBytes;
        return;
      }
      const remaining = Math.max(0, maxBytes - byteCount);
      if (remaining > 0) {
        // Slice cleanly on UTF-8 byte boundary without emitting partial surrogate garbage.
        const buf = Buffer.from(chunk, 'utf-8');
        text += buf.subarray(0, remaining).toString('utf-8');
        byteCount += remaining;
      }
      text += TRUNCATION_NOTICE;
      truncated = true;
    },
    getText(): string {
      return text;
    },
  };
}

function failResult(error: string): BrokerExecResponseResult {
  return {
    ok: false,
    exitCode: null,
    stdout: '',
    stderr: '',
    scrubbedCount: 0,
    error,
  };
}

/**
 * Executes a subprocess with policy-gated, memory-only secret injection into an isolated child env,
 * zero mutation of process.env, zero .env files on disk, and chunk-boundary-safe streaming scrubbing
 * of both stdout and stderr.
 */
export async function executeBrokeredSubprocess(
  req: BrokerExecRequestInput,
  caller: CallerAttribution,
  deps: BrokerSubprocessDeps
): Promise<BrokerExecResponseResult> {
  if (!req || typeof req !== 'object') {
    return failResult('Invalid broker exec request');
  }

  const command = typeof req.command === 'string' ? req.command.trim() : '';
  if (!command || command.includes('\0')) {
    await safeRecordAudit(deps, {
      eventType: 'policy_deny',
      caller,
      targetHandle: 'void://invalid/command',
      decision: 'denied',
      touchVerified: false,
      metadata: { reason: 'invalid_command' },
    });
    return failResult('Command must be a non-empty string');
  }

  const args = Array.isArray(req.args) ? req.args : [];
  if (args.some((arg) => typeof arg !== 'string' || arg.includes('\0'))) {
    return failResult('All command arguments must be strings without null bytes');
  }

  if (!req.secrets || typeof req.secrets !== 'object' || Array.isArray(req.secrets)) {
    return failResult('Secrets must be a mapping of ENV_VAR_NAME to void:// handles');
  }

  const validatedStaticEnv: Record<string, string> = {};
  if (req.env !== undefined) {
    if (!req.env || typeof req.env !== 'object' || Array.isArray(req.env)) {
      return failResult('Static env must be a mapping of ENV_VAR_NAME to string values');
    }
    for (const [envVar, val] of Object.entries(req.env)) {
      if (!ENV_VAR_NAME_RE.test(envVar)) {
        return failResult(`Invalid environment variable name "${envVar}"`);
      }
      if (DANGEROUS_ENV_VARS_UPPER.has(envVar.toUpperCase())) {
        return failResult(`Blocked unsafe environment variable "${envVar}"`);
      }
      if (typeof val !== 'string') {
        return failResult(`Static env value for "${envVar}" must be a string`);
      }
      validatedStaticEnv[envVar] = val;
    }
  }

  const secretEntries = Object.entries(req.secrets);
  const envVarNames: string[] = [];
  const handles: string[] = [];

  for (const [envVar, handle] of secretEntries) {
    if (!ENV_VAR_NAME_RE.test(envVar)) {
      await safeRecordAudit(deps, {
        eventType: 'policy_deny',
        caller,
        targetHandle: typeof handle === 'string' && isValidVoidHandle(handle) ? handle : 'void://invalid/env',
        decision: 'denied',
        touchVerified: false,
        metadata: { reason: 'invalid_env_var_name' },
      });
      return failResult(`Invalid environment variable name: ${envVar}`);
    }

    if (isDangerousEnvVarName(envVar)) {
      await safeRecordAudit(deps, {
        eventType: 'policy_deny',
        caller,
        targetHandle: typeof handle === 'string' && isValidVoidHandle(handle) ? handle : 'void://invalid/env',
        decision: 'denied',
        touchVerified: false,
        metadata: { reason: 'dangerous_env_var_blocked', envVar },
      });
      return failResult(`Environment variable "${envVar}" is forbidden for secret injection`);
    }

    if (!isValidVoidHandle(handle)) {
      await safeRecordAudit(deps, {
        eventType: 'policy_deny',
        caller,
        targetHandle: 'void://invalid/handle',
        decision: 'denied',
        touchVerified: false,
        metadata: { reason: 'invalid_handle', envVar },
      });
      return failResult(`Invalid opaque secret handle for environment variable "${envVar}"`);
    }

    envVarNames.push(envVar);
    handles.push(handle);
  }

  const resolvedSecrets: Record<string, string> = {};
  const secretValues: string[] = [];
  const secretBuffers: Buffer[] = [];
  let allTouchVerified = true;
  let usedOneShot = false;
  let childEnv: Record<string, string> | null = null;

  try {
    // 1. Validate policy and lease / Gatekeeper consent for every requested secret handle.
    for (const [envVar, handle] of secretEntries) {
      const policy = await deps.getPolicy(handle);
      if (!policy || !policy.brokerable) {
        await safeRecordAudit(deps, {
          eventType: 'policy_deny',
          caller,
          targetHandle: handle,
          decision: 'denied',
          touchVerified: false,
          metadata: { reason: 'not_brokerable', envVar },
        });
        return failResult(`Entry "${handle}" is not marked brokerable`);
      }

      if (policy.inject_mode !== 'env') {
        await safeRecordAudit(deps, {
          eventType: 'policy_deny',
          caller,
          targetHandle: handle,
          decision: 'denied',
          touchVerified: false,
          metadata: { reason: 'inject_mode_mismatch', envVar, injectMode: policy.inject_mode },
        });
        return failResult(
          `Entry "${handle}" does not allow env injection (policy inject_mode is "${policy.inject_mode}")`
        );
      }

      const scope = `env:${envVar}`;
      let leaseAuthorized = false;
      let entryTouchVerified = false;

      if (deps.hasValidLease) {
        const lease = await deps.hasValidLease(caller, handle, scope, 'env');
        if (lease.valid && (!policy.require_touch || lease.touchVerified)) {
          leaseAuthorized = true;
          entryTouchVerified = lease.touchVerified;
        }
      }

      if (!leaseAuthorized) {
        if (!deps.requestConsent) {
          await safeRecordAudit(deps, {
            eventType: 'policy_deny',
            caller,
            targetHandle: handle,
            decision: 'denied',
            touchVerified: false,
            metadata: { reason: 'consent_handler_unavailable', envVar },
          });
          return failResult(`Consent required for "${handle}" but no Gatekeeper consent handler is available`);
        }

        const consent = await deps.requestConsent({
          caller,
          targetHandle: handle,
          allowedHosts: policy.allowed_hosts,
          injectMode: 'env_subprocess',
          requestedTtlSeconds: policy.max_lease_seconds,
          requireTouch: policy.require_touch,
          reason: `Inject ${envVar} into subprocess "${path.basename(command)}"`,
        });

        if (!consent.approved || (policy.require_touch && !consent.touchVerified)) {
          await safeRecordAudit(deps, {
            eventType: 'policy_deny',
            caller,
            targetHandle: handle,
            decision: mapConsentDecisionToAudit(consent.decision),
            touchVerified: Boolean(consent.touchVerified),
            metadata: {
              reason: consent.approved && policy.require_touch ? 'touch_required' : 'consent_denied',
              envVar,
            },
          });
          return failResult(
            consent.reason ||
              (policy.require_touch && consent.approved
                ? `Hardware touch verification required for "${handle}"`
                : `Gatekeeper denied env injection for "${handle}"`)
          );
        }

        entryTouchVerified = Boolean(consent.touchVerified);
        if (consent.decision === 'approved_once') {
          usedOneShot = true;
        }
      }

      if (!entryTouchVerified) {
        allTouchVerified = false;
      }
    }

    // 2. Decrypt secrets strictly into isolated memory structures.
    for (const [envVar, handle] of secretEntries) {
      let value: string;
      try {
        value = await deps.resolveSecret(handle, caller);
      } catch (err) {
        await safeRecordAudit(deps, {
          eventType: 'policy_deny',
          caller,
          targetHandle: handle,
          decision: 'error',
          touchVerified: allTouchVerified,
          metadata: { reason: 'secret_resolve_failed', envVar },
        });
        return failResult(
          err instanceof Error ? `Failed to resolve secret "${handle}": ${err.message}` : `Failed to resolve secret "${handle}"`
        );
      }
      if (typeof value !== 'string') {
        return failResult(`Resolved secret for "${handle}" is not a string`);
      }
      resolvedSecrets[envVar] = value;
      secretValues.push(value);
      secretBuffers.push(Buffer.from(value, 'utf-8'));
    }

    // 3. Build isolated child env without mutating process.env.
    // Non-secret static env loads before brokered secrets so resolved secrets always take precedence.
    const sanitizedBase = buildSanitizedBaseEnv(deps.baseEnv ?? process.env);
    childEnv = { ...sanitizedBase, ...validatedStaticEnv, ...resolvedSecrets };

    const defaultTimeoutMs = deps.defaultTimeoutMs ?? DEFAULT_SUBPROCESS_TIMEOUT_MS;
    const requestedTimeout =
      typeof req.timeoutMs === 'number' && Number.isFinite(req.timeoutMs) && req.timeoutMs > 0
        ? req.timeoutMs
        : defaultTimeoutMs;
    const timeoutMs = Math.min(Math.max(Math.trunc(requestedTimeout), 1), MAX_SUBPROCESS_TIMEOUT_MS);
    const maxOutputBytes = deps.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;

    const createScrubber = deps.createScrubberStream ?? createSlidingWindowScrubberStream;
    const stdoutScrubber = createScrubber(secretValues);
    const stderrScrubber = createScrubber(secretValues);

    const stdoutAcc = createOutputAccumulator(maxOutputBytes);
    const stderrAcc = createOutputAccumulator(maxOutputBytes);
    const stdoutDecoder = new StringDecoder('utf-8');
    const stderrDecoder = new StringDecoder('utf-8');
    let scrubbedCount = 0;
    let timedOut = false;

    const spawnFn = deps.spawnImpl ?? spawn;

    const execOutcome = await new Promise<{
      exitCode: number | null;
      signal: NodeJS.Signals | null;
      spawnError?: Error;
    }>((resolve) => {
      let settled = false;
      let killEscalationTimer: NodeJS.Timeout | null = null;
      let child: ReturnType<typeof spawn>;

      try {
        child = spawnFn(command, args, {
          cwd: req.cwd,
          env: childEnv ?? {},
          shell: false,
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (err) {
        resolve({
          exitCode: null,
          signal: null,
          spawnError: err instanceof Error ? err : new Error(String(err)),
        });
        return;
      }

      const timeoutTimer = setTimeout(() => {
        timedOut = true;
        try {
          child.kill('SIGTERM');
        } catch {
          // Process may have already exited.
        }
        killEscalationTimer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // Process may have already exited.
          }
        }, 500);
        if (typeof killEscalationTimer.unref === 'function') {
          killEscalationTimer.unref();
        }
      }, timeoutMs);

      if (typeof timeoutTimer.unref === 'function') {
        timeoutTimer.unref();
      }

      const cleanupTimers = () => {
        clearTimeout(timeoutTimer);
        if (killEscalationTimer) {
          clearTimeout(killEscalationTimer);
          killEscalationTimer = null;
        }
      };

      const finish = (exitCode: number | null, signal: NodeJS.Signals | null, spawnError?: Error) => {
        if (settled) return;
        settled = true;
        cleanupTimers();

        const outTail = stdoutDecoder.end();
        if (outTail) {
          const scrubbed = stdoutScrubber.push(outTail);
          scrubbedCount += scrubbed.replacements;
          stdoutAcc.append(scrubbed.text);
        }
        const outFlush = stdoutScrubber.flush();
        scrubbedCount += outFlush.replacements;
        stdoutAcc.append(outFlush.text);

        const errTail = stderrDecoder.end();
        if (errTail) {
          const scrubbed = stderrScrubber.push(errTail);
          scrubbedCount += scrubbed.replacements;
          stderrAcc.append(scrubbed.text);
        }
        const errFlush = stderrScrubber.flush();
        scrubbedCount += errFlush.replacements;
        stderrAcc.append(errFlush.text);

        resolve({ exitCode, signal, spawnError });
      };

      child.stdout?.on('data', (chunk: Buffer | string) => {
        const text = typeof chunk === 'string' ? chunk : stdoutDecoder.write(chunk);
        if (!text) return;
        const scrubbed = stdoutScrubber.push(text);
        scrubbedCount += scrubbed.replacements;
        stdoutAcc.append(scrubbed.text);
      });

      child.stderr?.on('data', (chunk: Buffer | string) => {
        const text = typeof chunk === 'string' ? chunk : stderrDecoder.write(chunk);
        if (!text) return;
        const scrubbed = stderrScrubber.push(text);
        scrubbedCount += scrubbed.replacements;
        stderrAcc.append(scrubbed.text);
      });

      child.once('error', (err) => {
        finish(null, null, err instanceof Error ? err : new Error(String(err)));
      });

      child.once('close', (code, signal) => {
        finish(code, signal);
      });
    });

    const auditTarget = handles.length > 0 ? handles.join(',') : `exec:${path.basename(command)}`;
    if (execOutcome.spawnError) {
      const scrubbedErr = createScrubber(secretValues);
      const errPart = scrubbedErr.push(execOutcome.spawnError.message);
      const errFlush = scrubbedErr.flush();
      const safeError = errPart.text + errFlush.text;
      scrubbedCount += errPart.replacements + errFlush.replacements;

      await safeRecordAudit(deps, {
        eventType: 'broker_request',
        caller,
        targetHandle: auditTarget,
        decision: 'error',
        touchVerified: secretEntries.length > 0 && allTouchVerified,
        metadata: {
          command: path.basename(command),
          argCount: args.length,
          envVars: envVarNames.join(','),
          scrubbedCount,
          spawnFailed: true,
        },
      });

      return {
        ok: false,
        exitCode: null,
        signal: null,
        stdout: stdoutAcc.getText(),
        stderr: stderrAcc.getText(),
        scrubbedCount,
        error: safeError,
      };
    }

    await safeRecordAudit(deps, {
      eventType: 'broker_request',
      caller,
      targetHandle: auditTarget,
      decision: timedOut ? 'timeout' : usedOneShot ? 'approved_once' : 'approved',
      touchVerified: secretEntries.length > 0 && allTouchVerified,
      metadata: {
        command: path.basename(command),
        argCount: args.length,
        envVars: envVarNames.join(','),
        exitCode: execOutcome.exitCode ?? -1,
        scrubbedCount,
        timedOut,
      },
    });

    if (timedOut) {
      return {
        ok: false,
        exitCode: execOutcome.exitCode,
        signal: execOutcome.signal,
        stdout: stdoutAcc.getText(),
        stderr: stderrAcc.getText(),
        scrubbedCount,
        error: `Subprocess timed out after ${timeoutMs}ms`,
      };
    }

    return {
      ok: true,
      exitCode: execOutcome.exitCode,
      signal: execOutcome.signal,
      stdout: stdoutAcc.getText(),
      stderr: stderrAcc.getText(),
      scrubbedCount,
    };
  } finally {
    // Zero byte buffers and clear all references to decrypted secrets in memory.
    for (const buf of secretBuffers) {
      buf.fill(0);
    }
    secretBuffers.length = 0;
    for (let i = 0; i < secretValues.length; i++) {
      secretValues[i] = '';
    }
    secretValues.length = 0;
    for (const key of Object.keys(resolvedSecrets)) {
      resolvedSecrets[key] = '';
      delete resolvedSecrets[key];
    }
    if (childEnv) {
      for (const envVar of envVarNames) {
        if (envVar in childEnv) {
          childEnv[envVar] = '';
          delete childEnv[envVar];
        }
      }
      childEnv = null;
    }
  }
}
