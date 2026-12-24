import { randomUUID } from 'crypto';
import type { AuditLog } from '../gatekeeper/auditLog';
import type { FirewallAllowlistStore } from './allowlistStore';
import type { PasteGuardDecision, PasteGuardEvaluation } from './types';

export type FirewallInterceptAction =
  | 'redact'
  | 'swap_handle'
  | 'allow_once'
  | 'trust_destination'
  | 'cancel';

export const VALID_FIREWALL_INTERCEPT_ACTIONS: ReadonlySet<FirewallInterceptAction> = new Set([
  'redact',
  'swap_handle',
  'allow_once',
  'trust_destination',
  'cancel',
]);

export interface FirewallInterceptView {
  sessionId: string;
  /** Strictly sanitized decision (zero raw secrets, no suggestedReplacement payload). */
  decision: PasteGuardDecision;
  canSwapHandle: boolean;
  createdAt: string;
}

export interface FirewallInterceptCallbacks {
  writeClipboard: (text: string) => void | Promise<void>;
  onAllow?: () => void | Promise<void>;
  onCancel?: () => void | Promise<void>;
}

export interface FirewallInterceptResolveResult {
  ok: boolean;
  sessionId: string;
  action: FirewallInterceptAction;
  decision: 'redacted' | 'swapped' | 'allowed_once' | 'allowlisted' | 'cancelled';
  error?: string;
}

export interface FirewallInterceptControllerOptions {
  allowlistStore: FirewallAllowlistStore;
  auditLog?: Pick<AuditLog, 'append'>;
  onChanged?: (activeIntercept: FirewallInterceptView | null) => void;
}

interface InternalInterceptSession {
  view: FirewallInterceptView;
  matchedHandles: string[];
  detectedTypes: string[];
  targetApp: string;
  targetOrigin?: string;
  redactedReplacement?: string;
  handleSwapReplacement?: string;
  callbacks: FirewallInterceptCallbacks | null;
}

function sanitizeOrigin(raw?: string): string | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.origin && parsed.origin !== 'null') {
      return parsed.origin;
    }
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return trimmed.split(/[?#]/)[0] || undefined;
  }
}

function filterOpaqueHandles(handles: readonly string[] | undefined): string[] {
  if (!Array.isArray(handles)) return [];
  const unique = new Set<string>();
  for (const h of handles) {
    if (typeof h === 'string') {
      const trimmed = h.trim();
      if (trimmed.startsWith('void://') && trimmed.length > 'void://'.length && !/\s/.test(trimmed)) {
        unique.add(trimmed);
      }
    }
  }
  return Array.from(unique);
}

function buildSanitizedReason(
  matchedHandles: readonly string[],
  detectedTypes: readonly string[],
  targetApp: string,
  targetOrigin?: string
): string {
  const destinationLabel = targetOrigin || targetApp;
  const reasonParts: string[] = [];
  if (matchedHandles.length > 0) {
    reasonParts.push(
      `Matched ${matchedHandles.length} vault secret${matchedHandles.length === 1 ? '' : 's'}`
    );
  }
  const nonVaultTypes = detectedTypes.filter((t) => t !== 'vault_secret');
  if (nonVaultTypes.length > 0) {
    reasonParts.push(`Detected unstored sensitive pattern (${nonVaultTypes.join(', ')})`);
  }
  if (reasonParts.length === 0) {
    reasonParts.push('Detected sensitive material');
  }
  return `${reasonParts.join(' and ')} before pasting into ${destinationLabel}.`;
}

function sanitizeDecisionForRenderer(decision: PasteGuardDecision): PasteGuardDecision {
  const matchedHandles = filterOpaqueHandles(decision.matchedHandles);
  const detectedTypes = Array.isArray(decision.detectedTypes)
    ? Array.from(new Set(decision.detectedTypes.filter((t): t is string => typeof t === 'string' && t.length > 0)))
    : [];
  const targetApp = decision.targetApp || 'unknown';
  const targetOrigin = sanitizeOrigin(decision.targetOrigin);

  // Never include suggestedReplacement in the IPC view because unmatched surrounding
  // text from the raw clipboard payload could still contain sensitive plaintext.
  // Also rebuild reason from strictly sanitized metadata so query strings or raw text
  // embedded in upstream reason strings cannot leak across IPC.
  return {
    action: decision.action,
    matchedHandles,
    detectedTypes,
    targetApp,
    ...(targetOrigin ? { targetOrigin } : {}),
    reason: buildSanitizedReason(matchedHandles, detectedTypes, targetApp, targetOrigin),
  };
}

function cloneInterceptView(view: FirewallInterceptView): FirewallInterceptView {
  return {
    sessionId: view.sessionId,
    decision: {
      action: view.decision.action,
      matchedHandles: [...view.decision.matchedHandles],
      detectedTypes: [...view.decision.detectedTypes],
      targetApp: view.decision.targetApp,
      ...(view.decision.targetOrigin !== undefined ? { targetOrigin: view.decision.targetOrigin } : {}),
      reason: view.decision.reason,
    },
    canSwapHandle: view.canSwapHandle,
    createdAt: view.createdAt,
  };
}

function buildAuditTargetHandle(session: InternalInterceptSession): string {
  if (session.matchedHandles.length > 0) {
    return session.matchedHandles[0];
  }
  const dest = session.targetOrigin || session.targetApp || 'unknown';
  return `firewall://${dest}`;
}

/**
 * Volatile main-process controller for Privacy Firewall intercept sessions.
 *
 * Raw clipboard payloads and replacement strings stay strictly in main-process RAM
 * and are wiped immediately upon resolution, lock, suspend, or app quit.
 */
export class FirewallInterceptController {
  private readonly allowlistStore: FirewallAllowlistStore;
  private readonly auditLog?: Pick<AuditLog, 'append'>;
  private readonly onChanged?: (activeIntercept: FirewallInterceptView | null) => void;
  private readonly sessions = new Map<string, InternalInterceptSession>();
  private activeSessionId: string | null = null;

  constructor(options: FirewallInterceptControllerOptions) {
    this.allowlistStore = options.allowlistStore;
    this.auditLog = options.auditLog;
    this.onChanged = options.onChanged;
  }

  beginIntercept(
    evaluation: PasteGuardEvaluation,
    callbacks: FirewallInterceptCallbacks
  ): FirewallInterceptView {
    const sessionId = randomUUID();
    const sanitizedDecision = sanitizeDecisionForRenderer(evaluation.decision);
    const canSwapHandle = Boolean(
      evaluation.handleSwapReplacement && sanitizedDecision.matchedHandles.length > 0
    );

    const view: FirewallInterceptView = {
      sessionId,
      decision: sanitizedDecision,
      canSwapHandle,
      createdAt: new Date().toISOString(),
    };

    const session: InternalInterceptSession = {
      view,
      matchedHandles: [...sanitizedDecision.matchedHandles],
      detectedTypes: [...sanitizedDecision.detectedTypes],
      targetApp: sanitizedDecision.targetApp,
      ...(sanitizedDecision.targetOrigin ? { targetOrigin: sanitizedDecision.targetOrigin } : {}),
      redactedReplacement: evaluation.redactedReplacement,
      handleSwapReplacement: canSwapHandle ? evaluation.handleSwapReplacement : undefined,
      callbacks,
    };

    this.sessions.set(sessionId, session);
    this.activeSessionId = sessionId;

    const cloned = cloneInterceptView(view);
    this.onChanged?.(cloned);
    return cloned;
  }

  getActiveIntercept(): FirewallInterceptView | null {
    if (!this.activeSessionId) return null;
    const session = this.sessions.get(this.activeSessionId);
    if (!session) {
      this.activeSessionId = null;
      return null;
    }
    return cloneInterceptView(session.view);
  }

  async resolveIntercept(
    sessionId: string,
    action: FirewallInterceptAction
  ): Promise<FirewallInterceptResolveResult> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return {
        ok: false,
        sessionId,
        action,
        decision: 'cancelled',
        error: 'Intercept session not found or already resolved.',
      };
    }

    if (!VALID_FIREWALL_INTERCEPT_ACTIONS.has(action)) {
      return {
        ok: false,
        sessionId,
        action,
        decision: 'cancelled',
        error: 'Unsupported firewall intercept action.',
      };
    }

    const callbacks = session.callbacks;

    if (action === 'redact') {
      if (session.redactedReplacement === undefined) {
        return {
          ok: false,
          sessionId,
          action,
          decision: 'cancelled',
          error: 'No redacted replacement is available for this intercept.',
        };
      }
      const replacement = session.redactedReplacement;
      await callbacks?.writeClipboard(replacement);
      await this.recordAudit(session, 'redacted', 'redact');
      this.destroySession(sessionId);
      return { ok: true, sessionId, action, decision: 'redacted' };
    }

    if (action === 'swap_handle') {
      if (!session.handleSwapReplacement || session.matchedHandles.length === 0) {
        return {
          ok: false,
          sessionId,
          action,
          decision: 'cancelled',
          error: 'No matching void:// handle is available to swap.',
        };
      }
      const replacement = session.handleSwapReplacement;
      await callbacks?.writeClipboard(replacement);
      await this.recordAudit(session, 'swapped', 'swap_handle');
      this.destroySession(sessionId);
      return { ok: true, sessionId, action, decision: 'swapped' };
    }

    if (action === 'allow_once') {
      await callbacks?.onAllow?.();
      await this.recordAudit(session, 'allowed_once', 'allow_once');
      this.destroySession(sessionId);
      return { ok: true, sessionId, action, decision: 'allowed_once' };
    }

    if (action === 'trust_destination') {
      if (session.matchedHandles.length > 0) {
        for (const handle of session.matchedHandles) {
          await this.allowlistStore.add({
            handle,
            targetApp: session.targetApp,
            ...(session.targetOrigin ? { targetOrigin: session.targetOrigin } : {}),
          });
        }
      } else {
        await this.allowlistStore.add({
          targetApp: session.targetApp,
          ...(session.targetOrigin ? { targetOrigin: session.targetOrigin } : {}),
        });
      }
      await callbacks?.onAllow?.();
      await this.recordAudit(session, 'allowlisted', 'trust_destination');
      this.destroySession(sessionId);
      return { ok: true, sessionId, action, decision: 'allowlisted' };
    }

    // action === 'cancel'
    await callbacks?.onCancel?.();
    this.destroySession(sessionId);
    return { ok: true, sessionId, action, decision: 'cancelled' };
  }

  clear(): void {
    const hadAny = this.sessions.size > 0 || this.activeSessionId !== null;
    for (const session of this.sessions.values()) {
      session.redactedReplacement = undefined;
      session.handleSwapReplacement = undefined;
      session.callbacks = null;
    }
    this.sessions.clear();
    this.activeSessionId = null;
    if (hadAny) {
      this.onChanged?.(null);
    }
  }

  private destroySession(sessionId: string): void {
    const session = this.sessions.get(sessionId);
    if (session) {
      session.redactedReplacement = undefined;
      session.handleSwapReplacement = undefined;
      session.callbacks = null;
      this.sessions.delete(sessionId);
    }

    if (this.activeSessionId === sessionId) {
      const remaining = Array.from(this.sessions.keys());
      this.activeSessionId = remaining.length > 0 ? remaining[remaining.length - 1] : null;
    }

    this.onChanged?.(this.getActiveIntercept());
  }

  private async recordAudit(
    session: InternalInterceptSession,
    decision: 'redacted' | 'swapped' | 'allowed_once' | 'allowlisted',
    action: FirewallInterceptAction
  ): Promise<void> {
    if (!this.auditLog) return;
    await this.auditLog.append({
      eventType: 'firewall_intercept',
      caller: {
        id: 'privacy-firewall',
        verified: true,
      },
      targetHandle: buildAuditTargetHandle(session),
      decision,
      touchVerified: false,
      metadata: {
        action,
        targetApp: session.targetApp,
        ...(session.targetOrigin ? { targetOrigin: session.targetOrigin } : {}),
        ...(session.detectedTypes.length > 0
          ? { detectedTypes: session.detectedTypes.join(',') }
          : {}),
        ...(session.matchedHandles.length > 0
          ? { matchedHandles: session.matchedHandles.join(',') }
          : {}),
        matchedHandleCount: session.matchedHandles.length,
      },
    });
  }
}
