import type { AiOrchestrator } from '../core/ai/orchestrator';
import { SecretFingerprintIndex } from './fingerprintIndex';
import { SecretPatternScanner } from './patternScanner';
import type {
  FirewallStatusSnapshot,
  FingerprintMatch,
  IndexedVaultSecret,
  PasteGuardDecision,
  PasteGuardEvaluation,
  PasteTargetContext,
  PatternScanFinding,
} from './types';

interface ReplacementSpan {
  start: number;
  end: number;
  handle?: string;
}

function mergeSpans(
  fpMatches: readonly FingerprintMatch[],
  patternFindings: readonly PatternScanFinding[]
): ReplacementSpan[] {
  const candidates: ReplacementSpan[] = [
    ...fpMatches.map((m) => ({ start: m.spanStart, end: m.spanEnd, handle: m.handle })),
    ...patternFindings.map((f) => ({ start: f.spanStart, end: f.spanEnd })),
  ].sort((a, b) => a.start - b.start || b.end - a.end);

  const merged: ReplacementSpan[] = [];
  for (const span of candidates) {
    const prev = merged[merged.length - 1];
    if (prev && span.start < prev.end) {
      if (span.end > prev.end) prev.end = span.end;
      if (!prev.handle && span.handle) prev.handle = span.handle;
    } else {
      merged.push({ ...span });
    }
  }
  return merged;
}

function applyReplacements(
  payload: string,
  spans: readonly ReplacementSpan[],
  mode: 'redact' | 'swap-handle'
): string {
  if (spans.length === 0) return payload;
  let out = '';
  let cursor = 0;
  let redactIndex = 1;

  for (const span of spans) {
    if (span.start < cursor) continue;
    out += payload.slice(cursor, span.start);
    if (mode === 'swap-handle' && span.handle) {
      out += span.handle;
    } else {
      out += `{{VOID_REDACTED_${redactIndex}}}`;
      redactIndex++;
    }
    cursor = span.end;
  }
  out += payload.slice(cursor);
  return out;
}

export interface PasteGuardOptions {
  fingerprintIndex?: SecretFingerprintIndex;
  patternScanner?: SecretPatternScanner;
  aiOrchestrator?: Pick<AiOrchestrator, 'completeStructured' | 'getStatusSnapshot'>;
  enabled?: boolean;
}

/**
 * Outbound Privacy Firewall engine (RFC 0002 §4.2, #85).
 *
 * Evaluates clipboard/outbound payloads in two fast local stages:
 * 1. In-RAM keyed HMAC/Bloom fingerprint index of unlocked vault secrets (opaque void:// handles).
 * 2. Deterministic secret/PII pattern scanner + optional Tier-1 local Micro-AI classifier.
 *
 * Zero plaintext is ever persisted, logged, or returned inside PasteGuardDecision.
 */
export class PasteGuard {
  readonly fingerprintIndex: SecretFingerprintIndex;
  readonly patternScanner: SecretPatternScanner;
  private enabled: boolean;

  constructor(options: PasteGuardOptions = {}) {
    this.fingerprintIndex = options.fingerprintIndex ?? new SecretFingerprintIndex();
    this.patternScanner =
      options.patternScanner ??
      new SecretPatternScanner({ aiOrchestrator: options.aiOrchestrator });
    this.enabled = options.enabled ?? true;
  }

  setEnabled(enabled: boolean): void {
    this.enabled = Boolean(enabled);
  }

  rebuildVaultIndex(secrets: readonly IndexedVaultSecret[]): void {
    this.fingerprintIndex.rebuild(secrets);
  }

  async evaluateClipboardPayload(
    payload: string,
    target: PasteTargetContext
  ): Promise<PasteGuardEvaluation> {
    const safeTargetApp = target?.targetApp || 'unknown';
    const safeOrigin = target?.targetOrigin;

    const allowDecision = (reason: string): PasteGuardEvaluation => ({
      decision: {
        action: 'allow',
        matchedHandles: [],
        detectedTypes: [],
        targetApp: safeTargetApp,
        ...(safeOrigin ? { targetOrigin: safeOrigin } : {}),
        reason,
      },
      fingerprintMatches: [],
      patternFindings: [],
    });

    if (!this.enabled) {
      return allowDecision('Privacy firewall is disabled.');
    }
    if (!payload) {
      return allowDecision('Empty payload.');
    }
    if (target?.isAllowlistedDestination) {
      return allowDecision('Destination is explicitly allowlisted.');
    }

    const allowlistedHandles = new Set(target?.allowlistedHandles ?? []);

    // Stage 1: in-RAM HMAC/Bloom check for unlocked vault secrets
    const rawFpMatches = this.fingerprintIndex.matchText(payload);
    const activeFpMatches = rawFpMatches.filter((m) => !allowlistedHandles.has(m.handle));

    // Stage 2: deterministic + optional Tier-1 Micro-AI scan for unstored secrets/PII
    const patternFindings = await this.patternScanner.scan(payload);

    if (activeFpMatches.length === 0 && patternFindings.length === 0) {
      return allowDecision('No secrets or PII detected.');
    }

    const matchedHandles = Array.from(new Set(activeFpMatches.map((m) => m.handle)));
    const detectedTypesSet = new Set<string>();
    if (activeFpMatches.length > 0) {
      detectedTypesSet.add('vault_secret');
    }
    for (const finding of patternFindings) {
      detectedTypesSet.add(finding.type);
    }
    const detectedTypes = Array.from(detectedTypesSet);

    const spans = mergeSpans(activeFpMatches, patternFindings);
    const redactedReplacement = applyReplacements(payload, spans, 'redact');
    const handleSwapReplacement =
      activeFpMatches.length > 0
        ? applyReplacements(payload, spans, 'swap-handle')
        : undefined;

    const destinationLabel = safeOrigin || safeTargetApp;
    const reasonParts: string[] = [];
    if (matchedHandles.length > 0) {
      reasonParts.push(
        `Matched ${matchedHandles.length} vault secret${matchedHandles.length === 1 ? '' : 's'}`
      );
    }
    if (patternFindings.length > 0) {
      const typesLabel = patternFindings
        .map((f) => f.type)
        .filter((t, i, arr) => arr.indexOf(t) === i)
        .join(', ');
      reasonParts.push(`Detected unstored sensitive pattern (${typesLabel})`);
    }
    const reason = `${reasonParts.join(' and ')} before pasting into ${destinationLabel}.`;

    const decision: PasteGuardDecision = {
      action: 'warn',
      matchedHandles,
      detectedTypes,
      targetApp: safeTargetApp,
      ...(safeOrigin ? { targetOrigin: safeOrigin } : {}),
      reason,
      suggestedReplacement: handleSwapReplacement ?? redactedReplacement,
    };

    return {
      decision,
      fingerprintMatches: activeFpMatches,
      patternFindings,
      redactedReplacement,
      ...(handleSwapReplacement ? { handleSwapReplacement } : {}),
    };
  }

  async getStatus(): Promise<FirewallStatusSnapshot> {
    const stats = this.fingerprintIndex.getStats();
    const microAiAvailable = await this.patternScanner.isMicroAiAvailable();
    return {
      enabled: this.enabled,
      indexedSecretCount: stats.indexedSecretCount,
      indexedVariantCount: stats.indexedVariantCount,
      hmacKeyActive: stats.hmacKeyActive,
      microAiAvailable,
    };
  }

  purge(): void {
    this.fingerprintIndex.purge();
  }
}
