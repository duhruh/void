import type { PasteGuardDecision } from '../core/ai/types';

export type { PasteGuardDecision };

export type SecretVariantKind = 'raw' | 'url_encoded' | 'base64' | 'base64url';

export interface IndexedVaultSecret {
  /** Opaque void:// handle (e.g., void://work/openai-api-key). */
  handle: string;
  /** Raw secret value used strictly to compute ephemeral keyed HMACs in RAM (never retained). */
  value: string;
  /** Optional allowlisted hosts/origins associated with this secret. */
  allowedHosts?: string[];
}

export interface FingerprintMatch {
  handle: string;
  variant: SecretVariantKind;
  spanStart: number;
  spanEnd: number;
  matchedLength: number;
}

export interface PatternScanFinding {
  type: string;
  spanStart: number;
  spanEnd: number;
  confidence: number;
  source: 'deterministic' | 'micro-ai';
}

export interface PasteTargetContext {
  targetApp: string;
  targetOrigin?: string;
  /** Opaque handles explicitly allowlisted for this destination. */
  allowlistedHandles?: readonly string[];
  /** True when the destination app/origin is explicitly trusted/allowlisted. */
  isAllowlistedDestination?: boolean;
}

export interface PasteGuardEvaluation {
  decision: PasteGuardDecision;
  fingerprintMatches: FingerprintMatch[];
  patternFindings: PatternScanFinding[];
  /** Replacement where matched spans are replaced with {{VOID_REDACTED_N}}. */
  redactedReplacement?: string;
  /** Replacement where known vault secrets are swapped with their opaque void:// handles. */
  handleSwapReplacement?: string;
}

export interface FingerprintIndexStats {
  indexedSecretCount: number;
  indexedVariantCount: number;
  hmacKeyActive: boolean;
}

export interface FirewallStatusSnapshot {
  enabled: boolean;
  indexedSecretCount: number;
  indexedVariantCount: number;
  hmacKeyActive: boolean;
  microAiAvailable: boolean;
}
