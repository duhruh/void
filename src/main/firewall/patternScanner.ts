import type { AiOrchestrator } from '../core/ai/orchestrator';
import type { PatternScanFinding } from './types';

interface DeterministicRule {
  type: string;
  regex: RegExp;
  confidence: number;
  validator?: (match: string) => boolean;
}

/**
 * Standard Luhn checksum validation for credit/payment card numbers.
 */
export function isValidLuhn(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;
  // Reject all-identical digit runs
  if (/^(\d)\1+$/.test(digitsOnly)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i--) {
    let digit = digitsOnly.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

const DETERMINISTIC_RULES: readonly DeterministicRule[] = [
  {
    type: 'pem_private_key',
    regex:
      /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----[\s\S]*?-----END\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----/gi,
    confidence: 1.0,
  },
  {
    type: 'pem_private_key',
    regex: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----/gi,
    confidence: 0.98,
  },
  {
    type: 'age_secret_key',
    regex: /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/gi,
    confidence: 1.0,
  },
  {
    type: 'totp_seed_uri',
    regex: /\botpauth:\/\/(?:totp|hotp)\/[^\s"'<>]+/gi,
    confidence: 0.98,
  },
  {
    type: 'openai_api_key',
    regex: /\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    confidence: 0.96,
  },
  {
    type: 'anthropic_api_key',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    confidence: 0.98,
  },
  {
    type: 'github_token',
    regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/g,
    confidence: 0.98,
  },
  {
    type: 'github_pat',
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
    confidence: 0.98,
  },
  {
    type: 'gitlab_token',
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
    confidence: 0.97,
  },
  {
    type: 'aws_access_key',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    confidence: 0.97,
  },
  {
    type: 'stripe_secret_key',
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
    confidence: 0.98,
  },
  {
    type: 'slack_token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    confidence: 0.96,
  },
  {
    type: 'google_api_key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    confidence: 0.95,
  },
  {
    type: 'jwt_token',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    confidence: 0.9,
  },
  {
    type: 'us_ssn',
    regex: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    confidence: 0.88,
  },
  {
    type: 'credit_card',
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    confidence: 0.92,
    validator: (match: string) => isValidLuhn(match.replace(/[ -]/g, '')),
  },
];

export interface SecretPatternScannerOptions {
  /** Optional Tier-1 local AI orchestrator for EmbeddedMicroProvider classify_secret enrichment. */
  aiOrchestrator?: Pick<AiOrchestrator, 'completeStructured' | 'getStatusSnapshot'>;
}

interface MicroClassifyResponse {
  detectedTypes?: string[];
  isSecret?: boolean;
  confidence?: number;
}

/**
 * Two-layer scanner for unstored secrets and PII:
 * 1. Deterministic high-precision regex + Luhn validators.
 * 2. Optional Tier-1 local-only EmbeddedMicroProvider `classify_secret` check (allowCloud=false).
 *
 * Returns span offsets and type labels only — NEVER raw matched plaintext.
 */
export class SecretPatternScanner {
  private readonly aiOrchestrator?: Pick<
    AiOrchestrator,
    'completeStructured' | 'getStatusSnapshot'
  >;

  constructor(options: SecretPatternScannerOptions = {}) {
    this.aiOrchestrator = options.aiOrchestrator;
  }

  async isMicroAiAvailable(): Promise<boolean> {
    if (!this.aiOrchestrator) return false;
    try {
      const snapshot = await this.aiOrchestrator.getStatusSnapshot();
      return (
        snapshot.enabled &&
        snapshot.providers.some(
          (p) =>
            p.locality === 'on-device' &&
            p.available &&
            p.capabilities.includes('classify_secret')
        )
      );
    } catch {
      return false;
    }
  }

  scanDeterministic(payload: string): PatternScanFinding[] {
    if (!payload) return [];
    const rawFindings: PatternScanFinding[] = [];

    for (const rule of DETERMINISTIC_RULES) {
      rule.regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = rule.regex.exec(payload)) !== null) {
        const matched = m[0];
        if (!matched) {
          rule.regex.lastIndex++;
          continue;
        }
        if (rule.validator && !rule.validator(matched)) {
          continue;
        }
        rawFindings.push({
          type: rule.type,
          spanStart: m.index,
          spanEnd: m.index + matched.length,
          confidence: rule.confidence,
          source: 'deterministic',
        });
      }
    }

    // Drop duplicate/contained findings for the same type (e.g., PEM header inside full PEM block)
    const sorted = rawFindings.sort(
      (a, b) => a.spanStart - b.spanStart || b.spanEnd - b.spanStart - (a.spanEnd - a.spanStart)
    );
    const deduped: PatternScanFinding[] = [];
    for (const f of sorted) {
      const contained = deduped.some(
        (existing) =>
          existing.type === f.type &&
          existing.spanStart <= f.spanStart &&
          existing.spanEnd >= f.spanEnd
      );
      if (!contained) {
        deduped.push(f);
      }
    }
    return deduped;
  }

  async scan(payload: string): Promise<PatternScanFinding[]> {
    if (!payload) return [];
    const findings = this.scanDeterministic(payload);

    // Only consult local Tier-1 Micro-AI when deterministic scan found nothing
    if (findings.length === 0 && this.aiOrchestrator) {
      try {
        const available = await this.isMicroAiAvailable();
        if (available) {
          const result = await this.aiOrchestrator.completeStructured<MicroClassifyResponse>(
            'Classify whether the text contains an unstored secret, API key, token, or PII.',
            payload,
            'classify-secret-v1',
            { tier: 1, capability: 'classify_secret', allowCloud: false }
          );
          if (result && result.isSecret && Array.isArray(result.detectedTypes)) {
            const conf =
              typeof result.confidence === 'number'
                ? Math.max(0, Math.min(1, result.confidence))
                : 0.7;
            for (const type of result.detectedTypes) {
              if (typeof type === 'string' && /^[a-z0-9_]+$/i.test(type)) {
                findings.push({
                  type,
                  spanStart: 0,
                  spanEnd: payload.length,
                  confidence: conf,
                  source: 'micro-ai',
                });
              }
            }
          }
        }
      } catch {
        // Fail gracefully to deterministic-only scan if local Micro-AI is unavailable/errors
      }
    }

    return findings;
  }
}
