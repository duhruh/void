import { SecretScrubber } from '../../broker/scrubber';
import type { AiScrubResult } from './types';

export const AI_REDACTED_PLACEHOLDER = '[REDACTED:VOID_AI]';

interface PatternRule {
  category: string;
  regex: RegExp;
}

const TIER_0_MARKER_RULES: ReadonlyArray<{ category: string; regex: RegExp }> = [
  { category: 'age_secret_key', regex: /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/i },
  {
    category: 'pem_private_key',
    regex: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----/i,
  },
  { category: 'totp_seed_uri', regex: /\botpauth:\/\/(?:totp|hotp)\/[^\s"'<>]+/i },
  { category: 'aes_key_hex', regex: /\baesKeyHex\b\s*[:=]\s*["']?[0-9a-fA-F]{32,}["']?/i },
];

const CLOUD_SCRUB_PATTERNS: readonly PatternRule[] = [
  {
    category: 'pem_private_key',
    regex:
      /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----[\s\S]*?-----END\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----/gi,
  },
  {
    category: 'pem_private_key',
    regex: /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----/gi,
  },
  {
    category: 'age_secret_key',
    regex: /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/gi,
  },
  {
    category: 'totp_seed_uri',
    regex: /\botpauth:\/\/(?:totp|hotp)\/[^\s"'<>]+/gi,
  },
  {
    category: 'aws_access_key',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    category: 'github_token',
    regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/g,
  },
  {
    category: 'github_pat',
    regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    category: 'gitlab_token',
    regex: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    category: 'openai_anthropic_key',
    regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    category: 'stripe_key',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    category: 'slack_token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    category: 'google_api_key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    category: 'jwt_token',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
];

const HIGH_ENTROPY_MIN_LENGTH = 28;
const HIGH_ENTROPY_THRESHOLD = 4.2;

function shannonEntropy(token: string): number {
  const counts = new Map<string, number>();
  for (const ch of token) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = token.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function hasMixedClasses(token: string): boolean {
  let classes = 0;
  if (/[a-z]/.test(token)) classes++;
  if (/[A-Z]/.test(token)) classes++;
  if (/[0-9]/.test(token)) classes++;
  if (/[+/=_-]/.test(token)) classes++;
  return classes >= 3;
}

function shouldSkipHighEntropyToken(
  fullText: string,
  startIndex: number,
  token: string
): boolean {
  // Never corrupt already-emitted placeholders
  if (token.startsWith('REDACTED:')) return true;
  // Skip file paths and slash-delimited vault entry paths
  if (token.includes('/')) return true;
  // Skip hostnames / dotted identifiers (e.g. api.staging.example.com)
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(token)) return true;
  // Skip kebab-case identifiers / UUIDs
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(token)) {
    return true;
  }
  // Skip segments inside an ordinary https:// URL path/host
  const prefix = fullText.slice(Math.max(0, startIndex - 12), startIndex);
  if (/https?:\/\/\S*$/i.test(prefix)) return true;

  // Require at least 3 character classes (lower, upper, digit, symbol)
  return !hasMixedClasses(token);
}

/**
 * Detects explicit Tier-0 cryptographic material markers (private keys, age secret keys,
 * TOTP seed URIs, raw aesKeyHex assignments). Used to hard-block Tier-0 leaks before cloud egress.
 */
export function detectTier0Markers(text: string): string[] {
  if (!text) return [];
  const found: string[] = [];
  for (const rule of TIER_0_MARKER_RULES) {
    if (rule.regex.test(text)) {
      found.push(rule.category);
    }
  }
  return found;
}

/**
 * Deterministically scrubs known vault secrets (raw, URL-encoded, base64, base64url),
 * explicit credential/key patterns, and high-entropy opaque tokens before any Tier-2 cloud request.
 */
export function scrubForCloud(
  text: string,
  knownSecrets: readonly string[] = []
): AiScrubResult {
  if (!text) {
    return { text: '', replacements: 0, redactedCategories: [] };
  }

  let current = text;
  let replacements = 0;
  const categories = new Set<string>();

  // 1. Exact & encoded vault secret scrubbing via RFC 0001's SecretScrubber
  if (knownSecrets.length > 0) {
    const vaultScrubber = new SecretScrubber(knownSecrets, {
      placeholder: AI_REDACTED_PLACEHOLDER,
    });
    const scrubbed = vaultScrubber.scrubString(current);
    if (scrubbed.replacements > 0) {
      current = scrubbed.text;
      replacements += scrubbed.replacements;
      categories.add('vault_secret');
    }
  }

  // 2. Deterministic credential & Tier-0 pattern scrubbing
  for (const rule of CLOUD_SCRUB_PATTERNS) {
    rule.regex.lastIndex = 0;
    let ruleHits = 0;
    current = current.replace(rule.regex, () => {
      ruleHits++;
      return AI_REDACTED_PLACEHOLDER;
    });
    if (ruleHits > 0) {
      replacements += ruleHits;
      categories.add(rule.category);
    }
  }

  // 3. High-entropy opaque token scrubbing (skipping URLs, paths, UUIDs, hostnames)
  const tokenRegex = new RegExp(`[A-Za-z0-9+/_=-]{${HIGH_ENTROPY_MIN_LENGTH},}`, 'g');
  let entropyHits = 0;
  const sourceSnapshot = current;
  current = sourceSnapshot.replace(tokenRegex, (match, offset: number) => {
    if (shouldSkipHighEntropyToken(sourceSnapshot, offset, match)) {
      return match;
    }
    if (shannonEntropy(match) >= HIGH_ENTROPY_THRESHOLD) {
      entropyHits++;
      return AI_REDACTED_PLACEHOLDER;
    }
    return match;
  });
  if (entropyHits > 0) {
    replacements += entropyHits;
    categories.add('high_entropy_token');
  }

  return {
    text: current,
    replacements,
    redactedCategories: Array.from(categories),
  };
}
