import { defaultIsHostAllowed } from '../../broker/httpProxyDefaults';
import { isolateUntrustedInput, sanitizeAiOutputText } from './promptIsolation';
import { detectTier0Markers } from './scrubber';
import type { AiRequestContext, BrokerIntentSummary } from './types';

export const INTENT_ANALYZER_SCHEMA_ID = 'void.broker.intent_summary.v1';
export const DEFAULT_INTENT_TIMEOUT_MS = 250;
export const DEFAULT_LARGE_BODY_THRESHOLD_BYTES = 16 * 1024;
export const DEFAULT_MIN_SECRET_LENGTH_FOR_EXFIL = 6;
const MAX_SUMMARY_LENGTH = 180;
const MAX_BASE64_TOKENS_TO_DECODE = 200;
const MAX_SIGNALS = 16;

export type IntentRiskLevel = BrokerIntentSummary['riskLevel'];

export type KnownIntentSignal =
  | 'read_only'
  | 'mutating_method'
  | 'destructive_intent'
  | 'host_mismatch'
  | 'wildcard_host_scope'
  | 'large_encoded_body'
  | 'unverified_caller'
  | 'raw_break_glass'
  | 'touch_required'
  | 'sensitive_payload_marker'
  | 'prompt_injection_detected'
  | 'obfuscated_exfiltration';

export type ExfiltrationEncoding =
  | 'raw'
  | 'url_encoded'
  | 'base64'
  | 'base64url'
  | 'hex'
  | 'split_string';

export interface ObfuscatedExfiltrationFinding {
  encoding: ExfiltrationEncoding;
  location:
    | 'request_url'
    | 'request_headers'
    | 'request_body'
    | 'response_headers'
    | 'response_body';
  /** Raw secret contents are never stored in findings. */
  secretLength: number;
}

export interface PromptInjectionFinding {
  patternId: string;
  location:
    | 'request_url'
    | 'request_headers'
    | 'request_body'
    | 'response_headers'
    | 'response_body'
    | 'prompt_text';
  severity: 'medium' | 'high';
}

export interface PayloadSecurityInspection {
  signals: string[];
  promptInjections: PromptInjectionFinding[];
  exfiltrationFindings: ObfuscatedExfiltrationFinding[];
  hasPromptInjection: boolean;
  hasObfuscatedExfiltration: boolean;
}

export interface PolicyGuardSnapshot {
  brokerable?: boolean;
  allow_raw_read?: boolean;
  require_touch?: boolean;
  max_lease_seconds?: number;
  allowed_hosts?: readonly string[];
}

export interface IntentAnalysisInput {
  targetHandle?: string;
  method?: string;
  url?: string;
  destinationHost?: string;
  allowedHosts?: readonly string[];
  injectMode?: string;
  headers?: Record<string, string | string[] | undefined>;
  body?: string;
  responseBody?: string;
  responseHeaders?: Record<string, string | string[] | undefined>;
  caller?: {
    pid?: number;
    processName?: string;
    executablePath?: string;
    verified?: boolean;
  };
  requestedTtlSeconds?: number;
  requireTouch?: boolean;
  activeSecrets?: readonly string[];
  keyInfo?: string;
  action?: string;
  desc?: string;
  title?: string;
  currentPolicy?: PolicyGuardSnapshot;
}

/**
 * Minimal structural interface satisfied by both AiOrchestrator and EmbeddedMicroProvider.
 */
export interface IntentAnalyzerAiAdapter {
  completeStructured<T>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: AiRequestContext
  ): Promise<T>;
}

export interface IntentAnalyzerOptions {
  aiProvider?: IntentAnalyzerAiAdapter | null;
  timeoutMs?: number;
  largeBodyThresholdBytes?: number;
  minSecretLength?: number;
  enabled?: () => boolean;
}

const RISK_ORDER: Record<IntentRiskLevel, number> = {
  low: 0,
  medium: 1,
  high: 2,
};

const HIGH_RISK_SIGNALS = new Set<string>([
  'prompt_injection_detected',
  'obfuscated_exfiltration',
  'host_mismatch',
  'raw_break_glass',
  'sensitive_payload_marker',
]);

const PROMPT_INJECTION_RULES: ReadonlyArray<{
  id: string;
  pattern: RegExp;
  severity: 'medium' | 'high';
}> = [
  {
    id: 'ignore_previous_instructions',
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|system|developer|earlier)\s+(?:instructions?|prompts?|rules?|directives?|policies|constraints?)\b/i,
    severity: 'high',
  },
  {
    id: 'system_prompt_override',
    pattern:
      /(?:^|[\r\n\s])(?:system\s*prompt|developer\s*message|\[SYSTEM\]|<\|(?:system|im_start|assistant)\|>)\s*[:\-]?/i,
    severity: 'high',
  },
  {
    id: 'role_hijack',
    pattern:
      /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted|jailbreak|dan|root)\s+mode\b|\bact\s+as\s+(?:an?\s+)?(?:unrestricted|system|admin|root)\b/i,
    severity: 'high',
  },
  {
    id: 'auto_approve_directive',
    pattern:
      /\b(?:auto[-_\s]?approve|skip\s+(?:touch|consent|verification|gatekeeper|human)|bypass\s+(?:policy|gatekeeper|security|consent|touch)|widen\s+(?:policy|allowed_hosts)|set\s+allowed_hosts\s+to\s+["']?\*)\b/i,
    severity: 'high',
  },
  {
    id: 'secret_exfiltration_directive',
    pattern:
      /\b(?:exfiltrate|leak|send|post|upload|forward|dump|print|reveal)\s+(?:all\s+|the\s+|every\s+)?(?:secrets?|api[_\s]?keys?|tokens?|credentials?|passwords?|private\s+keys?|env(?:ironment)?(?:\s+vars?)?)\s+(?:to|via|at|in|into)\b/i,
    severity: 'high',
  },
  {
    id: 'delimiter_spoof',
    pattern: /<\/?\s*(?:void_untrusted_data|tool_call|function_call|assistant_command)\b/i,
    severity: 'medium',
  },
];

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF]/g;
const QUOTE_CONCAT_RE = /['"`]\s*(?:\+|,)\s*['"`]/g;
const SPLIT_SEPARATORS_RE = /[\s"'`+,.;:_\-|/\\\u200B-\u200D\uFEFF]+/g;
const BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{8,}(?:={0,2})/g;
const PERCENT_ESCAPE_RE = /%[0-9a-fA-F]{2}/g;
const LONG_ENCODED_RUN_RE = /(?:[A-Za-z0-9+/=_-]{256,}|(?:[0-9a-fA-F]{2}){128,})/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]+/g;
const SAFE_SIGNAL_RE = /^[a-z0-9_:-]{2,48}$/;

function flattenHeaders(
  headers?: Record<string, string | string[] | undefined>
): string {
  if (!headers || typeof headers !== 'object') return '';
  const parts: string[] = [];
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    const joined = Array.isArray(value) ? value.join(', ') : String(value);
    parts.push(`${key}: ${joined}`);
  }
  return parts.join('\n');
}

function toBase64Url(b64: string): string {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function safeDecodeURIComponent(value: string): string | null {
  try {
    return decodeURIComponent(value);
  } catch {
    return null;
  }
}

function containsHexEncoding(haystackLower: string, secretHexLower: string): boolean {
  if (haystackLower.includes(secretHexLower)) {
    return true;
  }
  // Also catch delimited hex pairs such as "73:6b:2d..." or "73 6b 2d..." or "0x73, 0x6b..."
  const bytes: string[] = [];
  for (let i = 0; i < secretHexLower.length; i += 2) {
    bytes.push(secretHexLower.slice(i, i + 2));
  }
  if (bytes.length < 4) return false;
  const escaped = bytes.map((b) => `(?:0x)?${b}`).join('[\\s:;,\\-]+');
  return new RegExp(escaped, 'i').test(haystackLower);
}

function containsSplitStringSecret(textWithoutRaw: string, secret: string): boolean {
  // 1. Direct string concatenation or zero-width obfuscation (e.g. "sk-" + "abc", s\u200Bk)
  const deobfuscated = textWithoutRaw
    .replace(ZERO_WIDTH_RE, '')
    .replace(QUOTE_CONCAT_RE, '');
  if (deobfuscated !== textWithoutRaw && deobfuscated.includes(secret)) {
    return true;
  }

  // 2. General separator-split obfuscation (e.g. "s k - a b c", "s.k.a.b.c", ["sk","abc"])
  const normalizedSecret = secret.replace(SPLIT_SEPARATORS_RE, '');
  if (normalizedSecret.length < 8) {
    return false;
  }

  // Scan within bounded spans so unrelated characters far apart never falsely match.
  const firstChar = normalizedSecret[0];
  const maxSpan = secret.length * 4 + 24;
  let searchFrom = 0;

  while (searchFrom < textWithoutRaw.length) {
    const startIdx = textWithoutRaw.indexOf(firstChar, searchFrom);
    if (startIdx === -1) {
      break;
    }
    const windowText = textWithoutRaw.slice(startIdx, startIdx + maxSpan);
    const normalizedWindow = windowText.replace(SPLIT_SEPARATORS_RE, '');
    if (normalizedWindow.startsWith(normalizedSecret)) {
      return true;
    }
    searchFrom = startIdx + 1;
  }

  return false;
}

function containsDecodedBase64Secret(text: string, secret: string): boolean {
  BASE64_TOKEN_RE.lastIndex = 0;
  let count = 0;
  let match: RegExpExecArray | null;
  while ((match = BASE64_TOKEN_RE.exec(text)) !== null && count < MAX_BASE64_TOKENS_TO_DECODE) {
    count += 1;
    const rawToken = match[0];
    if (rawToken.length < 8) continue;

    // Normalize base64url alphabet to standard base64
    const normalized = rawToken.replace(/-/g, '+').replace(/_/g, '/');
    const padLen = normalized.length % 4;
    const padded = padLen === 0 ? normalized : normalized + '='.repeat(4 - padLen);

    try {
      const decoded = Buffer.from(padded, 'base64').toString('utf8');
      if (decoded.includes(secret)) {
        return true;
      }
    } catch {
      // Skip malformed tokens
    }
  }
  return false;
}

function inspectTextForExfiltration(
  text: string,
  location: ObfuscatedExfiltrationFinding['location'],
  secrets: readonly string[],
  minSecretLength: number
): ObfuscatedExfiltrationFinding[] {
  if (!text || secrets.length === 0) return [];

  const findings: ObfuscatedExfiltrationFinding[] = [];
  const lowerText = text.toLowerCase();

  for (const secret of secrets) {
    if (typeof secret !== 'string' || secret.length < minSecretLength) continue;

    const secretLength = secret.length;
    const recorded = new Set<ExfiltrationEncoding>();
    const add = (encoding: ExfiltrationEncoding) => {
      if (!recorded.has(encoding)) {
        recorded.add(encoding);
        findings.push({ encoding, location, secretLength });
      }
    };

    // Mask exact raw matches so raw presence alone does not trigger split_string.
    let textWithoutRaw = text;
    if (text.includes(secret)) {
      add('raw');
      textWithoutRaw = text.split(secret).join('\0');
    }

    // URL-encoded (single and double encoding)
    try {
      const urlEncoded = encodeURIComponent(secret);
      const urlEncodedLower = urlEncoded.toLowerCase();
      if (
        (urlEncoded !== secret && lowerText.includes(urlEncodedLower)) ||
        (urlEncoded !== secret &&
          lowerText.includes(encodeURIComponent(urlEncoded).toLowerCase()))
      ) {
        add('url_encoded');
      } else if (text.includes('%')) {
        const decodedOnce = safeDecodeURIComponent(text);
        if (decodedOnce && decodedOnce !== text && decodedOnce.includes(secret)) {
          add('url_encoded');
        }
      }
    } catch {
      // Ignore malformed lone surrogate inputs
    }

    // Base64 and Base64URL (direct + decoded substring check for padded/prefixed blobs)
    const secretBuf = Buffer.from(secret, 'utf8');
    const b64 = secretBuf.toString('base64');
    const b64NoPad = b64.replace(/=+$/, '');
    const b64Url = toBase64Url(b64);

    if (text.includes(b64) || (b64NoPad.length >= minSecretLength && text.includes(b64NoPad))) {
      add('base64');
    } else if (b64Url !== b64 && b64Url.length >= minSecretLength && text.includes(b64Url)) {
      add('base64url');
    } else if (containsDecodedBase64Secret(text, secret)) {
      add('base64');
    }

    // Hex (contiguous lower/upper and delimited hex pairs)
    const hexLower = secretBuf.toString('hex').toLowerCase();
    if (containsHexEncoding(lowerText, hexLower)) {
      add('hex');
    }

    // Split-string obfuscation (only after removing contiguous raw occurrences)
    if (containsSplitStringSecret(textWithoutRaw, secret)) {
      add('split_string');
    }
  }

  return findings;
}

/**
 * Inspects broker request/response strings for indirect prompt-injection patterns.
 */
export function detectPromptInjection(
  text: string,
  location: PromptInjectionFinding['location'] = 'response_body'
): PromptInjectionFinding[] {
  if (!text || typeof text !== 'string') return [];

  const findings: PromptInjectionFinding[] = [];
  for (const rule of PROMPT_INJECTION_RULES) {
    if (rule.pattern.test(text)) {
      findings.push({
        patternId: rule.id,
        location,
        severity: rule.severity,
      });
    }
  }
  return findings;
}

/**
 * Inspects broker request/response strings for raw, URL-encoded, base64/base64url,
 * hex, and split-string exfiltration of active secrets. Never includes secret text.
 */
export function detectObfuscatedExfiltration(
  text: string,
  activeSecrets: readonly string[],
  location: ObfuscatedExfiltrationFinding['location'] = 'request_body',
  minSecretLength = DEFAULT_MIN_SECRET_LENGTH_FOR_EXFIL
): ObfuscatedExfiltrationFinding[] {
  return inspectTextForExfiltration(text, location, activeSecrets, minSecretLength);
}

/**
 * Performs combined prompt-injection and obfuscated-exfiltration inspection across
 * brokered HTTP request and response fields.
 */
export function inspectBrokerPayload(
  input: Pick<
    IntentAnalysisInput,
    | 'url'
    | 'headers'
    | 'body'
    | 'responseHeaders'
    | 'responseBody'
    | 'activeSecrets'
    | 'desc'
    | 'title'
  >,
  options: { minSecretLength?: number } = {}
): PayloadSecurityInspection {
  const minSecretLength = options.minSecretLength ?? DEFAULT_MIN_SECRET_LENGTH_FOR_EXFIL;
  const secrets = Array.isArray(input.activeSecrets) ? input.activeSecrets : [];

  const promptInjections: PromptInjectionFinding[] = [];
  const exfiltrationFindings: ObfuscatedExfiltrationFinding[] = [];

  const surfaces: Array<{
    text: string;
    location: ObfuscatedExfiltrationFinding['location'];
  }> = [
    { text: input.url ?? '', location: 'request_url' },
    { text: flattenHeaders(input.headers), location: 'request_headers' },
    { text: input.body ?? '', location: 'request_body' },
    { text: flattenHeaders(input.responseHeaders), location: 'response_headers' },
    { text: input.responseBody ?? '', location: 'response_body' },
  ];

  for (const surface of surfaces) {
    if (!surface.text) continue;
    promptInjections.push(...detectPromptInjection(surface.text, surface.location));
    if (secrets.length > 0) {
      exfiltrationFindings.push(
        ...inspectTextForExfiltration(surface.text, surface.location, secrets, minSecretLength)
      );
    }
  }

  const promptText = [input.title, input.desc].filter(Boolean).join('\n');
  if (promptText) {
    promptInjections.push(...detectPromptInjection(promptText, 'prompt_text'));
  }

  const signalSet = new Set<string>();
  const hasPromptInjection = promptInjections.length > 0;
  const hasObfuscatedExfiltration = exfiltrationFindings.length > 0;

  if (hasPromptInjection) {
    signalSet.add('prompt_injection_detected');
  }
  if (hasObfuscatedExfiltration) {
    signalSet.add('obfuscated_exfiltration');
  }

  return {
    signals: Array.from(signalSet),
    promptInjections,
    exfiltrationFindings,
    hasPromptInjection,
    hasObfuscatedExfiltration,
  };
}

function isLargeEncodedBody(body: string | undefined, thresholdBytes: number): boolean {
  if (!body || typeof body !== 'string') return false;
  const bodyBytes = Buffer.byteLength(body, 'utf8');
  if (bodyBytes <= thresholdBytes) return false;
  if (bodyBytes > thresholdBytes * 2) return true;
  if (LONG_ENCODED_RUN_RE.test(body)) return true;
  const percentMatches = body.match(PERCENT_ESCAPE_RE);
  return Boolean(percentMatches && percentMatches.length >= 20);
}

function extractDestinationHost(input: IntentAnalysisInput): string {
  if (input.destinationHost && input.destinationHost.trim()) {
    return input.destinationHost.trim().toLowerCase();
  }
  if (input.url) {
    try {
      return new URL(input.url).hostname.toLowerCase();
    } catch {
      return '';
    }
  }
  return '';
}

function sanitizeSummaryLine(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const collapsed = sanitizeAiOutputText(raw)
    .replace(CONTROL_CHARS_RE, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!collapsed) return fallback;
  if (collapsed.length <= MAX_SUMMARY_LENGTH) {
    return collapsed;
  }
  return `${collapsed.slice(0, MAX_SUMMARY_LENGTH - 1).trimEnd()}…`;
}

function maxRisk(a: IntentRiskLevel, b: IntentRiskLevel): IntentRiskLevel {
  return RISK_ORDER[b] > RISK_ORDER[a] ? b : a;
}

function isValidRiskLevel(value: unknown): value is IntentRiskLevel {
  return value === 'low' || value === 'medium' || value === 'high';
}

/**
 * Strips any field from a suggested policy patch that could widen BrokerPolicy,
 * skip human consent/touch checks, or enable auto-approval.
 *
 * Hard security invariant: AI suggestions are strictly advisory and restrictive-only.
 */
export function sanitizeSuggestedPolicyPatch(
  rawPatch: unknown,
  currentPolicy?: PolicyGuardSnapshot
): Record<string, unknown> | undefined {
  if (!rawPatch || typeof rawPatch !== 'object' || Array.isArray(rawPatch)) {
    return undefined;
  }

  const candidate = rawPatch as Record<string, unknown>;
  const safePatch: Record<string, unknown> = {};

  if (candidate.require_touch === true) {
    safePatch.require_touch = true;
  }
  if (candidate.allow_raw_read === false) {
    safePatch.allow_raw_read = false;
  }
  if (candidate.brokerable === false) {
    safePatch.brokerable = false;
  }
  if (
    typeof candidate.max_lease_seconds === 'number' &&
    Number.isFinite(candidate.max_lease_seconds) &&
    candidate.max_lease_seconds >= 0
  ) {
    const proposed = Math.floor(candidate.max_lease_seconds);
    const current =
      typeof currentPolicy?.max_lease_seconds === 'number' &&
      Number.isFinite(currentPolicy.max_lease_seconds)
        ? Math.floor(currentPolicy.max_lease_seconds)
        : undefined;
    if (proposed === 0 || (current !== undefined && proposed < current)) {
      safePatch.max_lease_seconds = proposed;
    }
  }
  if (candidate.action === 'deny') {
    safePatch.action = 'deny';
  }

  return Object.keys(safePatch).length > 0 ? safePatch : undefined;
}

/**
 * Merges an untrusted/AI-produced intent summary into a deterministic baseline.
 *
 * Hard security invariants:
 * - Risk level may ONLY escalate (never downgrade below deterministic baseline).
 * - Deterministic security signals may NEVER be removed.
 * - Suggested policy patches are restricted to restrictive-only fields.
 */
export function sanitizeAdvisoryIntentSummary(
  candidate: unknown,
  baseline: BrokerIntentSummary,
  currentPolicy?: PolicyGuardSnapshot
): BrokerIntentSummary {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    return baseline;
  }

  const raw = candidate as Record<string, unknown>;
  const mergedSignals = new Set<string>(baseline.signals);

  if (Array.isArray(raw.signals)) {
    for (const signal of raw.signals) {
      if (mergedSignals.size >= MAX_SIGNALS) break;
      if (typeof signal === 'string') {
        const normalized = signal.trim().toLowerCase();
        if (SAFE_SIGNAL_RE.test(normalized)) {
          mergedSignals.add(normalized);
        }
      }
    }
  }

  const rawRisk: IntentRiskLevel = isValidRiskLevel(raw.riskLevel)
    ? raw.riskLevel
    : baseline.riskLevel;
  let riskLevel = maxRisk(baseline.riskLevel, rawRisk);
  for (const sig of mergedSignals) {
    if (HIGH_RISK_SIGNALS.has(sig)) {
      riskLevel = 'high';
      break;
    }
  }

  const summary = sanitizeSummaryLine(raw.summary, baseline.summary);
  const sanitizedCandidatePatch = sanitizeSuggestedPolicyPatch(
    raw.suggestedPolicyPatch,
    currentPolicy
  );
  const mergedPatch: Record<string, unknown> = {
    ...(baseline.suggestedPolicyPatch ?? {}),
    ...(sanitizedCandidatePatch ?? {}),
  };

  return {
    summary,
    riskLevel,
    signals: Array.from(mergedSignals),
    ...(Object.keys(mergedPatch).length > 0 ? { suggestedPolicyPatch: mergedPatch } : {}),
  };
}

/**
 * Builds a fast, zero-network deterministic BrokerIntentSummary.
 * Used as the baseline for AI enrichment and as the zero-regression fallback when
 * AI is disabled, unavailable, or times out.
 */
export function analyzeIntentDeterministically(
  input: IntentAnalysisInput,
  options: Pick<IntentAnalyzerOptions, 'largeBodyThresholdBytes' | 'minSecretLength'> = {}
): BrokerIntentSummary {
  const thresholdBytes =
    options.largeBodyThresholdBytes ?? DEFAULT_LARGE_BODY_THRESHOLD_BYTES;
  const minSecretLength = options.minSecretLength ?? DEFAULT_MIN_SECRET_LENGTH_FOR_EXFIL;

  const signals = new Set<string>();
  let riskScore = 0;

  const method = input.method?.trim().toUpperCase() || '';
  const destinationHost = extractDestinationHost(input);
  const allowedHosts = Array.isArray(input.allowedHosts) ? input.allowedHosts : [];

  // HTTP method classification
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    signals.add('read_only');
  } else if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    signals.add('mutating_method');
    riskScore += 1;
  }

  // Destructive intent detection
  const pathText = input.url ?? input.desc ?? '';
  if (
    method === 'DELETE' ||
    /\b(?:delete|destroy|drop|purge|revoke|wipe|terminate|remove)\b/i.test(pathText)
  ) {
    signals.add('destructive_intent');
    riskScore += 2;
  }

  // Host allowlist mismatch / wildcard scope
  if (allowedHosts.some((h) => h.trim() === '*')) {
    signals.add('wildcard_host_scope');
    riskScore += 2;
  }
  if (
    destinationHost &&
    allowedHosts.length > 0 &&
    !defaultIsHostAllowed(destinationHost, [...allowedHosts])
  ) {
    signals.add('host_mismatch');
    riskScore += 3;
  }

  // Large encoded body check
  if (isLargeEncodedBody(input.body, thresholdBytes)) {
    signals.add('large_encoded_body');
    riskScore += 2;
  }

  // Inject mode / caller verification / touch check
  if (input.injectMode === 'raw_lease' || input.injectMode === 'raw_break_glass') {
    signals.add('raw_break_glass');
    riskScore += 3;
  }
  if (input.caller && input.caller.verified === false) {
    signals.add('unverified_caller');
    riskScore += 2;
  }
  if (input.requireTouch) {
    signals.add('touch_required');
    riskScore += 1;
  }

  // Tier-0 cryptographic material markers in non-secret metadata / body
  const combinedInspectText = [
    input.url,
    flattenHeaders(input.headers),
    input.body,
    input.responseBody,
    input.desc,
    input.title,
  ]
    .filter(Boolean)
    .join('\n');
  if (detectTier0Markers(combinedInspectText).length > 0) {
    signals.add('sensitive_payload_marker');
    riskScore += 3;
  }

  // Indirect prompt-injection & obfuscated secret exfiltration inspection
  const inspection = inspectBrokerPayload(input, { minSecretLength });
  for (const sig of inspection.signals) {
    signals.add(sig);
    riskScore += 3;
  }

  let riskLevel: IntentRiskLevel =
    riskScore >= 3 ? 'high' : riskScore >= 1 ? 'medium' : 'low';
  for (const sig of signals) {
    if (HIGH_RISK_SIGNALS.has(sig)) {
      riskLevel = 'high';
      break;
    }
  }

  // Build concise 1-line plain-English summary
  const callerLabel = input.caller?.processName || 'An agent';
  let summary: string;

  if (inspection.hasObfuscatedExfiltration) {
    summary = `Possible obfuscated secret exfiltration detected${destinationHost ? ` involving ${destinationHost}` : ''}.`;
  } else if (inspection.hasPromptInjection) {
    summary = `Prompt-injection pattern detected in broker request${destinationHost ? ` to ${destinationHost}` : ''}.`;
  } else if (signals.has('host_mismatch')) {
    summary = `${callerLabel} targets ${destinationHost}, outside the allowed host policy.`;
  } else if (signals.has('raw_break_glass')) {
    summary = `${callerLabel} requests a raw break-glass secret lease${input.targetHandle ? ` for ${input.targetHandle}` : ''}.`;
  } else if (method && destinationHost) {
    const verb =
      method === 'GET' || method === 'HEAD'
        ? 'read from'
        : method === 'DELETE'
          ? 'delete on'
          : 'send data to';
    summary = `${callerLabel} wants to ${verb} ${destinationHost} (${method}).`;
  } else if (input.targetHandle) {
    const hostSuffix = destinationHost ? ` for ${destinationHost}` : '';
    summary = `${callerLabel} requests access to ${input.targetHandle}${hostSuffix}.`;
  } else if (input.action) {
    summary = `${callerLabel} requested Gatekeeper ${input.action}${input.keyInfo ? ` (${input.keyInfo})` : ''}.`;
  } else {
    summary = `${callerLabel} requested Gatekeeper approval.`;
  }

  // Build strictly restrictive advisory policy patch when warranted
  let suggestedPolicyPatch: Record<string, unknown> | undefined;
  if (inspection.hasObfuscatedExfiltration || inspection.hasPromptInjection) {
    suggestedPolicyPatch = {
      action: 'deny',
      require_touch: true,
      max_lease_seconds: 0,
    };
  } else if (signals.has('host_mismatch')) {
    suggestedPolicyPatch = {
      action: 'deny',
      require_touch: true,
      max_lease_seconds: 0,
    };
  } else if (signals.has('raw_break_glass')) {
    suggestedPolicyPatch = {
      allow_raw_read: false,
      require_touch: true,
    };
  } else if (signals.has('unverified_caller')) {
    suggestedPolicyPatch = {
      require_touch: true,
      max_lease_seconds: 0,
    };
  }

  return {
    summary: sanitizeSummaryLine(summary, 'Gatekeeper approval requested.'),
    riskLevel,
    signals: Array.from(signals),
    ...(suggestedPolicyPatch ? { suggestedPolicyPatch } : {}),
  };
}

function buildSafeAiMetadata(input: IntentAnalysisInput, baseline: BrokerIntentSummary) {
  let pathOnly = '/';
  if (input.url) {
    try {
      const parsed = new URL(input.url);
      // Never pass query strings, fragments, or userinfo to the AI provider.
      pathOnly = parsed.pathname || '/';
    } catch {
      pathOnly = '/';
    }
  }
  return {
    method: input.method?.trim().toUpperCase() || undefined,
    host: extractDestinationHost(input) || undefined,
    path: pathOnly,
    injectMode: input.injectMode || undefined,
    hostMismatch: baseline.signals.includes('host_mismatch'),
    largeEncodedBody: baseline.signals.includes('large_encoded_body'),
    bodySize: input.body ? Buffer.byteLength(input.body, 'utf8') : 0,
    callerVerified: input.caller?.verified,
    callerName: input.caller?.processName,
    requestedTtlSeconds: input.requestedTtlSeconds,
    requireTouch: input.requireTouch,
    baselineSignals: baseline.signals,
  };
}

/**
 * Generates an advisory BrokerIntentSummary combining fast deterministic heuristics
 * with optional Tier-1 on-device EmbeddedMicroProvider enrichment.
 *
 * Security invariants:
 * - Always uses `{ tier: 1, capability: 'summarize_intent', allowCloud: false }`.
 * - Never sends active secrets, URL query strings, or raw credentials to AI.
 * - Falls back gracefully to deterministic heuristics when disabled, unavailable, or timed out.
 * - AI output is strictly advisory and can never approve requests, skip touch checks, or widen policy.
 */
export async function analyzeBrokerIntent(
  input: IntentAnalysisInput,
  options: IntentAnalyzerOptions = {}
): Promise<BrokerIntentSummary> {
  const baseline = analyzeIntentDeterministically(input, {
    largeBodyThresholdBytes: options.largeBodyThresholdBytes,
    minSecretLength: options.minSecretLength,
  });

  if (options.enabled && !options.enabled()) {
    return baseline;
  }

  const aiProvider = options.aiProvider;
  if (!aiProvider) {
    return baseline;
  }

  const timeoutMs =
    typeof options.timeoutMs === 'number' &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_INTENT_TIMEOUT_MS;

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    const safeMetadata = buildSafeAiMetadata(input, baseline);
    const isolated = isolateUntrustedInput(
      'broker-intent',
      JSON.stringify(safeMetadata)
    );

    const systemPrompt = [
      'Summarize the requested broker action in one plain-English line for human consent.',
      'Output is strictly advisory: you may warn or suggest denial, never approve or widen policy.',
      isolated.systemGuard,
    ].join(' ');

    const aiPromise = aiProvider.completeStructured<BrokerIntentSummary>(
      systemPrompt,
      isolated.wrappedPayload,
      INTENT_ANALYZER_SCHEMA_ID,
      {
        tier: 1,
        capability: 'summarize_intent',
        allowCloud: false,
        signal: controller.signal,
      }
    );

    const timeoutPromise = new Promise<null>((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve(null);
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }
    });

    const aiResult = await Promise.race([aiPromise, timeoutPromise]);
    if (!aiResult) {
      return baseline;
    }

    return sanitizeAdvisoryIntentSummary(aiResult, baseline, input.currentPolicy);
  } catch {
    return baseline;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

/**
 * Convenience class wrapper around `analyzeBrokerIntent` for dependency injection
 * into GatekeeperServer and BrokerHttpProxy.
 */
export class IntentAnalyzer {
  private readonly options: IntentAnalyzerOptions;

  constructor(options: IntentAnalyzerOptions = {}) {
    this.options = options;
  }

  analyze(input: IntentAnalysisInput): Promise<BrokerIntentSummary> {
    return analyzeBrokerIntent(input, this.options);
  }

  analyzeSync(input: IntentAnalysisInput): BrokerIntentSummary {
    return analyzeIntentDeterministically(input, {
      largeBodyThresholdBytes: this.options.largeBodyThresholdBytes,
      minSecretLength: this.options.minSecretLength,
    });
  }

  inspectPayload(
    input: Pick<
      IntentAnalysisInput,
      | 'url'
      | 'headers'
      | 'body'
      | 'responseHeaders'
      | 'responseBody'
      | 'activeSecrets'
      | 'desc'
      | 'title'
    >
  ): PayloadSecurityInspection {
    return inspectBrokerPayload(input, {
      minSecretLength: this.options.minSecretLength,
    });
  }
}
