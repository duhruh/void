import {
  DEFAULT_BROKER_POLICY,
  DEFAULT_LEASE_SECONDS,
  MAX_LEASE_SECONDS,
  MIN_LEASE_SECONDS,
  cloneCanonicalPolicy,
  normalizeBrokerPolicy,
  validateHeaderTemplate,
  validateHostPattern,
  validateQueryParam,
} from '../../broker/policy';
import type { BrokerInjectMode, CanonicalBrokerPolicy } from '../../broker/types';
import type { BrokerPolicy } from '../types';
import type { AiOrchestrator } from './orchestrator';
import { isolateUntrustedInput } from './promptIsolation';
import { detectTier0Markers, scrubForCloud } from './scrubber';
import { AiSecurityError, type AiSecurityErrorCode } from './types';

export const POLICY_COPILOT_SCHEMA_ID = 'BrokerPolicyDraft.v1';
export const MAX_POLICY_DOCS_SNIPPET_CHARS = 32_768;

export interface TokenPrefixRule {
  prefix: string;
  providerId: string;
  providerLabel: string;
  environment?: 'test' | 'live';
  allowedHosts: string[];
  injectMode: Exclude<BrokerInjectMode, 'raw_break_glass'>;
  headerTemplate?: string;
  queryParam?: string;
  maxLeaseSeconds: number;
  notes?: string;
}

export interface RecognizedTokenProvider {
  providerId: string;
  providerLabel: string;
  /** Strictly the static known prefix string (never any suffix/secret characters). */
  matchedPrefix: string;
  environment?: 'test' | 'live';
  notes?: string;
}

export interface TokenPrefixRecognitionResult {
  matched: boolean;
  provider: RecognizedTokenProvider | null;
  policy: CanonicalBrokerPolicy;
  rationale: string;
}

export type PolicyValidationIssueCode =
  | 'INVALID_SCHEMA'
  | 'WILDCARD_HOST_REJECTED'
  | 'SUBDOMAIN_WILDCARD_HOST'
  | 'INVALID_HOST'
  | 'EMPTY_ALLOWED_HOSTS'
  | 'RAW_READ_REJECTED'
  | 'RAW_BREAK_GLASS_MODE'
  | 'INVALID_INJECT_MODE'
  | 'MALFORMED_HEADER_TEMPLATE'
  | 'INVALID_QUERY_PARAM'
  | 'INVALID_LEASE_SECONDS'
  | 'TOUCH_DISABLED';

export interface PolicyValidationIssue {
  code: PolicyValidationIssueCode;
  field: string;
  severity: 'error' | 'warning';
  message: string;
}

export interface PolicyValidationResult {
  valid: boolean;
  normalized?: CanonicalBrokerPolicy;
  issues: PolicyValidationIssue[];
  errors: PolicyValidationIssue[];
  warnings: PolicyValidationIssue[];
}

export type PolicyCopilotSource = 'prefix' | 'ai' | 'hybrid' | 'default';

export type PolicyCopilotAiStatus =
  | 'disabled'
  | 'used'
  | 'cloud_confirmation_required'
  | 'unavailable'
  | 'error';

export type PolicyCopilotAiErrorCode =
  | 'CLOUD_CONFIRMATION_REQUIRED'
  | AiSecurityErrorCode;

export interface DraftBrokerPolicyInput {
  /** Optional opaque vault handle (`void://<vault>/<entry>`) for UI context only. */
  handle?: string;
  /**
   * Token prefix or accidentally pasted token. Only the matched static prefix is
   * retained or used in metadata; full secret values are NEVER transmitted to any AI provider.
   */
  tokenPrefix?: string;
  /** Optional user-pasted public API documentation snippet for Tier-2 AI drafting. */
  docsSnippet?: string;
  /** Set false to force deterministic prefix-only drafting even when AI is enabled. */
  useAi?: boolean;
  /** Explicit per-request opt-in for Tier-2 cloud metadata provider. */
  allowCloud?: boolean;
  signal?: AbortSignal;
}

export interface DraftBrokerPolicyResult {
  draft: CanonicalBrokerPolicy;
  source: PolicyCopilotSource;
  recognizedProvider: RecognizedTokenProvider | null;
  rationale: string;
  /** Validation of the raw candidate (AI draft when AI ran, or deterministic draft otherwise). */
  validation: PolicyValidationResult;
  /** Issues with severity === 'error' that were flagged and rejected/stripped from `draft`. */
  rejectedIssues: PolicyValidationIssue[];
  aiStatus: PolicyCopilotAiStatus;
  aiErrorCode?: PolicyCopilotAiErrorCode;
  aiErrorMessage?: string;
  cloudActive: boolean;
  /** True when the caller provided a non-secret docs snippet that was scrubbed before AI analysis. */
  docsScrubbedCount: number;
}

export interface PolicyCopilotOptions {
  aiOrchestrator?: AiOrchestrator;
}

/**
 * Deterministic catalog of well-known API token prefixes ordered from most specific
 * (longest prefix) to least specific so e.g. `rk_live_` wins over `rk_`.
 */
export const TOKEN_PREFIX_RULES: readonly TokenPrefixRule[] = [
  {
    prefix: 'github_pat_',
    providerId: 'github',
    providerLabel: 'GitHub Fine-Grained PAT',
    allowedHosts: ['api.github.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'sk-svcacct-',
    providerId: 'openai',
    providerLabel: 'OpenAI Service Account Key',
    allowedHosts: ['api.openai.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'sk-admin-',
    providerId: 'openai',
    providerLabel: 'OpenAI Admin Key',
    allowedHosts: ['api.openai.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
    notes: 'High-privilege admin key; keep lease TTL short and verify touch consent.',
  },
  {
    prefix: 'sk-proj-',
    providerId: 'openai',
    providerLabel: 'OpenAI Project API Key',
    allowedHosts: ['api.openai.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'sk_live_',
    providerId: 'stripe',
    providerLabel: 'Stripe Live Secret Key',
    environment: 'live',
    allowedHosts: ['api.stripe.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
    notes: 'Production live Stripe key; consider scoping to a restricted key (rk_live_).',
  },
  {
    prefix: 'sk_test_',
    providerId: 'stripe',
    providerLabel: 'Stripe Test Secret Key',
    environment: 'test',
    allowedHosts: ['api.stripe.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'rk_live_',
    providerId: 'stripe',
    providerLabel: 'Stripe Live Restricted Key',
    environment: 'live',
    allowedHosts: ['api.stripe.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
  },
  {
    prefix: 'rk_test_',
    providerId: 'stripe',
    providerLabel: 'Stripe Test Restricted Key',
    environment: 'test',
    allowedHosts: ['api.stripe.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'lin_api_',
    providerId: 'linear',
    providerLabel: 'Linear API Key',
    allowedHosts: ['api.linear.app'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'dop_v1_',
    providerId: 'digitalocean',
    providerLabel: 'DigitalOcean Personal Access Token',
    allowedHosts: ['api.digitalocean.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'sk-ant-',
    providerId: 'anthropic',
    providerLabel: 'Anthropic API Key',
    allowedHosts: ['api.anthropic.com'],
    injectMode: 'http_header',
    headerTemplate: 'x-api-key: {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'glpat-',
    providerId: 'gitlab',
    providerLabel: 'GitLab Personal Access Token',
    allowedHosts: ['gitlab.com'],
    injectMode: 'http_header',
    headerTemplate: 'PRIVATE-TOKEN: {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'xoxb-',
    providerId: 'slack',
    providerLabel: 'Slack Bot Token',
    allowedHosts: ['slack.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'xoxp-',
    providerId: 'slack',
    providerLabel: 'Slack User Token',
    allowedHosts: ['slack.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
  },
  {
    prefix: 'xoxa-',
    providerId: 'slack',
    providerLabel: 'Slack App Token',
    allowedHosts: ['slack.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
  },
  {
    prefix: 'xoxr-',
    providerId: 'slack',
    providerLabel: 'Slack Refresh Token',
    allowedHosts: ['slack.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
  },
  {
    prefix: 'xoxs-',
    providerId: 'slack',
    providerLabel: 'Slack Session Token',
    allowedHosts: ['slack.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
  },
  {
    prefix: 'ghp_',
    providerId: 'github',
    providerLabel: 'GitHub Personal Access Token (Classic)',
    allowedHosts: ['api.github.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'gho_',
    providerId: 'github',
    providerLabel: 'GitHub OAuth Token',
    allowedHosts: ['api.github.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'ghu_',
    providerId: 'github',
    providerLabel: 'GitHub User-to-Server Token',
    allowedHosts: ['api.github.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'ghs_',
    providerId: 'github',
    providerLabel: 'GitHub Server-to-Server Token',
    allowedHosts: ['api.github.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'ghr_',
    providerId: 'github',
    providerLabel: 'GitHub Refresh Token',
    allowedHosts: ['github.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
  },
  {
    prefix: 'AKIA',
    providerId: 'aws',
    providerLabel: 'AWS Access Key ID',
    allowedHosts: ['*.amazonaws.com'],
    injectMode: 'env',
    maxLeaseSeconds: 300,
    notes: 'AWS requests use SigV4 signing; prefer subprocess env injection with short leases.',
  },
  {
    prefix: 'ASIA',
    providerId: 'aws',
    providerLabel: 'AWS Temporary Access Key ID',
    allowedHosts: ['*.amazonaws.com'],
    injectMode: 'env',
    maxLeaseSeconds: 300,
    notes: 'Temporary STS key using SigV4 signing; prefer subprocess env injection.',
  },
  {
    prefix: 'AIza',
    providerId: 'google',
    providerLabel: 'Google API Key',
    allowedHosts: ['generativelanguage.googleapis.com'],
    injectMode: 'http_header',
    headerTemplate: 'x-goog-api-key: {{secret}}',
    maxLeaseSeconds: 600,
    notes: 'Update allowed_hosts if this key targets a different Google API endpoint.',
  },
  {
    prefix: 'gsk_',
    providerId: 'groq',
    providerLabel: 'Groq API Key',
    allowedHosts: ['api.groq.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'npm_',
    providerId: 'npm',
    providerLabel: 'npm Access Token',
    allowedHosts: ['registry.npmjs.org'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'hf_',
    providerId: 'huggingface',
    providerLabel: 'Hugging Face Access Token',
    allowedHosts: ['api-inference.huggingface.co'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'SG.',
    providerId: 'sendgrid',
    providerLabel: 'SendGrid API Key',
    allowedHosts: ['api.sendgrid.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 600,
  },
  {
    prefix: 'rk_',
    providerId: 'stripe',
    providerLabel: 'Stripe Restricted Key',
    allowedHosts: ['api.stripe.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: 300,
  },
] as const;

const SORTED_PREFIX_RULES: readonly TokenPrefixRule[] = [...TOKEN_PREFIX_RULES].sort(
  (a, b) => b.prefix.length - a.prefix.length
);

const VALID_DRAFT_INJECT_MODES = new Set<string>([
  'http_header',
  'http_query',
  'env',
  'raw_break_glass',
  'raw',
]);

/**
 * Deterministically inspects ONLY the leading prefix of a token string and returns
 * a least-privilege CanonicalBrokerPolicy draft plus static provider metadata.
 * The raw input string is never returned, logged, or stored.
 */
export function recognizeTokenPrefix(
  tokenOrPrefix?: string | null
): TokenPrefixRecognitionResult {
  const candidate = typeof tokenOrPrefix === 'string' ? tokenOrPrefix.trim() : '';
  if (!candidate) {
    return {
      matched: false,
      provider: null,
      policy: cloneCanonicalPolicy(DEFAULT_BROKER_POLICY),
      rationale: 'No token prefix provided; starting from default-deny policy.',
    };
  }

  const rule = SORTED_PREFIX_RULES.find((r) => candidate.startsWith(r.prefix));
  if (!rule) {
    return {
      matched: false,
      provider: null,
      policy: cloneCanonicalPolicy(DEFAULT_BROKER_POLICY),
      rationale:
        'Token prefix did not match a known provider; starting from default-deny policy.',
    };
  }

  const policy: CanonicalBrokerPolicy = {
    brokerable: true,
    allow_raw_read: false,
    allowed_hosts: [...rule.allowedHosts],
    inject_mode: rule.injectMode,
    ...(rule.headerTemplate ? { header_template: rule.headerTemplate } : {}),
    ...(rule.queryParam ? { query_param: rule.queryParam } : {}),
    require_touch: true,
    max_lease_seconds: rule.maxLeaseSeconds,
  };

  const provider: RecognizedTokenProvider = {
    providerId: rule.providerId,
    providerLabel: rule.providerLabel,
    matchedPrefix: rule.prefix,
    ...(rule.environment ? { environment: rule.environment } : {}),
    ...(rule.notes ? { notes: rule.notes } : {}),
  };

  const hostSummary =
    rule.allowedHosts.length > 0 ? rule.allowedHosts.join(', ') : 'no hosts';
  const modeSummary =
    rule.injectMode === 'http_header' && rule.headerTemplate
      ? `via header "${rule.headerTemplate}"`
      : rule.injectMode === 'http_query' && rule.queryParam
        ? `via query param "${rule.queryParam}"`
        : 'via subprocess environment injection';

  return {
    matched: true,
    provider,
    policy,
    rationale: `Matched ${rule.providerLabel} (${rule.prefix}): scoped to ${hostSummary} ${modeSummary} with require_touch: true, allow_raw_read: false, and ${rule.maxLeaseSeconds}s max lease.`,
  };
}

/**
 * Strictly validates a drafted broker policy against RFC 0001 M4's canonical
 * BrokerPolicy schema plus Policy Copilot least-privilege rules.
 *
 * Rejects (severity: 'error'):
 * - Non-object payloads
 * - Bare wildcard `*`, wildcard TLDs (`*.com`), wildcard IPs, or malformed hosts
 * - `allow_raw_read: true`
 * - `inject_mode: 'raw_break_glass'` (or legacy `'raw'`)
 * - Malformed or missing `header_template` (for brokerable `http_header` policies)
 * - Malformed or missing `query_param` (for brokerable `http_query` policies)
 * - Out-of-range or non-finite `max_lease_seconds`
 *
 * Flags (severity: 'warning'):
 * - Valid subdomain wildcards (e.g. `*.amazonaws.com`)
 * - Empty `allowed_hosts` on brokerable HTTP injection policies
 * - `require_touch: false`
 */
export function validateDraftBrokerPolicy(raw: unknown): PolicyValidationResult {
  const issues: PolicyValidationIssue[] = [];

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    issues.push({
      code: 'INVALID_SCHEMA',
      field: 'policy',
      severity: 'error',
      message: 'Broker policy draft must be a plain JSON object.',
    });
    return {
      valid: false,
      issues,
      errors: issues.filter((i) => i.severity === 'error'),
      warnings: [],
    };
  }

  const obj = raw as Record<string, unknown>;
  const brokerable = obj.brokerable === undefined ? true : Boolean(obj.brokerable);

  if (obj.allow_raw_read === true) {
    issues.push({
      code: 'RAW_READ_REJECTED',
      field: 'allow_raw_read',
      severity: 'error',
      message:
        'allow_raw_read: true is rejected by Policy Copilot least-privilege rules. Use header, query, or env injection instead.',
    });
  }

  const rawMode =
    obj.inject_mode === undefined ? DEFAULT_BROKER_POLICY.inject_mode : obj.inject_mode;
  let effectiveMode: BrokerInjectMode | undefined;
  if (typeof rawMode !== 'string' || !VALID_DRAFT_INJECT_MODES.has(rawMode)) {
    issues.push({
      code: 'INVALID_INJECT_MODE',
      field: 'inject_mode',
      severity: 'error',
      message: `Invalid inject_mode "${String(rawMode)}". Expected http_header, http_query, or env.`,
    });
  } else if (rawMode === 'raw' || rawMode === 'raw_break_glass') {
    issues.push({
      code: 'RAW_BREAK_GLASS_MODE',
      field: 'inject_mode',
      severity: 'error',
      message:
        'inject_mode "raw_break_glass" is rejected in Policy Copilot drafts. Prefer http_header or env.',
    });
    effectiveMode = 'raw_break_glass';
  } else {
    effectiveMode = rawMode as BrokerInjectMode;
  }

  const validHosts: string[] = [];
  if (obj.allowed_hosts !== undefined) {
    if (!Array.isArray(obj.allowed_hosts)) {
      issues.push({
        code: 'INVALID_HOST',
        field: 'allowed_hosts',
        severity: 'error',
        message: 'allowed_hosts must be an array of exact hostnames or strict "*.domain.tld" patterns.',
      });
    } else {
      for (const entry of obj.allowed_hosts) {
        if (typeof entry !== 'string') {
          issues.push({
            code: 'INVALID_HOST',
            field: 'allowed_hosts',
            severity: 'error',
            message: `Invalid host entry "${String(entry)}": must be a string.`,
          });
          continue;
        }
        const trimmed = entry.trim();
        const check = validateHostPattern(trimmed);
        if (!check.valid || !check.normalized) {
          issues.push({
            code:
              trimmed === '*' || trimmed.includes('*')
                ? 'WILDCARD_HOST_REJECTED'
                : 'INVALID_HOST',
            field: 'allowed_hosts',
            severity: 'error',
            message: `Rejected host "${trimmed}": ${check.error ?? 'invalid host pattern.'}`,
          });
          continue;
        }
        if (check.isWildcard) {
          issues.push({
            code: 'SUBDOMAIN_WILDCARD_HOST',
            field: 'allowed_hosts',
            severity: 'warning',
            message: `Subdomain wildcard "${check.normalized}" is allowed by RFC 0001 M4, but prefer an exact hostname when possible.`,
          });
        }
        validHosts.push(check.normalized);
      }
    }
  }

  if (
    brokerable &&
    validHosts.length === 0 &&
    (effectiveMode === 'http_header' || effectiveMode === 'http_query')
  ) {
    issues.push({
      code: 'EMPTY_ALLOWED_HOSTS',
      field: 'allowed_hosts',
      severity: 'warning',
      message: 'No allowed_hosts configured — outbound HTTP injection will be denied until at least one host is added.',
    });
  }

  let validatedHeaderTemplate: string | undefined;
  const rawHeader = obj.header_template;
  if (rawHeader !== undefined && rawHeader !== '') {
    if (typeof rawHeader !== 'string') {
      issues.push({
        code: 'MALFORMED_HEADER_TEMPLATE',
        field: 'header_template',
        severity: 'error',
        message: 'header_template must be a string formatted as "Header-Name: value {{secret}}".',
      });
    } else {
      try {
        validatedHeaderTemplate = validateHeaderTemplate(rawHeader);
      } catch (err) {
        issues.push({
          code: 'MALFORMED_HEADER_TEMPLATE',
          field: 'header_template',
          severity: 'error',
          message:
            err instanceof Error ? err.message : 'header_template is malformed.',
        });
      }
    }
  } else if (brokerable && effectiveMode === 'http_header') {
    issues.push({
      code: 'MALFORMED_HEADER_TEMPLATE',
      field: 'header_template',
      severity: 'error',
      message:
        'header_template is required for brokerable http_header policies and must include {{secret}}.',
    });
  }

  let validatedQueryParam: string | undefined;
  const rawQueryParam = obj.query_param;
  if (rawQueryParam !== undefined && rawQueryParam !== '') {
    if (typeof rawQueryParam !== 'string') {
      issues.push({
        code: 'INVALID_QUERY_PARAM',
        field: 'query_param',
        severity: 'error',
        message: 'query_param must be a valid URL query parameter identifier.',
      });
    } else {
      try {
        validatedQueryParam = validateQueryParam(rawQueryParam);
      } catch (err) {
        issues.push({
          code: 'INVALID_QUERY_PARAM',
          field: 'query_param',
          severity: 'error',
          message: err instanceof Error ? err.message : 'query_param is malformed.',
        });
      }
    }
  } else if (brokerable && effectiveMode === 'http_query') {
    issues.push({
      code: 'INVALID_QUERY_PARAM',
      field: 'query_param',
      severity: 'error',
      message: 'query_param is required for brokerable http_query policies.',
    });
  }

  let leaseSeconds = DEFAULT_LEASE_SECONDS;
  if (obj.max_lease_seconds !== undefined) {
    if (
      typeof obj.max_lease_seconds !== 'number' ||
      !Number.isFinite(obj.max_lease_seconds) ||
      obj.max_lease_seconds < MIN_LEASE_SECONDS ||
      obj.max_lease_seconds > MAX_LEASE_SECONDS
    ) {
      issues.push({
        code: 'INVALID_LEASE_SECONDS',
        field: 'max_lease_seconds',
        severity: 'error',
        message: `max_lease_seconds must be a number between ${MIN_LEASE_SECONDS} and ${MAX_LEASE_SECONDS}.`,
      });
    } else {
      leaseSeconds = Math.floor(obj.max_lease_seconds);
    }
  }

  if (obj.require_touch === false) {
    issues.push({
      code: 'TOUCH_DISABLED',
      field: 'require_touch',
      severity: 'warning',
      message: 'require_touch is false; keep require_touch: true unless headless automation strictly requires bypassing consent.',
    });
  }

  const errors = issues.filter((i) => i.severity === 'error');
  const warnings = issues.filter((i) => i.severity === 'warning');

  if (errors.length > 0 || !effectiveMode) {
    return { valid: false, issues, errors, warnings };
  }

  try {
    const candidate: Partial<BrokerPolicy | CanonicalBrokerPolicy> = {
      brokerable,
      allow_raw_read: false,
      allowed_hosts: validHosts,
      inject_mode: effectiveMode,
      require_touch: obj.require_touch !== undefined ? Boolean(obj.require_touch) : true,
      max_lease_seconds: leaseSeconds,
      ...(validatedHeaderTemplate !== undefined
        ? { header_template: validatedHeaderTemplate }
        : {}),
      ...(validatedQueryParam !== undefined ? { query_param: validatedQueryParam } : {}),
    };
    const normalized = normalizeBrokerPolicy(candidate);
    return { valid: true, normalized, issues, errors, warnings };
  } catch (err) {
    const issue: PolicyValidationIssue = {
      code: 'INVALID_SCHEMA',
      field: 'policy',
      severity: 'error',
      message: err instanceof Error ? err.message : 'Policy failed canonical validation.',
    };
    const allIssues = [...issues, issue];
    return {
      valid: false,
      issues: allIssues,
      errors: [...errors, issue],
      warnings,
    };
  }
}

function buildSystemPrompt(): string {
  return [
    'You are Void Policy Copilot. Draft a strict least-privilege BrokerPolicy JSON object for an API credential.',
    'Return ONLY a JSON object with keys:',
    '{"allowed_hosts": string[], "inject_mode": "http_header" | "http_query" | "env", "header_template"?: string, "query_param"?: string, "max_lease_seconds": number, "require_touch": true, "allow_raw_read": false, "rationale"?: string}.',
    'Hard rules:',
    '- Always set require_touch: true and allow_raw_read: false.',
    '- Never use bare wildcard "*" or broad TLD wildcards like "*.com" in allowed_hosts.',
    '- Never include real secrets or tokens.',
    '- For inject_mode "http_header", header_template MUST follow "Header-Name: value" and include "{{secret}}".',
    '- For inject_mode "http_query", provide query_param identifier only.',
    `- Keep max_lease_seconds between ${MIN_LEASE_SECONDS} and ${MAX_LEASE_SECONDS} (prefer 300-600).`,
    '- Never emit "raw_break_glass".',
  ].join('\n');
}

function sanitizeAiCandidateToSafeDraft(
  aiRaw: unknown,
  fallback: CanonicalBrokerPolicy
): { draft: CanonicalBrokerPolicy; rationale?: string } {
  const obj =
    aiRaw && typeof aiRaw === 'object' && !Array.isArray(aiRaw)
      ? (aiRaw as Record<string, unknown>)
      : {};

  // Always enforce least-privilege invariants on the resulting draft.
  const safeHosts = new Set<string>();
  if (Array.isArray(obj.allowed_hosts)) {
    for (const h of obj.allowed_hosts) {
      if (typeof h !== 'string') continue;
      const check = validateHostPattern(h.trim());
      if (check.valid && check.normalized) {
        safeHosts.add(check.normalized);
      }
    }
  }
  const allowedHosts =
    safeHosts.size > 0
      ? Array.from(safeHosts).sort()
      : [...fallback.allowed_hosts];

  let injectMode: Exclude<BrokerInjectMode, 'raw_break_glass'> =
    fallback.inject_mode === 'raw_break_glass' ? 'http_header' : fallback.inject_mode;
  if (
    obj.inject_mode === 'http_header' ||
    obj.inject_mode === 'http_query' ||
    obj.inject_mode === 'env'
  ) {
    injectMode = obj.inject_mode;
  }

  let headerTemplate: string | undefined;
  if (injectMode === 'http_header') {
    if (typeof obj.header_template === 'string') {
      try {
        headerTemplate = validateHeaderTemplate(obj.header_template);
      } catch {
        headerTemplate = fallback.header_template ?? 'Authorization: Bearer {{secret}}';
      }
    } else {
      headerTemplate = fallback.header_template ?? 'Authorization: Bearer {{secret}}';
    }
  }

  let queryParam: string | undefined;
  if (injectMode === 'http_query') {
    if (typeof obj.query_param === 'string') {
      try {
        queryParam = validateQueryParam(obj.query_param);
      } catch {
        queryParam = fallback.query_param;
      }
    } else {
      queryParam = fallback.query_param;
    }
  }

  let maxLeaseSeconds = fallback.max_lease_seconds || DEFAULT_LEASE_SECONDS;
  if (
    typeof obj.max_lease_seconds === 'number' &&
    Number.isFinite(obj.max_lease_seconds)
  ) {
    maxLeaseSeconds = Math.max(
      MIN_LEASE_SECONDS,
      Math.min(MAX_LEASE_SECONDS, Math.floor(obj.max_lease_seconds))
    );
  }

  const draft: CanonicalBrokerPolicy = {
    brokerable: allowedHosts.length > 0 || injectMode === 'env',
    allow_raw_read: false,
    allowed_hosts: allowedHosts,
    inject_mode: injectMode,
    ...(headerTemplate ? { header_template: headerTemplate } : {}),
    ...(queryParam ? { query_param: queryParam } : {}),
    require_touch: true,
    max_lease_seconds: maxLeaseSeconds,
  };

  const rationale =
    typeof obj.rationale === 'string' && obj.rationale.trim()
      ? obj.rationale.trim().slice(0, 400)
      : undefined;

  return { draft, rationale };
}

/**
 * Drafts a least-privilege BrokerPolicy JSON from:
 * 1. Deterministic token prefix recognition (local only; works even with AI disabled).
 * 2. Optional Tier-2 AI analysis of a user-pasted, scrubbed public API docs snippet.
 *
 * Hard invariants:
 * - Full raw secret values are NEVER sent to any AI provider.
 * - Drafts are strictly validated against RFC 0001 M4's canonical BrokerPolicy schema.
 * - Wildcard `*` hosts, malformed header templates, and `allow_raw_read: true` are rejected.
 * - Never persists policies automatically; human review and approval are required.
 */
export async function draftBrokerPolicy(
  input: DraftBrokerPolicyInput,
  options: PolicyCopilotOptions = {}
): Promise<DraftBrokerPolicyResult> {
  const rawTokenInput = typeof input.tokenPrefix === 'string' ? input.tokenPrefix.trim() : '';
  const recognition = recognizeTokenPrefix(rawTokenInput);

  const rawDocs =
    typeof input.docsSnippet === 'string'
      ? input.docsSnippet.slice(0, MAX_POLICY_DOCS_SNIPPET_CHARS).trim()
      : '';

  const orchestrator = options.aiOrchestrator;
  let aiStatus: PolicyCopilotAiStatus = 'disabled';
  let aiErrorCode: PolicyCopilotAiErrorCode | undefined;
  let aiErrorMessage: string | undefined;
  let cloudActive = false;
  let docsScrubbedCount = 0;

  if (orchestrator && input.useAi !== false && rawDocs.length > 0) {
    const config = orchestrator.getConfig();
    const status = await orchestrator.getStatusSnapshot();
    cloudActive = status.cloudActive;

    const tier2Enabled = config.enabled && config.tier2Provider !== 'disabled';
    if (tier2Enabled) {
      // Block explicit Tier-0 material markers before any AI request.
      const tier0Markers = detectTier0Markers(rawDocs);
      if (tier0Markers.length > 0) {
        aiStatus = 'error';
        aiErrorCode = 'TIER_0_FORBIDDEN';
        aiErrorMessage = `Blocked AI drafting because the documentation snippet contains sensitive Tier-0 material (${tier0Markers.join(', ')}).`;
      } else {
        const isCloudSelected =
          config.tier2Provider === 'cloud-metadata' &&
          Boolean(config.cloudMetadata?.enabled);
        const allowCloud =
          input.allowCloud !== undefined ? input.allowCloud : isCloudSelected;

        // Defense-in-depth: scrub both known secret patterns and the caller's token input
        // (if it contains more than a static prefix) out of the docs snippet before prompting.
        const hasSecretSuffix =
          rawTokenInput.length >= 8 &&
          rawTokenInput !== recognition.provider?.matchedPrefix;
        const knownSecrets = hasSecretSuffix ? [rawTokenInput] : [];
        const scrubbed = scrubForCloud(rawDocs, knownSecrets);
        docsScrubbedCount = scrubbed.replacements;

        const isolated = isolateUntrustedInput('policy-copilot-docs', scrubbed.text);

        // Strictly metadata-only context: ONLY the static matched prefix constant is ever included.
        const metadataPayload = JSON.stringify({
          recognizedProvider: recognition.provider
            ? {
                providerId: recognition.provider.providerId,
                providerLabel: recognition.provider.providerLabel,
                matchedPrefix: recognition.provider.matchedPrefix,
                ...(recognition.provider.environment
                  ? { environment: recognition.provider.environment }
                  : {}),
              }
            : null,
          publicDocsSnippet: isolated.wrappedPayload,
        });

        try {
          const aiRaw = await orchestrator.completeStructured<Record<string, unknown>>(
            `${buildSystemPrompt()}\n${isolated.systemGuard}`,
            metadataPayload,
            POLICY_COPILOT_SCHEMA_ID,
            {
              tier: 2,
              capability: 'draft_policy',
              allowCloud,
              signal: input.signal,
            }
          );

          const rawValidation = validateDraftBrokerPolicy(aiRaw);
          const { draft: safeDraft, rationale: aiRationale } = sanitizeAiCandidateToSafeDraft(
            aiRaw,
            recognition.policy
          );

          return {
            draft: safeDraft,
            source: recognition.matched ? 'hybrid' : 'ai',
            recognizedProvider: recognition.provider,
            rationale:
              aiRationale ||
              (recognition.matched
                ? `${recognition.rationale} Refined with Tier-2 API docs analysis.`
                : 'Drafted from Tier-2 API docs analysis with least-privilege guardrails.'),
            validation: rawValidation,
            rejectedIssues: rawValidation.errors,
            aiStatus: 'used',
            cloudActive,
            docsScrubbedCount,
          };
        } catch (err) {
          if (err instanceof AiSecurityError) {
            if (err.code === 'CLOUD_CAPABILITY_UNCONFIRMED') {
              aiStatus = 'cloud_confirmation_required';
              aiErrorCode = 'CLOUD_CONFIRMATION_REQUIRED';
              aiErrorMessage = err.message;
            } else if (
              err.code === 'PROVIDER_UNAVAILABLE' ||
              err.code === 'CAPABILITY_UNSUPPORTED'
            ) {
              aiStatus = 'unavailable';
              aiErrorCode = err.code;
              aiErrorMessage = err.message;
            } else {
              aiStatus = 'error';
              aiErrorCode = err.code;
              aiErrorMessage = err.message;
            }
          } else {
            aiStatus = 'error';
            aiErrorMessage = err instanceof Error ? err.message : String(err);
          }
        }
      }
    }
  }

  const validation = validateDraftBrokerPolicy(recognition.policy);
  return {
    draft: recognition.policy,
    source: recognition.matched ? 'prefix' : 'default',
    recognizedProvider: recognition.provider,
    rationale: recognition.rationale,
    validation,
    rejectedIssues: validation.errors,
    aiStatus,
    ...(aiErrorCode ? { aiErrorCode } : {}),
    ...(aiErrorMessage ? { aiErrorMessage } : {}),
    cloudActive,
    docsScrubbedCount,
  };
}

export class PolicyCopilotService {
  private readonly aiOrchestrator?: AiOrchestrator;

  constructor(options: PolicyCopilotOptions = {}) {
    this.aiOrchestrator = options.aiOrchestrator;
  }

  draft(input: DraftBrokerPolicyInput): Promise<DraftBrokerPolicyResult> {
    return draftBrokerPolicy(input, { aiOrchestrator: this.aiOrchestrator });
  }
}
