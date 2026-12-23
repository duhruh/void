import { createHash } from 'crypto';
import * as net from 'net';
import { PolicyViolationError } from '../core/errors';
import type { BrokerPolicy } from '../core/types';
import type { CallerAttribution } from '../gatekeeper/types';
import type { BrokerInjectMode, CanonicalBrokerPolicy } from './types';

export const MIN_LEASE_SECONDS = 1;
export const MAX_LEASE_SECONDS = 3600;
export const DEFAULT_LEASE_SECONDS = 600;

export const DEFAULT_BROKER_POLICY: Readonly<CanonicalBrokerPolicy> = Object.freeze({
  brokerable: false,
  allow_raw_read: false,
  allowed_hosts: Object.freeze([]) as unknown as string[],
  inject_mode: 'http_header' as BrokerInjectMode,
  require_touch: true,
  max_lease_seconds: DEFAULT_LEASE_SECONDS,
});

const HOSTNAME_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const QUERY_PARAM_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const VALID_CANONICAL_MODES = new Set<BrokerInjectMode>([
  'http_header',
  'http_query',
  'env',
  'raw_break_glass',
]);

export interface HostPatternValidationResult {
  valid: boolean;
  normalized?: string;
  isWildcard?: boolean;
  error?: string;
}

export function cloneCanonicalPolicy(policy: CanonicalBrokerPolicy): CanonicalBrokerPolicy {
  return {
    brokerable: policy.brokerable,
    allow_raw_read: policy.allow_raw_read,
    allowed_hosts: [...policy.allowed_hosts],
    inject_mode: policy.inject_mode,
    ...(policy.header_template !== undefined ? { header_template: policy.header_template } : {}),
    ...(policy.query_param !== undefined ? { query_param: policy.query_param } : {}),
    require_touch: policy.require_touch,
    max_lease_seconds: policy.max_lease_seconds,
  };
}

/**
 * Validates a header template string.
 * Must contain `{{secret}}`, have no CR/LF or control characters, and follow `Header-Name: value`.
 */
export function validateHeaderTemplate(template: string): string {
  if (typeof template !== 'string' || template.length === 0) {
    throw new PolicyViolationError('header_template must be a non-empty string.');
  }
  if (CONTROL_CHAR_RE.test(template)) {
    throw new PolicyViolationError('header_template must not contain control characters or CRLF.');
  }
  if (!template.includes('{{secret}}')) {
    throw new PolicyViolationError('header_template must include the {{secret}} placeholder.');
  }
  const colonIndex = template.indexOf(':');
  if (colonIndex <= 0) {
    throw new PolicyViolationError('header_template must be formatted as "Header-Name: value".');
  }
  const headerName = template.slice(0, colonIndex).trim();
  const headerValue = template.slice(colonIndex + 1).trim();
  if (!HEADER_NAME_RE.test(headerName)) {
    throw new PolicyViolationError(`Invalid header name in header_template: ${headerName}`);
  }
  if (!headerValue || !headerValue.includes('{{secret}}')) {
    throw new PolicyViolationError('header_template value must contain {{secret}}.');
  }
  return `${headerName}: ${headerValue}`;
}

/**
 * Validates a URL query parameter identifier for `http_query` injection mode.
 */
export function validateQueryParam(param: string): string {
  if (typeof param !== 'string' || !QUERY_PARAM_RE.test(param)) {
    throw new PolicyViolationError(
      'query_param must start with a letter or underscore and contain only alphanumeric, "_", ".", or "-" characters (max 64 chars).'
    );
  }
  return param;
}

/**
 * Validates an allowed host pattern:
 * - Exact hostname (e.g. `api.openai.com`)
 * - Strict subdomain wildcard (e.g. `*.openai.com`, at least 2 domain labels)
 * - Exact IP literal (e.g. `127.0.0.1`, `::1`)
 * Rejects bare `*`, schemes, ports, paths, query/fragment, userinfo, control chars,
 * and wildcard IP or TLD patterns (e.g. `*.com`).
 */
export function validateHostPattern(raw: string): HostPatternValidationResult {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 253) {
    return { valid: false, error: 'Host pattern must be between 1 and 253 characters.' };
  }
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) {
    return { valid: false, error: 'Host pattern must not contain whitespace or control characters.' };
  }
  if (/[\\/?#@]/.test(raw)) {
    return { valid: false, error: 'Host pattern must not include scheme, path, query, fragment, or userinfo.' };
  }
  if (raw === '*') {
    return { valid: false, error: 'Bare wildcard "*" is not allowed; specify an exact host or "*.domain.tld".' };
  }

  let candidate = raw.toLowerCase();
  if (candidate.startsWith('[') && candidate.endsWith(']')) {
    candidate = candidate.slice(1, -1);
  }

  const isWildcard = candidate.startsWith('*.');
  const domainPart = isWildcard ? candidate.slice(2) : candidate;

  if (domainPart.length === 0 || domainPart.includes('*')) {
    return { valid: false, error: 'Wildcards are only allowed as a single leading "*." prefix.' };
  }

  // Exact IP literals (IPv4 or IPv6) are allowed only without wildcards
  const ipVersion = net.isIP(domainPart);
  if (ipVersion !== 0) {
    if (isWildcard) {
      return { valid: false, error: 'Wildcard patterns are not allowed for IP literals.' };
    }
    return { valid: true, normalized: domainPart, isWildcard: false };
  }

  // Reject colons on non-IPv6 inputs (blocks host:port and schemes)
  if (domainPart.includes(':')) {
    return { valid: false, error: 'Host pattern must not include a port or scheme.' };
  }

  if (domainPart.endsWith('.') || domainPart.startsWith('.')) {
    return { valid: false, error: 'Host pattern must not start or end with a dot.' };
  }

  const labels = domainPart.split('.');
  if (isWildcard && labels.length < 2) {
    return { valid: false, error: 'Wildcard host must specify at least a two-label suffix (e.g. "*.example.com").' };
  }
  if (!labels.every((label) => HOSTNAME_LABEL_RE.test(label))) {
    return { valid: false, error: `Invalid DNS label in host pattern: ${raw}` };
  }

  return {
    valid: true,
    normalized: isWildcard ? `*.${domainPart}` : domainPart,
    isWildcard,
  };
}

/**
 * Checks whether a destination hostname matches any pattern in `allowedHosts`.
 * Exact hosts match strictly. Subdomain wildcards (`*.openai.com`) match
 * `api.openai.com` and `v1.api.openai.com`, never `openai.com`, `evilopenai.com`,
 * or IP literals.
 */
export function isHostAllowed(hostname: string, allowedHosts: readonly string[]): boolean {
  if (typeof hostname !== 'string' || !Array.isArray(allowedHosts) || allowedHosts.length === 0) {
    return false;
  }
  if (/[\s\u0000-\u001f\u007f/\\?#@]/.test(hostname)) {
    return false;
  }

  let normalizedHost = hostname.toLowerCase();
  if (normalizedHost.startsWith('[') && normalizedHost.endsWith(']')) {
    normalizedHost = normalizedHost.slice(1, -1);
  }
  if (normalizedHost.length === 0 || normalizedHost.startsWith('.') || normalizedHost.endsWith('.')) {
    return false;
  }

  const isIp = net.isIP(normalizedHost) !== 0;
  if (!isIp && normalizedHost.includes(':')) {
    // Reject host:port or malformed IPv6
    return false;
  }

  for (const pattern of allowedHosts) {
    const validated = validateHostPattern(pattern);
    if (!validated.valid || !validated.normalized) {
      continue;
    }
    if (!validated.isWildcard) {
      if (normalizedHost === validated.normalized) {
        return true;
      }
      continue;
    }
    // Wildcard patterns never match IP literals or bare apex domains
    if (isIp) {
      continue;
    }
    const suffix = validated.normalized.slice(2); // strip leading "*."
    if (normalizedHost.endsWith(`.${suffix}`) && normalizedHost.length > suffix.length + 1) {
      return true;
    }
  }

  return false;
}

/**
 * Normalizes a partial or legacy BrokerPolicy into a strict CanonicalBrokerPolicy.
 * - Normalizes legacy `'raw'` to `'raw_break_glass'`
 * - Clamps `max_lease_seconds` to `[1, 3600]`
 * - Validates `allowed_hosts` via `validateHostPattern`
 * - Validates `header_template` and `query_param` when present
 */
export function normalizeBrokerPolicy(
  input?: Partial<BrokerPolicy | CanonicalBrokerPolicy> | null
): CanonicalBrokerPolicy {
  if (input === undefined || input === null) {
    return cloneCanonicalPolicy(DEFAULT_BROKER_POLICY);
  }
  if (typeof input !== 'object' || Array.isArray(input)) {
    throw new PolicyViolationError('Broker policy must be a plain object.');
  }

  const rawMode = input.inject_mode ?? DEFAULT_BROKER_POLICY.inject_mode;
  const injectMode = (rawMode === 'raw' ? 'raw_break_glass' : rawMode) as BrokerInjectMode;
  if (!VALID_CANONICAL_MODES.has(injectMode)) {
    throw new PolicyViolationError(`Invalid inject_mode: ${String(rawMode)}`);
  }

  let allowedHosts: string[] = [];
  if (input.allowed_hosts !== undefined) {
    if (!Array.isArray(input.allowed_hosts)) {
      throw new PolicyViolationError('allowed_hosts must be an array of host patterns.');
    }
    const normalizedSet = new Set<string>();
    for (const host of input.allowed_hosts) {
      const check = validateHostPattern(host);
      if (!check.valid || !check.normalized) {
        throw new PolicyViolationError(
          `Invalid host pattern '${String(host)}': ${check.error ?? 'validation failed'}`
        );
      }
      normalizedSet.add(check.normalized);
    }
    allowedHosts = Array.from(normalizedSet).sort();
  }

  let maxLeaseSeconds = DEFAULT_BROKER_POLICY.max_lease_seconds;
  if (input.max_lease_seconds !== undefined) {
    if (typeof input.max_lease_seconds !== 'number' || !Number.isFinite(input.max_lease_seconds)) {
      throw new PolicyViolationError('max_lease_seconds must be a finite number.');
    }
    maxLeaseSeconds = Math.max(
      MIN_LEASE_SECONDS,
      Math.min(MAX_LEASE_SECONDS, Math.floor(input.max_lease_seconds))
    );
  }

  const result: CanonicalBrokerPolicy = {
    brokerable: Boolean(input.brokerable),
    allow_raw_read: Boolean(input.allow_raw_read),
    allowed_hosts: allowedHosts,
    inject_mode: injectMode,
    require_touch: input.require_touch !== undefined ? Boolean(input.require_touch) : true,
    max_lease_seconds: maxLeaseSeconds,
  };

  if (input.header_template !== undefined) {
    result.header_template = validateHeaderTemplate(input.header_template);
  }

  if (input.query_param !== undefined) {
    result.query_param = validateQueryParam(input.query_param);
  }

  return result;
}

/**
 * Computes a deterministic SHA-256 caller fingerprint binding leases to the
 * verified caller identity (`sid`/`uid` + `executablePath`/`processName` + `pid`).
 */
export function buildCallerFingerprint(caller: CallerAttribution): string {
  const userIdentity =
    typeof caller.sid === 'string' && caller.sid.length > 0
      ? `sid:${caller.sid}`
      : caller.uid !== undefined
        ? `uid:${String(caller.uid)}`
        : '';

  const binaryIdentity =
    typeof caller.executablePath === 'string' && caller.executablePath.length > 0
      ? caller.executablePath
      : typeof caller.processName === 'string'
        ? caller.processName
        : '';

  const canonical = JSON.stringify({
    binaryIdentity,
    pid: String(caller.pid),
    processName: caller.processName ?? '',
    transport: caller.transport,
    userIdentity,
  });

  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}
