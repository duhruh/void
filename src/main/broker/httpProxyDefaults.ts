import type { ParsedOpaqueHandle, SecretScrubberLike } from './types';

export const DEFAULT_HEADER_TEMPLATE = 'Authorization: Bearer {{secret}}';
export const REDACTED_MARKER = '[REDACTED]';

const HANDLE_SCHEME = 'void://';
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const CRLF_OR_NUL_RE = /[\r\n\0]/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const QUERY_PARAM_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z\[\]]+$/;
const MAX_URI_DECODE_PASSES = 3;

function decodeIteratively(value: string, label: string, onDecoded: (decoded: string) => void): void {
  let current = value;
  for (let pass = 0; pass < MAX_URI_DECODE_PASSES; pass++) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      throw new Error(`Malformed URI encoding in ${label}.`);
    }
    if (next === current) {
      return;
    }
    onDecoded(next);
    current = next;
  }
  try {
    if (decodeURIComponent(current) !== current) {
      throw new Error(`Excessive URI encoding in ${label}.`);
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Excessive URI encoding')) {
      throw err;
    }
    throw new Error(`Malformed URI encoding in ${label}.`);
  }
}

function isInvalidVaultId(value: string): boolean {
  return (
    value.length === 0 ||
    value === '.' ||
    value === '..' ||
    /[\s/\\:?#]/.test(value) ||
    CONTROL_CHAR_RE.test(value)
  );
}

function isInvalidEntrySegment(segment: string): boolean {
  return (
    segment.length === 0 ||
    segment === '.' ||
    segment === '..' ||
    /[/\\:?#]/.test(segment) ||
    CONTROL_CHAR_RE.test(segment)
  );
}

/**
 * Fallback opaque handle parser used when PR #26's handles.ts is not injected.
 * Enforces canonical `void://<vaultId>/<entryId>` syntax and rejects traversal.
 */
export function defaultParseHandle(raw: string): ParsedOpaqueHandle {
  if (typeof raw !== 'string' || !raw.startsWith(HANDLE_SCHEME)) {
    throw new Error('Invalid handle: expected void://<vault>/<entry>.');
  }
  const remainder = raw.slice(HANDLE_SCHEME.length);
  const slashIndex = remainder.indexOf('/');
  if (slashIndex === -1) {
    throw new Error('Invalid handle: missing entry path.');
  }

  const vaultId = remainder.slice(0, slashIndex);
  const entryId = remainder.slice(slashIndex + 1);

  if (isInvalidVaultId(vaultId)) {
    throw new Error('Invalid handle: invalid vault ID.');
  }
  decodeIteratively(vaultId, 'vault ID', (decoded) => {
    if (isInvalidVaultId(decoded)) {
      throw new Error('Invalid handle: invalid vault ID.');
    }
  });

  if (
    entryId.length === 0 ||
    /[\\:?#]/.test(entryId) ||
    CONTROL_CHAR_RE.test(entryId) ||
    entryId.startsWith('/') ||
    entryId.endsWith('/')
  ) {
    throw new Error('Invalid handle: invalid entry path.');
  }

  const segments = entryId.split('/');
  for (const segment of segments) {
    if (isInvalidEntrySegment(segment)) {
      throw new Error('Invalid handle: invalid entry path segment.');
    }
    decodeIteratively(segment, 'entry path', (decoded) => {
      if (isInvalidEntrySegment(decoded)) {
        throw new Error('Invalid handle: path traversal detected in entry path.');
      }
    });
  }

  const canonical = `${HANDLE_SCHEME}${vaultId}/${entryId}`;
  return { raw, canonical, vaultId, entryId };
}

function normalizeHostname(raw: string): string {
  let host = raw.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  while (host.endsWith('.')) {
    host = host.slice(0, -1);
  }
  return host;
}

/**
 * Fallback hostname allowlist matcher used when PR #26's policy.ts is not injected.
 * Supports exact host matching (case-insensitive) and leading wildcard subdomains (`*.example.com`).
 * Bare `*`, schemes, paths, whitespace, and control characters are rejected.
 */
export function defaultIsHostAllowed(hostname: string, allowedHosts: string[]): boolean {
  if (typeof hostname !== 'string' || !Array.isArray(allowedHosts) || allowedHosts.length === 0) {
    return false;
  }
  const normalizedTarget = normalizeHostname(hostname);
  if (!normalizedTarget || /[\s/?#@:\\]/.test(hostname.replace(/[\[\]:]/g, (ch) => (normalizedTarget.includes(':') && (ch === '[' || ch === ']' || ch === ':') ? '' : ch)))) {
    return false;
  }

  for (const rawPattern of allowedHosts) {
    if (typeof rawPattern !== 'string') continue;
    const trimmed = rawPattern.trim().toLowerCase();
    if (!trimmed || trimmed === '*' || trimmed === '*.' || CONTROL_CHAR_RE.test(trimmed)) {
      continue;
    }
    // Reject URLs, ports/paths/query strings/userinfo in host patterns (allow bare IPv6 colons)
    if (/[\s/?#@\\]/.test(trimmed)) {
      continue;
    }
    if (trimmed.startsWith('*.')) {
      const suffix = normalizeHostname(trimmed.slice(2));
      if (!suffix || suffix.includes('*') || suffix.includes(':')) {
        continue;
      }
      if (normalizedTarget.endsWith(`.${suffix}`) && normalizedTarget.length > suffix.length + 1) {
        return true;
      }
    } else {
      if (trimmed.includes('*')) {
        continue;
      }
      const normalizedPattern = normalizeHostname(trimmed);
      if (normalizedPattern && normalizedTarget === normalizedPattern) {
        return true;
      }
    }
  }

  return false;
}

/**
 * Fallback header template parser/validator used when PR #26's policy.ts is not injected.
 * Default template: `Authorization: Bearer {{secret}}`.
 * Rejects CR/LF/NUL injection, invalid HTTP header names, and missing `{{secret}}` placeholder.
 */
export function defaultNormalizeHeaderTemplate(template?: string): { name: string; valueTemplate: string } {
  const raw = template === undefined || template.trim() === '' ? DEFAULT_HEADER_TEMPLATE : template;
  if (typeof raw !== 'string' || CRLF_OR_NUL_RE.test(raw)) {
    throw new Error('Invalid header template: control characters (CRLF/NUL) are not permitted.');
  }
  const colonIdx = raw.indexOf(':');
  if (colonIdx <= 0) {
    throw new Error('Invalid header template: expected "Header-Name: <value with {{secret}}>".');
  }
  const name = raw.slice(0, colonIdx).trim();
  const valueTemplate = raw.slice(colonIdx + 1).trim();

  if (!HEADER_NAME_RE.test(name)) {
    throw new Error('Invalid header template: header name contains illegal characters.');
  }
  if (!valueTemplate || !valueTemplate.includes('{{secret}}')) {
    throw new Error('Invalid header template: value template must include {{secret}} placeholder.');
  }
  if (CRLF_OR_NUL_RE.test(name) || CRLF_OR_NUL_RE.test(valueTemplate)) {
    throw new Error('Invalid header template: control characters (CRLF/NUL) are not permitted.');
  }

  return { name, valueTemplate };
}

export function defaultValidateQueryParamName(param: string | undefined): string {
  if (typeof param !== 'string') {
    throw new Error('Invalid query_param: must be a non-empty string for http_query mode.');
  }
  const trimmed = param.trim();
  if (!trimmed || CRLF_OR_NUL_RE.test(trimmed) || CONTROL_CHAR_RE.test(trimmed) || !QUERY_PARAM_RE.test(trimmed)) {
    throw new Error('Invalid query_param: parameter name contains illegal characters.');
  }
  return trimmed;
}

function replaceAllCount(input: string, needle: string, replacement: string): { text: string; count: number } {
  if (!needle || !input.includes(needle)) {
    return { text: input, count: 0 };
  }
  const parts = input.split(needle);
  return {
    text: parts.join(replacement),
    count: parts.length - 1,
  };
}

/**
 * Fallback response secret scrubber used when PR #26's scrubber.ts is not injected.
 * Scrubs raw, `encodeURIComponent`, standard `base64`, and `base64url` forms of each secret.
 */
export function defaultCreateScrubber(secrets: string[]): SecretScrubberLike {
  const needleSet = new Set<string>();
  for (const secret of secrets) {
    if (typeof secret !== 'string' || secret.length === 0) continue;
    needleSet.add(secret);
    needleSet.add(encodeURIComponent(secret));
    const buf = Buffer.from(secret, 'utf8');
    needleSet.add(buf.toString('base64'));
    needleSet.add(buf.toString('base64url'));
  }

  // Replace longer encodings first so partial substrings do not leave fragments behind.
  const needles = Array.from(needleSet).filter((n) => n.length > 0).sort((a, b) => b.length - a.length);

  const scrubString = (input: string): { text: string; replacements: number } => {
    if (typeof input !== 'string' || input.length === 0 || needles.length === 0) {
      return { text: input, replacements: 0 };
    }
    let text = input;
    let replacements = 0;
    for (const needle of needles) {
      const res = replaceAllCount(text, needle, REDACTED_MARKER);
      text = res.text;
      replacements += res.count;
    }
    return { text, replacements };
  };

  const scrubHeaders = (
    headers: Record<string, string | string[] | undefined>
  ): { headers: Record<string, string>; replacements: number } => {
    const out: Record<string, string> = {};
    let replacements = 0;
    for (const [rawName, rawValue] of Object.entries(headers)) {
      if (rawValue === undefined) continue;
      const joined = Array.isArray(rawValue) ? rawValue.join(', ') : String(rawValue);
      const scrubbedName = scrubString(rawName);
      const scrubbedValue = scrubString(joined);
      out[scrubbedName.text] = scrubbedValue.text;
      replacements += scrubbedName.replacements + scrubbedValue.replacements;
    }
    return { headers: out, replacements };
  };

  return { scrubString, scrubHeaders };
}
