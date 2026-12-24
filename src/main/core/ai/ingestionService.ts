import * as crypto from 'crypto';
import type { VaultEntry } from '../types';
import type { AiOrchestrator } from './orchestrator';
import { isolateUntrustedInput } from './promptIsolation';
import { AiSecurityError, type IngestedEntryDraft } from './types';

export const INGEST_SCHEMA_ID = 'IngestedEntryDraft.v1';
export const DEFAULT_MAX_INPUT_BYTES = 256 * 1024;
export const DEFAULT_MAX_SESSIONS = 32;
export const DEFAULT_SESSION_TTL_MS = 15 * 60 * 1000;

export const VALID_INGEST_ENTRY_TYPES = [
  'login',
  'note',
  'api_credential',
  'key',
] as const;

export type IngestEntryType = (typeof VALID_INGEST_ENTRY_TYPES)[number];
export type IngestParseSource = 'local-llm' | 'heuristic';

export interface IngestParseResult {
  draft: IngestedEntryDraft;
  source: IngestParseSource;
  sessionId: string;
}

export interface IngestApproveResult {
  saved: boolean;
  path: string;
  entryId: string;
  warnings: string[];
  source: IngestParseSource;
}

export interface IngestionServiceOptions {
  aiOrchestrator?: AiOrchestrator;
  maxInputBytes?: number;
  maxSessions?: number;
  sessionTtlMs?: number;
}

interface IngestSessionRecord {
  rawBuffer: Buffer;
  draft: IngestedEntryDraft;
  source: IngestParseSource;
  createdAt: number;
  vaultId?: string;
}

const VALID_TYPE_SET = new Set<string>(VALID_INGEST_ENTRY_TYPES);

const FORBIDDEN_METADATA_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  'ipc',
  'ipcchannel',
  'invoke',
  'exec',
  'command',
  'shell',
  'action',
  'system_prompt',
  'systemprompt',
  'allow_raw_read',
  'brokerable',
  'policy',
]);

const GENERIC_EMAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'yahoo.com',
  'icloud.com',
  'me.com',
  'proton.me',
  'protonmail.com',
  'fastmail.com',
  'aol.com',
]);

const OTPAUTH_URI_RE = /\botpauth:\/\/(?:totp|hotp)\/[^\s"'<>)\]]+/i;
const HTTP_URL_RE = /\bhttps?:\/\/[^\s"'<>)\]]+/gi;
const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)\b/g;
const PEM_KEY_RE =
  /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK|OPENSSH PRIVATE KEY)-----/i;
const AGE_SECRET_KEY_RE = /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/i;
const ENV_LINE_RE = /^(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=\s*(.*)$/;
const DANGEROUS_URI_SCHEME_RE = /^(?:javascript|data|file|vbscript):/i;
const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/g;

const EXPIRATION_LINE_RE =
  /\b(?:expir(?:es|ation|y)(?:\s+(?:date|on|at))?|valid\s+(?:until|thru|through)|renewal(?:\s+date)?|exp)\s*[:=-]\s*([^\r\n,;]{4,40})/i;
const ISO_DATE_RE = /\b(20\d{2}-\d{2}-\d{2})\b/;
const SLASH_DATE_RE = /\b(\d{1,2}\/\d{1,2}\/20\d{2})\b/;
const NAMED_MONTH_DATE_RE =
  /\b((?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+20\d{2})\b/i;

const RECOVERY_KEYWORDS_RE =
  /\b(?:recovery\s+codes?|backup\s+codes?|emergency\s+codes?|one[- ]time\s+codes?|scratch\s+codes?|2fa\s+backup|mfa\s+backup)\b/i;
const RECOVERY_CODE_LINE_RE =
  /^\s*(?:[-*•]|\d+[.)])?\s*[A-Za-z0-9]{4,6}[- ][A-Za-z0-9]{4,6}(?:[- ][A-Za-z0-9]{4,6}){0,2}\s*$/;

const WIFI_KEYWORDS_RE = /\b(?:ssid|wi[- ]?fi|wpa[23]?|router|network\s+name|wireless\s+key)\b/i;
const API_TOKEN_VALUE_RE =
  /\b(?:sk-[a-zA-Z0-9_-]{16,}|gh[pousr]_[a-zA-Z0-9]{16,}|github_pat_[a-zA-Z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{16,}|AIza[0-9A-Za-z_-]{20,}|glpat-[a-zA-Z0-9_-]{16,})\b/;

const ENV_SERVICE_PREFIX_SKIP = new Set([
  'APP',
  'ENV',
  'NODE',
  'NEXT',
  'VITE',
  'REACT',
  'PUBLIC',
  'PRIVATE',
  'SECRET',
  'API',
  'AUTH',
  'SERVICE',
  'SERVER',
  'CLIENT',
  'PORT',
  'HOST',
  'URL',
  'DB',
  'DATABASE',
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function stripControlChars(value: string): string {
  return value.replace(CONTROL_CHARS_RE, '');
}

function slugify(value: string, maxLen = 40): string {
  return stripControlChars(value)
    .toLowerCase()
    .replace(/^www\./, '')
    .replace(/[^a-z0-9.-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/-{2,}/g, '-')
    .slice(0, maxLen)
    .replace(/^-+|-+$/g, '');
}

export function sanitizeVaultPath(rawPath: string): string {
  if (typeof rawPath !== 'string') return '';
  const cleaned = stripControlChars(rawPath)
    .replace(/\\/g, '/')
    .replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '')
    .replace(DANGEROUS_URI_SCHEME_RE, '')
    .trim();

  const segments = cleaned
    .split('/')
    .map((seg) => seg.trim())
    .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..')
    .map((seg) =>
      seg
        .replace(/[^a-zA-Z0-9._@-]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 64)
    )
    .filter(Boolean);

  return segments.slice(0, 6).join('/');
}

function sanitizeMetadataKey(rawKey: string): string | null {
  if (typeof rawKey !== 'string') return null;
  const cleaned = stripControlChars(rawKey)
    .trim()
    .replace(/[^a-zA-Z0-9_.-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 48);
  if (!cleaned) return null;
  if (FORBIDDEN_METADATA_KEYS.has(cleaned.toLowerCase())) return null;
  return cleaned;
}

function sanitizeMetadataValue(key: string, rawVal: unknown): string | null {
  if (rawVal === null || rawVal === undefined) return null;
  if (typeof rawVal !== 'string' && typeof rawVal !== 'number' && typeof rawVal !== 'boolean') {
    return null;
  }
  let value = stripControlChars(String(rawVal)).trim();
  if (!value) return null;
  if (DANGEROUS_URI_SCHEME_RE.test(value)) {
    return null;
  }
  // Never store non-otpauth values under totpUri if they try to sneak another scheme
  if (key.toLowerCase() === 'totp' || key.toLowerCase() === 'totpuri') {
    if (!/^otpauth:\/\/(?:totp|hotp)\//i.test(value)) {
      return null;
    }
  }
  if (value.length > 2048) {
    value = value.slice(0, 2048);
  }
  return value;
}

function sanitizeTags(rawTags: unknown): string[] {
  if (!Array.isArray(rawTags)) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of rawTags) {
    if (typeof item !== 'string') continue;
    const tag = slugify(item, 32);
    if (!tag || seen.has(tag)) continue;
    seen.add(tag);
    result.push(tag);
    if (result.length >= 16) break;
  }
  return result;
}

function sanitizeWarnings(rawWarnings: unknown): string[] {
  if (!Array.isArray(rawWarnings)) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of rawWarnings) {
    if (typeof item !== 'string') continue;
    const cleaned = stripControlChars(item)
      .toLowerCase()
      .trim()
      .replace(/[^a-z0-9_:-]+/g, '_')
      .slice(0, 48);
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    result.push(cleaned);
    if (result.length >= 16) break;
  }
  return result;
}

function normalizeHostname(raw: string): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase().replace(/^www\./, '');
  if (!trimmed || !/^[a-z0-9.-]+\.[a-z]{2,63}$/.test(trimmed)) return null;
  return trimmed;
}

function extractDomainsFromText(text: string): string[] {
  const domains = new Set<string>();

  const urls = text.match(HTTP_URL_RE) ?? [];
  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      const host = normalizeHostname(parsed.hostname);
      if (host) domains.add(host);
    } catch {
      // Ignore malformed URLs
    }
  }

  let emailMatch: RegExpExecArray | null;
  EMAIL_RE.lastIndex = 0;
  while ((emailMatch = EMAIL_RE.exec(text)) !== null) {
    const emailDomain = normalizeHostname(emailMatch[1]);
    if (emailDomain && !GENERIC_EMAIL_DOMAINS.has(emailDomain)) {
      domains.add(emailDomain);
    }
  }

  return Array.from(domains);
}

function extractEmailsFromText(text: string): string[] {
  const seen = new Set<string>();
  const results: string[] = [];
  const matches = text.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b/g) ?? [];
  for (const m of matches) {
    const lower = m.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      results.push(m);
    }
  }
  return results;
}

function extractExpirationDate(text: string): string | null {
  const labeled = text.match(EXPIRATION_LINE_RE);
  if (labeled?.[1]) {
    const candidate = stripControlChars(labeled[1]).trim().replace(/[.\s]+$/, '');
    const iso = candidate.match(ISO_DATE_RE);
    if (iso) return iso[1];
    const slash = candidate.match(SLASH_DATE_RE);
    if (slash) return slash[1];
    const named = candidate.match(NAMED_MONTH_DATE_RE);
    if (named) return named[1];
    if (candidate.length >= 4 && candidate.length <= 32) return candidate;
  }

  // Also check explicit JSON-style expiration keys
  const jsonExp = text.match(
    /"(?:expires|expires_at|expiresAt|expiration|expiration_date|valid_until)"\s*:\s*"([^"]{4,40})"/i
  );
  if (jsonExp?.[1]) {
    return stripControlChars(jsonExp[1]).trim();
  }

  return null;
}

function extractTotpUri(text: string): string | null {
  const match = text.match(OTPAUTH_URI_RE);
  if (!match) return null;
  // Trim trailing punctuation that might come from prose/JSON quotes
  return match[0].replace(/[.,;:'"]+$/, '');
}

function parseTotpLabel(uri: string): { issuer?: string; account?: string } {
  try {
    const parsed = new URL(uri);
    const issuerParam = parsed.searchParams.get('issuer')?.trim() || undefined;
    const rawLabel = decodeURIComponent(parsed.pathname.replace(/^\/+/, '')).trim();
    if (!rawLabel) return { issuer: issuerParam };
    const colonIdx = rawLabel.indexOf(':');
    if (colonIdx !== -1) {
      const labelIssuer = rawLabel.slice(0, colonIdx).trim();
      const account = rawLabel.slice(colonIdx + 1).trim();
      return {
        issuer: issuerParam || labelIssuer || undefined,
        account: account || undefined,
      };
    }
    return { issuer: issuerParam, account: rawLabel || undefined };
  } catch {
    return {};
  }
}

export function detectRecoveryCodes(text: string): boolean {
  if (RECOVERY_KEYWORDS_RE.test(text)) {
    return true;
  }
  const lines = text.split(/\r?\n/);
  let matchingLines = 0;
  for (const line of lines) {
    if (RECOVERY_CODE_LINE_RE.test(line)) {
      matchingLines++;
      if (matchingLines >= 4) return true;
    }
  }
  return false;
}

export function detectDuplicateDomain(
  domains: readonly string[],
  existingPaths: readonly string[]
): boolean {
  if (!domains.length || !existingPaths.length) return false;

  const normalizedPaths = existingPaths
    .map((p) => p.toLowerCase().trim())
    .filter(Boolean);

  for (const rawDomain of domains) {
    const domain = normalizeHostname(rawDomain) ?? rawDomain.toLowerCase().trim();
    if (!domain || domain.length < 4) continue;
    const parts = domain.split('.');
    const baseLabel = parts.length >= 2 ? parts[parts.length - 2] : parts[0];

    for (const existing of normalizedPaths) {
      if (existing.includes(domain)) {
        return true;
      }
      if (baseLabel && baseLabel.length >= 4) {
        const segments = existing.split(/[/_.-]+/).filter(Boolean);
        if (segments.includes(baseLabel)) {
          return true;
        }
      }
    }
  }
  return false;
}

function unquoteEnvValue(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1);
  }
  // Strip inline comment only when unquoted and preceded by whitespace
  const commentIdx = trimmed.search(/\s+#/);
  return commentIdx !== -1 ? trimmed.slice(0, commentIdx).trim() : trimmed;
}

function parseEnvEntries(text: string): Array<{ key: string; value: string }> {
  const lines = text.split(/\r?\n/);
  const entries: Array<{ key: string; value: string }> = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = line.match(ENV_LINE_RE);
    if (!match) continue;
    const key = match[1];
    const value = unquoteEnvValue(match[2]);
    entries.push({ key, value });
  }
  return entries;
}

function inferServiceFromEnvKeys(entries: ReadonlyArray<{ key: string; value: string }>): string | null {
  for (const { key } of entries) {
    const tokens = key.split('_').filter(Boolean);
    if (tokens.length >= 2 && !ENV_SERVICE_PREFIX_SKIP.has(tokens[0])) {
      return slugify(tokens[0], 32);
    }
  }
  return null;
}

function addWarning(warnings: string[], code: string): void {
  if (!warnings.includes(code)) {
    warnings.push(code);
  }
}

function applyDeterministicWarnings(
  draft: IngestedEntryDraft,
  rawText: string,
  existingPaths: readonly string[]
): IngestedEntryDraft {
  const warnings = [...draft.warnings];
  const candidateDomains = new Set<string>(extractDomainsFromText(rawText));

  for (const [k, v] of Object.entries(draft.metadata)) {
    const lowerKey = k.toLowerCase();
    if (
      lowerKey === 'domain' ||
      lowerKey === 'url' ||
      lowerKey === 'host' ||
      lowerKey === 'hostname' ||
      lowerKey === 'website' ||
      lowerKey === 'login_url'
    ) {
      for (const d of extractDomainsFromText(v)) {
        candidateDomains.add(d);
      }
      const bare = normalizeHostname(v);
      if (bare) candidateDomains.add(bare);
    }
    if (lowerKey === 'email' || lowerKey === 'client_email' || lowerKey === 'username') {
      for (const d of extractDomainsFromText(v)) {
        candidateDomains.add(d);
      }
    }
  }

  if (detectDuplicateDomain(Array.from(candidateDomains), existingPaths)) {
    addWarning(warnings, 'duplicate_domain_detected');
  }
  if (detectRecoveryCodes(rawText)) {
    addWarning(warnings, 'contains_recovery_codes');
  }
  if (PEM_KEY_RE.test(rawText) || AGE_SECRET_KEY_RE.test(rawText)) {
    addWarning(warnings, 'contains_private_key');
  }
  if (OTPAUTH_URI_RE.test(rawText)) {
    addWarning(warnings, 'contains_totp_seed');
  }

  return {
    ...draft,
    warnings,
  };
}

/**
 * Determines whether pasted text looks like an unstructured/multi-line payload
 * suitable for Drop Anything In ingestion rather than a normal single-line secret search.
 */
export function isUnstructuredPaste(text: string): boolean {
  if (typeof text !== 'string') return false;
  const normalized = text.replace(/\r\n?/g, '\n').trim();
  if (!normalized) return false;

  // Keep QuickAccess slash commands on the fast deterministic command path when single-line.
  const lines = normalized
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length === 1) {
    const line = lines[0];
    if (line.startsWith('/')) return false;
    if (OTPAUTH_URI_RE.test(line)) return true;
    if (PEM_KEY_RE.test(line) || AGE_SECRET_KEY_RE.test(line)) return true;
    if (API_TOKEN_VALUE_RE.test(line)) return true;

    // Single-line JSON credentials / service account object
    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const parsed = JSON.parse(line);
        if (isPlainObject(parsed)) {
          const keys = Object.keys(parsed).map((k) => k.toLowerCase());
          const credKeyHit = keys.some((k) =>
            [
              'private_key',
              'client_email',
              'client_secret',
              'api_key',
              'apikey',
              'access_token',
              'refresh_token',
              'password',
              'secret',
              'token',
              'type',
            ].includes(k)
          );
          if (credKeyHit) return true;
        }
      } catch {
        // Not valid JSON; continue checks
      }
    }

    // Single-line .env KEY=VALUE assignment
    const envMatch = line.match(ENV_LINE_RE);
    if (envMatch && unquoteEnvValue(envMatch[2]).length >= 4) {
      return true;
    }

    // Very long unstructured single line with structured delimiters
    if (line.length >= 180 && (line.includes('=') || line.includes(':') || line.includes('@'))) {
      return true;
    }

    return false;
  }

  // Multi-line payload checks
  if (lines.length >= 3) return true;
  if (normalized.length >= 48) return true;
  if (OTPAUTH_URI_RE.test(normalized)) return true;
  if (PEM_KEY_RE.test(normalized) || AGE_SECRET_KEY_RE.test(normalized)) return true;
  if (detectRecoveryCodes(normalized)) return true;
  if (WIFI_KEYWORDS_RE.test(normalized)) return true;
  if (parseEnvEntries(normalized).length >= 1) return true;
  if (normalized.includes('{') && normalized.includes('}')) return true;
  if (lines.some((l) => /[:=]\s*\S+/.test(l))) return true;
  if (extractEmailsFromText(normalized).length > 0) return true;
  if (extractDomainsFromText(normalized).length > 0) return true;

  return false;
}

/**
 * Validates and strictly rebuilds an IngestedEntryDraft from untrusted/LLM output.
 * Drops any unknown or forbidden properties so prompt injections cannot smuggle
 * executable directives or IPC mutation fields into the renderer or vault.
 */
export function validateAndSanitizeDraft(
  raw: unknown,
  existingPaths: readonly string[] = [],
  rawTextForChecks = ''
): IngestedEntryDraft | null {
  if (!isPlainObject(raw)) return null;

  const rawType = typeof raw.type === 'string' ? raw.type.trim().toLowerCase() : '';
  if (!VALID_TYPE_SET.has(rawType)) {
    return null;
  }
  const type = rawType as IngestEntryType;

  const path = typeof raw.path === 'string' ? sanitizeVaultPath(raw.path) : '';
  if (!path) {
    return null;
  }

  const tags = sanitizeTags(raw.tags);

  const metadata: Record<string, string> = {};
  if (isPlainObject(raw.metadata)) {
    let count = 0;
    for (const [k, v] of Object.entries(raw.metadata)) {
      if (count >= 32) break;
      const safeKey = sanitizeMetadataKey(k);
      if (!safeKey) continue;
      const safeVal = sanitizeMetadataValue(safeKey, v);
      if (safeVal === null) continue;
      metadata[safeKey] = safeVal;
      count++;
    }
  }

  // Ensure valid otpauth URI extracted from raw input is preserved when LLM omits it
  if (rawTextForChecks && !metadata.totp && !metadata.totpUri) {
    const uri = extractTotpUri(rawTextForChecks);
    if (uri) metadata.totp = uri;
  }

  const body =
    typeof raw.body === 'string'
      ? raw.body.replace(/\u0000/g, '').slice(0, 65536)
      : '';

  const rawConfidence = typeof raw.confidence === 'number' ? raw.confidence : Number.NaN;
  const confidence = Number.isFinite(rawConfidence)
    ? Math.max(0, Math.min(1, Number(rawConfidence.toFixed(2))))
    : 0.7;

  const warnings = sanitizeWarnings(raw.warnings);

  const draft: IngestedEntryDraft = {
    path,
    type,
    tags,
    metadata,
    body,
    confidence,
    warnings,
  };

  return applyDeterministicWarnings(draft, rawTextForChecks, existingPaths);
}

/**
 * Deterministic local heuristic parser used when LocalRuntimeProvider is disabled,
 * unavailable, or fails validation. Never performs network calls.
 */
export function parseWithHeuristics(
  rawText: string,
  existingPaths: readonly string[] = []
): IngestedEntryDraft {
  const normalized = rawText.replace(/\r\n?/g, '\n').trim();
  const metadata: Record<string, string> = {};
  const tags: string[] = [];
  const warnings: string[] = [];

  const pushTag = (t: string) => {
    const clean = slugify(t, 32);
    if (clean && !tags.includes(clean) && tags.length < 16) {
      tags.push(clean);
    }
  };

  const totpUri = extractTotpUri(normalized);
  const totpLabel = totpUri ? parseTotpLabel(totpUri) : {};
  const urls = normalized.match(HTTP_URL_RE) ?? [];
  const domains = extractDomainsFromText(normalized);
  const emails = extractEmailsFromText(normalized);
  const expiration = extractExpirationDate(normalized);
  const hasPem = PEM_KEY_RE.test(normalized) || AGE_SECRET_KEY_RE.test(normalized);
  const hasRecovery = detectRecoveryCodes(normalized);
  const isWifi = WIFI_KEYWORDS_RE.test(normalized);

  if (totpUri) {
    metadata.totp = totpUri;
    pushTag('2fa');
    pushTag('totp');
  }
  if (expiration) {
    metadata.expires_at = expiration;
  }
  if (urls[0]) {
    const firstUrl = urls[0].replace(/[.,;:'"]+$/, '');
    if (!DANGEROUS_URI_SCHEME_RE.test(firstUrl)) {
      metadata.url = firstUrl;
    }
  }
  if (domains[0]) {
    metadata.domain = domains[0];
  }
  if (emails[0]) {
    metadata.email = emails[0];
  }

  let type: IngestEntryType = 'note';
  let suggestedPath = 'notes/imported-entry';
  let confidence = 0.58;

  // 1) Try JSON credentials / cloud service account
  let parsedJson: Record<string, unknown> | null = null;
  if (normalized.startsWith('{') && normalized.endsWith('}')) {
    try {
      const candidate = JSON.parse(normalized);
      if (isPlainObject(candidate)) parsedJson = candidate;
    } catch {
      parsedJson = null;
    }
  }

  if (parsedJson) {
    pushTag('json');
    const isServiceAccount =
      parsedJson.type === 'service_account' ||
      (typeof parsedJson.client_email === 'string' && typeof parsedJson.private_key === 'string');

    for (const [k, v] of Object.entries(parsedJson)) {
      const safeKey = sanitizeMetadataKey(k);
      if (!safeKey) continue;
      // Avoid cramming giant PEM private key blobs into metadata chips; keep full JSON in body.
      if (safeKey.toLowerCase() === 'private_key' && typeof v === 'string' && v.includes('BEGIN ')) {
        continue;
      }
      const safeVal = sanitizeMetadataValue(safeKey, v);
      if (safeVal !== null && Object.keys(metadata).length < 24) {
        metadata[safeKey] = safeVal;
      }
    }

    if (isServiceAccount) {
      type = 'key';
      pushTag('service-account');
      const projectId =
        typeof parsedJson.project_id === 'string' ? slugify(parsedJson.project_id, 36) : '';
      const clientEmail =
        typeof parsedJson.client_email === 'string' ? parsedJson.client_email : '';
      if (clientEmail.includes('gserviceaccount.com')) {
        pushTag('gcp');
      }
      const fallbackName = clientEmail ? slugify(clientEmail.split('@')[0], 32) : 'service-account';
      suggestedPath = `keys/${projectId || fallbackName}`;
      confidence = 0.92;
      if (typeof parsedJson.private_key === 'string' && parsedJson.private_key.includes('BEGIN ')) {
        addWarning(warnings, 'contains_private_key');
      }
    } else {
      const keysLower = Object.keys(parsedJson).map((k) => k.toLowerCase());
      const hasPrivKeyField = keysLower.some((k) => k.includes('private_key') || k === 'privatekey');
      const hasApiField = keysLower.some((k) =>
        /(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|secret)/.test(k)
      );
      const hasLoginField = keysLower.some((k) => k === 'password' || k === 'username' || k === 'email');

      if (hasPrivKeyField || hasPem) {
        type = 'key';
        suggestedPath = `keys/${slugify(domains[0] || 'json-key')}`;
        confidence = 0.82;
      } else if (hasApiField) {
        type = 'api_credential';
        pushTag('api');
        const nameHint =
          (typeof parsedJson.service === 'string' && slugify(parsedJson.service)) ||
          (typeof parsedJson.name === 'string' && slugify(parsedJson.name)) ||
          slugify(domains[0] || 'api-credential');
        suggestedPath = `api/${nameHint || 'credential'}`;
        confidence = 0.84;
      } else if (hasLoginField) {
        type = 'login';
        suggestedPath = `logins/${slugify(domains[0] || emails[0]?.split('@')[0] || 'login')}`;
        confidence = 0.78;
      } else {
        type = 'note';
        suggestedPath = `notes/${slugify(domains[0] || 'json-note')}`;
        confidence = 0.6;
      }
    }
  } else {
    // 2) Try .env KEY=VALUE lines
    const envEntries = parseEnvEntries(normalized);
    if (envEntries.length > 0) {
      pushTag('env');
      for (const { key, value } of envEntries) {
        const safeKey = sanitizeMetadataKey(key);
        const safeVal = safeKey ? sanitizeMetadataValue(safeKey, value) : null;
        if (safeKey && safeVal !== null && Object.keys(metadata).length < 28) {
          metadata[safeKey] = safeVal;
        }
        if (/^(?:.*_)?(?:URL|URI|HOST|ENDPOINT)$/i.test(key) && !metadata.url && /^https?:\/\//i.test(value)) {
          metadata.url = value;
        }
      }

      const envService =
        inferServiceFromEnvKeys(envEntries) ||
        (domains[0] ? slugify(domains[0].split('.')[0], 32) : '') ||
        'service';
      pushTag(envService);

      const keysCombined = envEntries.map((e) => e.key).join(' ');
      if (hasPem || /PRIVATE_KEY/i.test(keysCombined)) {
        type = 'key';
        suggestedPath = `keys/${envService}`;
        confidence = 0.86;
      } else if (/(?:API_KEY|SECRET|TOKEN|ACCESS_KEY|CLIENT_SECRET|DSN|WEBHOOK|_KEY\b)/i.test(keysCombined)) {
        type = 'api_credential';
        pushTag('api');
        suggestedPath = `api/${envService}`;
        confidence = 0.85;
      } else if (/(?:PASS|USER|EMAIL|LOGIN)/i.test(keysCombined)) {
        type = 'login';
        suggestedPath = `logins/${envService}`;
        confidence = 0.78;
      } else {
        type = 'note';
        suggestedPath = `notes/${envService}-env`;
        confidence = 0.68;
      }
    } else if (hasPem) {
      // 3) Raw PEM / age private key block
      type = 'key';
      pushTag('key');
      if (AGE_SECRET_KEY_RE.test(normalized)) {
        pushTag('age');
      }
      suggestedPath = `keys/${slugify(domains[0] || 'private-key')}`;
      confidence = 0.88;
      addWarning(warnings, 'contains_private_key');
    } else if (hasRecovery) {
      // 4) Recovery / backup codes block
      type = 'note';
      pushTag('recovery-codes');
      pushTag('2fa');
      const serviceSlug = slugify(
        totpLabel.issuer || (domains[0] ? domains[0].split('.')[0] : '') || 'account',
        32
      );
      suggestedPath = `notes/${serviceSlug}-recovery-codes`;
      confidence = 0.86;
      addWarning(warnings, 'contains_recovery_codes');
    } else if (isWifi) {
      // 5) Router sticker / Wi-Fi OCR text
      pushTag('wifi');
      pushTag('router');
      const ssidMatch = normalized.match(/\b(?:ssid|network(?:\s+name)?)\s*[:=-]\s*([^\r\n]+)/i);
      const wifiPwdMatch = normalized.match(
        /\b(?:wi[- ]?fi\s+password|wpa[23]?\s*(?:key|pass(?:word)?)?|pass(?:word|key)?|key)\s*[:=-]\s*([^\r\n]+)/i
      );
      const adminUserMatch = normalized.match(/\b(?:admin\s+)?(?:user(?:name)?|login)\s*[:=-]\s*([^\r\n]+)/i);
      const macMatch = normalized.match(/\bmac(?:\s+address)?\s*[:=-]\s*([0-9a-fA-F:.-]{11,17})/i);
      const serialMatch = normalized.match(/\b(?:serial|s\/n)\s*[:=-]\s*([^\r\n]+)/i);

      if (ssidMatch?.[1]) metadata.ssid = ssidMatch[1].trim();
      if (wifiPwdMatch?.[1]) metadata.password = wifiPwdMatch[1].trim();
      if (adminUserMatch?.[1]) metadata.username = adminUserMatch[1].trim();
      if (macMatch?.[1]) metadata.mac = macMatch[1].trim();
      if (serialMatch?.[1]) metadata.serial = serialMatch[1].trim();

      type = metadata.username || metadata.url ? 'login' : 'note';
      const wifiSlug = slugify(metadata.ssid || 'home-router', 32);
      suggestedPath = `wifi/${wifiSlug || 'router'}`;
      confidence = 0.8;
    } else {
      // 6) Onboarding email / otpauth URI / general credential note
      const userLine = normalized.match(
        /\b(?:username|user|login(?:\s+id)?|account)\s*[:=-]\s*([^\r\n]+)/i
      );
      const pwdLine = normalized.match(
        /\b(?:temporary\s+password|temp\s+password|password|passcode|passwd|pin)\s*[:=-]\s*([^\r\n]+)/i
      );
      const apiLine = normalized.match(
        /\b(?:api\s*key|access\s*token|auth\s*token|bearer\s*token|token|client\s*secret)\s*[:=-]\s*([^\r\n]+)/i
      );
      const apiTokenMatch = normalized.match(API_TOKEN_VALUE_RE);

      if (userLine?.[1]) {
        metadata.username = userLine[1].trim();
      } else if (totpLabel.account && !metadata.username) {
        metadata.username = totpLabel.account;
      } else if (emails[0] && !metadata.username) {
        metadata.username = emails[0];
      }

      if (pwdLine?.[1]) {
        metadata.password = pwdLine[1].trim();
      }
      if (apiLine?.[1]) {
        metadata.api_key = apiLine[1].trim();
      } else if (apiTokenMatch?.[0]) {
        metadata.api_key = apiTokenMatch[0];
      }

      if (totpUri && !domains[0] && !metadata.password && !metadata.api_key) {
        type = 'login';
        const issuerSlug = slugify(totpLabel.issuer || 'totp', 32);
        const acctSlug = slugify((totpLabel.account || '').split('@')[0], 28);
        suggestedPath = acctSlug ? `logins/${issuerSlug}/${acctSlug}` : `logins/${issuerSlug}`;
        confidence = 0.84;
      } else if (metadata.api_key || apiTokenMatch) {
        type = 'api_credential';
        pushTag('api');
        const svcSlug = slugify(
          totpLabel.issuer || (domains[0] ? domains[0].split('.')[0] : '') || 'credential',
          32
        );
        suggestedPath = `api/${svcSlug || 'credential'}`;
        confidence = 0.8;
      } else if (metadata.password || metadata.username || metadata.url || totpUri) {
        type = 'login';
        const domainSlug = slugify(
          totpLabel.issuer || domains[0] || (emails[0] ? emails[0].split('@')[0] : '') || 'account',
          36
        );
        const userSlug = metadata.username
          ? slugify(metadata.username.split('@')[0], 24)
          : '';
        suggestedPath =
          userSlug && userSlug !== domainSlug
            ? `logins/${domainSlug}/${userSlug}`
            : `logins/${domainSlug || 'account'}`;
        confidence = metadata.password || totpUri ? 0.78 : 0.65;
      } else {
        type = 'note';
        const firstLine = normalized.split('\n')[0] || 'imported-note';
        const titleSlug = slugify(firstLine.slice(0, 36), 32) || 'imported-note';
        suggestedPath = `notes/${titleSlug}`;
        confidence = 0.52;
      }
    }
  }

  const finalPath = sanitizeVaultPath(suggestedPath) || 'notes/imported-entry';
  const draft: IngestedEntryDraft = {
    path: finalPath,
    type,
    tags,
    metadata,
    body: normalized.slice(0, 65536),
    confidence,
    warnings,
  };

  return applyDeterministicWarnings(draft, normalized, existingPaths);
}

/**
 * Converts an approved IngestedEntryDraft into a VaultEntry suitable for VaultBackend.put().
 */
export function buildVaultEntryFromDraft(rawDraft: IngestedEntryDraft): VaultEntry {
  const draft = validateAndSanitizeDraft(rawDraft);
  if (!draft) {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Invalid ingestion draft.');
  }

  const getMetaCI = (names: readonly string[]): string | undefined => {
    for (const [key, val] of Object.entries(draft.metadata)) {
      if (names.includes(key.toLowerCase()) && val) {
        return val;
      }
    }
    return undefined;
  };

  let secret = '';
  if (draft.type === 'login') {
    secret = getMetaCI(['password', 'pass', 'wifi_password', 'pin', 'secret']) ?? '';
  } else if (draft.type === 'api_credential') {
    secret =
      getMetaCI([
        'api_key',
        'apikey',
        'access_token',
        'token',
        'client_secret',
        'secret',
        'openai_api_key',
        'stripe_secret_key',
      ]) ??
      Object.entries(draft.metadata).find(([k, v]) =>
        /(?:api_key|secret|token|key)/i.test(k) && v.length >= 6
      )?.[1] ??
      '';
  } else if (draft.type === 'key') {
    secret = draft.body || getMetaCI(['private_key', 'secret', 'key']) || '';
  }

  const rawTotp = getMetaCI(['totpuri', 'totp', 'otp']);
  const totpUri = rawTotp && /^otpauth:\/\/(?:totp|hotp)\//i.test(rawTotp) ? rawTotp : undefined;

  return {
    id: draft.path,
    path: draft.path,
    type: draft.type,
    tags: [...draft.tags],
    updatedAt: Date.now(),
    brokerable: false,
    secret,
    metadata: { ...draft.metadata },
    body: draft.body,
    ...(totpUri ? { totpUri } : {}),
  };
}

function buildIngestionSystemPrompt(existingPaths: readonly string[], systemGuard: string): string {
  const samplePaths = existingPaths.slice(0, 25).join(', ');
  return [
    'You extract structured vault entry drafts from pasted unstructured text.',
    'Return ONLY a single JSON object matching schema IngestedEntryDraft.v1 with these exact keys:',
    '- path: string (slash-delimited logical vault path like "logins/github.com/alice", "api/stripe", "keys/gcp-prod", or "notes/recovery-codes")',
    '- type: "login" | "note" | "api_credential" | "key"',
    '- tags: string[] (short lowercase tags)',
    '- metadata: Record<string, string> (key-value pairs such as url, domain, username, email, password, api_key, totp, expires_at)',
    '- body: string (clean preserved note/payload body)',
    '- confidence: number between 0 and 1',
    '- warnings: string[] (codes like "duplicate_domain_detected", "contains_recovery_codes", "contains_private_key", "contains_totp_seed")',
    'Never include extra fields, commands, scripts, or tool calls.',
    samplePaths ? `Existing vault paths (for naming & duplicate check): ${samplePaths}` : '',
    systemGuard,
  ]
    .filter(Boolean)
    .join('\n');
}

/**
 * Manages Drop Anything In unstructured paste ingestion strictly on-device.
 *
 * Security invariants:
 * - Always calls AiOrchestrator with { tier: 1, capability: 'ingest_entry', allowCloud: false }.
 *   Cloud providers are strictly blocked.
 * - Wraps all pasted input via isolateUntrustedInput() and strips unknown/forbidden fields.
 * - Keeps raw pasted input in an in-RAM Buffer map and zeroizes (buffer.fill(0) + delete)
 *   on Approve, Cancel, expiration, eviction, and purgeAll().
 */
export class IngestionService {
  private readonly aiOrchestrator?: AiOrchestrator;
  private readonly maxInputBytes: number;
  private readonly maxSessions: number;
  private readonly sessionTtlMs: number;
  private readonly sessions = new Map<string, IngestSessionRecord>();

  constructor(options: IngestionServiceOptions = {}) {
    this.aiOrchestrator = options.aiOrchestrator;
    this.maxInputBytes = options.maxInputBytes ?? DEFAULT_MAX_INPUT_BYTES;
    this.maxSessions = options.maxSessions ?? DEFAULT_MAX_SESSIONS;
    this.sessionTtlMs = options.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  }

  private zeroizeAndDelete(sessionId: string): boolean {
    const record = this.sessions.get(sessionId);
    if (!record) return false;
    record.rawBuffer.fill(0);
    this.sessions.delete(sessionId);
    return true;
  }

  private evictExpiredAndOverflow(): void {
    const now = Date.now();
    for (const [id, record] of this.sessions.entries()) {
      if (now - record.createdAt >= this.sessionTtlMs) {
        record.rawBuffer.fill(0);
        this.sessions.delete(id);
      }
    }
    while (this.sessions.size >= this.maxSessions) {
      const oldestKey = this.sessions.keys().next().value;
      if (!oldestKey) break;
      this.zeroizeAndDelete(oldestKey);
    }
  }

  async parse(
    rawText: string,
    existingPaths: readonly string[] = [],
    vaultId?: string
  ): Promise<IngestParseResult> {
    if (typeof rawText !== 'string' || !rawText.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Ingestion input must be a non-empty string.');
    }

    const rawBuffer = Buffer.from(rawText, 'utf8');
    if (rawBuffer.byteLength > this.maxInputBytes) {
      rawBuffer.fill(0);
      throw new AiSecurityError(
        'INVALID_PAYLOAD',
        `Ingestion input exceeds maximum size of ${this.maxInputBytes} bytes.`
      );
    }

    this.evictExpiredAndOverflow();

    const safePaths = Array.isArray(existingPaths)
      ? existingPaths.filter((p): p is string => typeof p === 'string').slice(0, 500)
      : [];

    let draft: IngestedEntryDraft | null = null;
    let source: IngestParseSource = 'heuristic';

    if (this.aiOrchestrator) {
      const isolated = isolateUntrustedInput('paste_ingestion', rawBuffer.toString('utf8'));
      const systemPrompt = buildIngestionSystemPrompt(safePaths, isolated.systemGuard);

      try {
        // Hard invariant: Tier-1 local-only; cloud providers strictly blocked.
        const llmResponse = await this.aiOrchestrator.completeStructured<unknown>(
          systemPrompt,
          isolated.wrappedPayload,
          INGEST_SCHEMA_ID,
          {
            tier: 1,
            capability: 'ingest_entry',
            allowCloud: false,
          }
        );
        const validated = validateAndSanitizeDraft(
          llmResponse,
          safePaths,
          rawBuffer.toString('utf8')
        );
        if (validated) {
          draft = validated;
          source = 'local-llm';
        }
      } catch {
        // Fall back strictly to deterministic local heuristic parser on any
        // provider unavailability, cloud-block, timeout, or invalid LLM JSON.
        draft = null;
      }
    }

    if (!draft) {
      draft = parseWithHeuristics(rawBuffer.toString('utf8'), safePaths);
      source = 'heuristic';
    }

    const sessionId = crypto.randomBytes(16).toString('hex');
    this.sessions.set(sessionId, {
      rawBuffer,
      draft,
      source,
      createdAt: Date.now(),
      vaultId,
    });

    return {
      draft: {
        ...draft,
        tags: [...draft.tags],
        metadata: { ...draft.metadata },
        warnings: [...draft.warnings],
      },
      source,
      sessionId,
    };
  }

  async approve(
    sessionId: string,
    editedDraft: IngestedEntryDraft,
    saveEntry: (entry: VaultEntry, vaultId?: string) => Promise<void>
  ): Promise<IngestApproveResult> {
    if (typeof sessionId !== 'string' || !sessionId.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Invalid ingestion sessionId.');
    }

    const session = this.sessions.get(sessionId);
    if (!session) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Ingestion session not found or already closed.');
    }

    try {
      const validated = validateAndSanitizeDraft(editedDraft);
      if (!validated) {
        throw new AiSecurityError('INVALID_PAYLOAD', 'Edited ingestion draft is invalid.');
      }

      const entry = buildVaultEntryFromDraft(validated);
      await saveEntry(entry, session.vaultId);

      return {
        saved: true,
        path: entry.path,
        entryId: entry.id,
        warnings: [...validated.warnings],
        source: session.source,
      };
    } finally {
      this.zeroizeAndDelete(sessionId);
    }
  }

  cancel(sessionId: string): boolean {
    if (typeof sessionId !== 'string' || !sessionId.trim()) {
      return false;
    }
    return this.zeroizeAndDelete(sessionId);
  }

  purgeAll(): number {
    let count = 0;
    for (const record of this.sessions.values()) {
      record.rawBuffer.fill(0);
      count++;
    }
    this.sessions.clear();
    return count;
  }

  hasSession(sessionId: string): boolean {
    return this.sessions.has(sessionId);
  }

  getActiveSessionCount(): number {
    return this.sessions.size;
  }
}
