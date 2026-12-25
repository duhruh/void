import { randomBytes } from 'crypto';
import * as fsPromises from 'fs/promises';
import * as path from 'path';
import { formatOpaqueHandle, parseOpaqueHandle } from '../broker/handles';
import {
  DEFAULT_LEASE_SECONDS,
  normalizeBrokerPolicy,
} from '../broker/policy';
import type { CanonicalBrokerPolicy } from '../broker/types';
import { PolicyViolationError } from '../core/errors';
import { generateCsprngPassword, type PasswordOptions } from '../core/pwgen';
import type {
  BrokerPolicy,
  VaultEntry,
  VaultEntrySummary,
} from '../core/types';

export const ALLOWED_ENV_TEMPLATE_FILENAMES = [
  '.env.example',
  '.env.sample',
  '.env.template',
] as const;

export const FORBIDDEN_ENV_FILENAMES = [
  '.env',
  '.env.local',
  '.env.production',
  '.env.development',
  '.env.test',
  '.env.staging',
  '.env.production.local',
  '.env.development.local',
  '.env.test.local',
] as const;

export const ENV_VOID_FILENAME = '.env.void';
export const DEFAULT_MCP_CONFIG_FILENAME = '.mcp.json';
export const ALLOWED_MCP_CONFIG_FILENAMES = [
  '.mcp.json',
  'mcp.json',
] as const;
export const VOID_MCP_SERVER_NAME = 'void-mcp';
export const VOID_MCP_COMMAND = 'void-mcp';

const ALLOWED_TEMPLATE_SET = new Set<string>(ALLOWED_ENV_TEMPLATE_FILENAMES);
const FORBIDDEN_ENV_SET = new Set<string>(FORBIDDEN_ENV_FILENAMES);
const ALLOWED_MCP_FILENAME_SET = new Set<string>(ALLOWED_MCP_CONFIG_FILENAMES);
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const SECRET_NAME_TOKENS = new Set([
  'key',
  'apikey',
  'secret',
  'token',
  'password',
  'passwd',
  'pwd',
  'credential',
  'credentials',
  'private',
  'auth',
  'jwt',
  'session',
  'signing',
  'salt',
  'webhook',
  'dsn',
  'cookie',
  'bearer',
  'pat',
  'clientsecret',
  'accesskey',
  'secretkey',
]);

const NON_SECRET_NAME_TOKENS = new Set([
  'port',
  'host',
  'hostname',
  'env',
  'nodeenv',
  'debug',
  'loglevel',
  'timezone',
  'tz',
  'locale',
  'lang',
  'region',
  'timeout',
  'retries',
  'feature',
]);

const URL_SECRET_KEYS = [
  'DATABASE_URL',
  'POSTGRES_URL',
  'MYSQL_URL',
  'REDIS_URL',
  'MONGO_URI',
  'MONGODB_URI',
  'AMQP_URL',
  'RABBITMQ_URL',
];

interface ProviderPolicyRule {
  prefixes: string[];
  allowedHosts: string[];
  injectMode: 'http_header' | 'env';
  headerTemplate?: string;
  maxLeaseSeconds?: number;
}

/**
 * Least-privilege prefix/name-based defaults for drafted BrokerPolicy rules.
 * Strictly zero wildcard hosts — every allowedHosts entry is an exact hostname.
 */
const PROVIDER_POLICY_RULES: readonly ProviderPolicyRule[] = [
  {
    prefixes: ['OPENAI_'],
    allowedHosts: ['api.openai.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['ANTHROPIC_'],
    allowedHosts: ['api.anthropic.com'],
    injectMode: 'http_header',
    headerTemplate: 'x-api-key: {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['STRIPE_'],
    allowedHosts: ['api.stripe.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['GITHUB_', 'GH_'],
    allowedHosts: ['api.github.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['SLACK_'],
    allowedHosts: ['slack.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['TWILIO_'],
    allowedHosts: ['api.twilio.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['SENDGRID_'],
    allowedHosts: ['api.sendgrid.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['RESEND_'],
    allowedHosts: ['api.resend.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['LINEAR_'],
    allowedHosts: ['api.linear.app'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['NOTION_'],
    allowedHosts: ['api.notion.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['CLOUDFLARE_', 'CF_'],
    allowedHosts: ['api.cloudflare.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['DISCORD_'],
    allowedHosts: ['discord.com'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bot {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['GEMINI_'],
    allowedHosts: ['generativelanguage.googleapis.com'],
    injectMode: 'http_header',
    headerTemplate: 'x-goog-api-key: {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['SENTRY_'],
    allowedHosts: ['sentry.io'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['DATADOG_', 'DD_'],
    allowedHosts: ['api.datadoghq.com'],
    injectMode: 'http_header',
    headerTemplate: 'DD-API-KEY: {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['POSTMARK_'],
    allowedHosts: ['api.postmarkapp.com'],
    injectMode: 'http_header',
    headerTemplate: 'X-Postmark-Server-Token: {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
  {
    prefixes: ['MAILGUN_'],
    allowedHosts: ['api.mailgun.net'],
    injectMode: 'http_header',
    headerTemplate: 'Authorization: Bearer {{secret}}',
    maxLeaseSeconds: DEFAULT_LEASE_SECONDS,
  },
];

export type RepoOnboardingVarAction = 'match_existing' | 'generate_new' | 'skip';

export interface ParsedEnvTemplateVar {
  key: string;
  hasExampleValue: boolean;
  isLikelySecret: boolean;
  comment?: string;
  lineNumber: number;
}

export interface VaultEntryMatchCandidate {
  vaultId: string;
  entryId: string;
  path: string;
  handle: string;
  score: number;
  reason: string;
}

export interface RepoOnboardingScannedVar extends ParsedEnvTemplateVar {
  matches: VaultEntryMatchCandidate[];
  suggestedAction: RepoOnboardingVarAction;
  suggestedVaultId: string;
  suggestedPath: string;
  suggestedHandle?: string;
}

export interface RepoOnboardingScanResult {
  dirPath: string;
  templateFile: string;
  templatePath: string;
  excludedFiles: string[];
  defaultVaultId: string;
  variables: RepoOnboardingScannedVar[];
  warnings: string[];
}

export interface RepoOnboardingVarMapping {
  key: string;
  action: RepoOnboardingVarAction;
  /** Required when action === 'match_existing'. */
  existingHandle?: string;
  /** Required when action === 'generate_new'. */
  targetVaultId?: string;
  /** Required when action === 'generate_new'. */
  targetPath?: string;
  /** Optional CSPRNG generation parameters when action === 'generate_new'. */
  pwgenOptions?: PasswordOptions;
  /** Optional policy overrides (still strictly validated: no wildcards, allow_raw_read=false). */
  policyOverrides?: Partial<BrokerPolicy>;
}

export interface RepoOnboardingPreviewInput {
  dirPath: string;
  mappings: RepoOnboardingVarMapping[];
  writeMcpConfig?: boolean;
  mcpConfigFilename?: string;
}

export interface RepoOnboardingDraftPolicy {
  key: string;
  handle: string;
  policy: CanonicalBrokerPolicy;
  action: 'match_existing' | 'generate_new';
  rationale: string;
}

export interface RepoOnboardingPlannedSecret {
  key: string;
  vaultId: string;
  path: string;
  handle: string;
  pwgenOptions: PasswordOptions;
}

export interface VoidMcpServerConfig {
  command: string;
  args: string[];
}

export interface VoidMcpClientConfig {
  mcpServers: {
    [VOID_MCP_SERVER_NAME]: VoidMcpServerConfig;
    [serverName: string]: VoidMcpServerConfig;
  };
}

export interface RepoOnboardingPreviewResult {
  dirPath: string;
  envVoidPath: string;
  envVoidContent: string;
  mcpConfigPath: string;
  mcpConfigFilename: string;
  mcpConfig: VoidMcpClientConfig;
  mcpConfigJson: string;
  writeMcpConfig: boolean;
  draftPolicies: RepoOnboardingDraftPolicy[];
  plannedSecrets: RepoOnboardingPlannedSecret[];
  skippedKeys: string[];
  warnings: string[];
}

export interface RepoOnboardingExecutePlan {
  dirPath: string;
  mappings: RepoOnboardingVarMapping[];
  writeMcpConfig?: boolean;
  mcpConfigFilename?: string;
  /** Must be strictly `true` — execution fails closed otherwise. */
  confirmed: boolean;
}

export interface RepoOnboardingExecuteResult {
  ok: boolean;
  dirPath: string;
  writtenFiles: string[];
  createdSecrets: string[];
  policiesSaved: string[];
  mcpConfigPath?: string;
  skippedKeys: string[];
  warnings: string[];
  errors: string[];
}

export interface RepoOnboardingScanDeps {
  listVaultEntries?: () => Promise<VaultEntrySummary[]>;
  defaultVaultId?: string;
  logger?: Pick<Console, 'info' | 'warn' | 'error'>;
  readFile?: (filePath: string, encoding: 'utf8') => Promise<string>;
}

export interface RepoOnboardingExecuteDeps {
  generatePassword?: (options?: PasswordOptions) => string;
  putVaultEntry?: (vaultId: string, entry: VaultEntry) => Promise<void>;
  setBrokerPolicy?: (handle: string, policy: CanonicalBrokerPolicy) => Promise<CanonicalBrokerPolicy>;
  logger?: Pick<Console, 'info' | 'warn' | 'error'>;
}

/**
 * Returns true if the given filename represents a real secret `.env*` file
 * that must NEVER be read, passed into AI prompts, or logged.
 */
export function isForbiddenEnvFile(filename: string): boolean {
  const base = path.basename(filename).toLowerCase();
  if (ALLOWED_TEMPLATE_SET.has(base)) {
    return false;
  }
  if (base === ENV_VOID_FILENAME) {
    return false;
  }
  if (FORBIDDEN_ENV_SET.has(base)) {
    return true;
  }
  if (base.startsWith('.env.') && !ALLOWED_TEMPLATE_SET.has(base)) {
    return true;
  }
  return false;
}

/**
 * Returns true if the given filename is strictly one of the allowlisted env template files.
 */
export function isAllowedEnvTemplateFile(filename: string): boolean {
  const base = path.basename(filename).toLowerCase();
  return ALLOWED_TEMPLATE_SET.has(base);
}

function tokenizeIdentifier(input: string): string[] {
  return input
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length > 0);
}

function suggestVaultPathForKey(key: string): string {
  const normalized = key
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  const slug = normalized || 'secret';
  if (slug.includes('api-key') || slug.endsWith('-token') || slug.endsWith('-key')) {
    return `api/${slug}`;
  }
  if (slug.includes('database') || slug.includes('postgres') || slug.includes('mysql') || slug.includes('redis')) {
    return `dev/db/${slug}`;
  }
  return `dev/env/${slug}`;
}

function classifyIsLikelySecret(key: string): boolean {
  const upper = key.toUpperCase();
  if (URL_SECRET_KEYS.some((u) => upper === u || upper.endsWith(`_${u}`))) {
    return true;
  }
  const tokens = tokenizeIdentifier(key);
  const compact = tokens.join('');
  if (tokens.some((t) => SECRET_NAME_TOKENS.has(t))) {
    return true;
  }
  if (
    compact.includes('apikey') ||
    compact.includes('clientsecret') ||
    compact.includes('accesskey') ||
    compact.includes('secretkey') ||
    compact.includes('privatekey')
  ) {
    return true;
  }
  if (tokens.length > 0 && tokens.every((t) => NON_SECRET_NAME_TOKENS.has(t))) {
    return false;
  }
  return false;
}

/**
 * Parses an allowlisted `.env.example` / `.env.sample` / `.env.template` file.
 * Extracts variable names and non-secret metadata only (never treats template values as secrets).
 */
export function parseEnvTemplateContent(content: string): ParsedEnvTemplateVar[] {
  const lines = content.split(/\r?\n/);
  const seen = new Set<string>();
  const vars: ParsedEnvTemplateVar[] = [];
  let pendingComment: string | undefined;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      pendingComment = undefined;
      continue;
    }

    if (trimmed.startsWith('#')) {
      const commentBody = trimmed.replace(/^#+\s*/, '').trim();
      pendingComment = commentBody || undefined;
      continue;
    }

    const withoutExport = trimmed.replace(/^export\s+/, '');
    const eqIdx = withoutExport.indexOf('=');
    if (eqIdx <= 0) {
      pendingComment = undefined;
      continue;
    }

    const key = withoutExport.slice(0, eqIdx).trim();
    if (!ENV_KEY_RE.test(key) || seen.has(key)) {
      pendingComment = undefined;
      continue;
    }

    const rawValuePart = withoutExport.slice(eqIdx + 1).trim();
    let valueText = rawValuePart;
    let inlineComment: string | undefined;

    if (
      (rawValuePart.startsWith('"') && rawValuePart.indexOf('"', 1) > 0) ||
      (rawValuePart.startsWith("'") && rawValuePart.indexOf("'", 1) > 0)
    ) {
      const quote = rawValuePart[0];
      const endQuote = rawValuePart.indexOf(quote, 1);
      valueText = rawValuePart.slice(1, endQuote);
      const afterQuote = rawValuePart.slice(endQuote + 1).trim();
      if (afterQuote.startsWith('#')) {
        inlineComment = afterQuote.replace(/^#+\s*/, '').trim() || undefined;
      }
    } else {
      const hashIdx = rawValuePart.indexOf('#');
      if (hashIdx >= 0) {
        valueText = rawValuePart.slice(0, hashIdx).trim();
        inlineComment = rawValuePart.slice(hashIdx + 1).trim() || undefined;
      }
    }

    seen.add(key);
    const comment = inlineComment ?? pendingComment;
    vars.push({
      key,
      hasExampleValue: valueText.length > 0,
      isLikelySecret: classifyIsLikelySecret(key),
      ...(comment ? { comment: comment.slice(0, 200) } : {}),
      lineNumber: idx + 1,
    });
    pendingComment = undefined;
  }

  return vars;
}

/**
 * Deterministic fuzzy match from an environment variable key to existing vault entries.
 */
export function matchVaultEntries(
  key: string,
  entries: readonly VaultEntrySummary[],
  fallbackVaultId = 'default'
): VaultEntryMatchCandidate[] {
  const keyTokens = tokenizeIdentifier(key);
  if (keyTokens.length === 0 || entries.length === 0) {
    return [];
  }
  const keyCompact = keyTokens.join('');
  const keyTokenSet = new Set(keyTokens);
  const meaningfulKeyTokens = keyTokens.filter(
    (t) => !['api', 'key', 'secret', 'token', 'env', 'dev', 'local', 'app', 'the'].includes(t)
  );

  const candidates: VaultEntryMatchCandidate[] = [];

  for (const entry of entries) {
    const vaultId = entry.vaultId || fallbackVaultId;
    let handle: string;
    try {
      handle = entry.handle && entry.handle.startsWith('void://')
        ? parseOpaqueHandle(entry.handle).canonical
        : formatOpaqueHandle(vaultId, entry.path || entry.id);
    } catch {
      continue;
    }

    const pathTokens = tokenizeIdentifier(entry.path || entry.id);
    const baseSegment = (entry.path || entry.id).split('/').pop() ?? '';
    const baseCompact = tokenizeIdentifier(baseSegment).join('');
    const pathCompact = pathTokens.join('');
    const pathTokenSet = new Set(pathTokens);

    let score = 0;
    let reason = '';

    if (baseCompact === keyCompact && keyCompact.length > 0) {
      score = 1.0;
      reason = 'exact entry name match';
    } else if (pathCompact.endsWith(keyCompact) && keyCompact.length >= 4) {
      score = 0.92;
      reason = 'exact path suffix match';
    } else if (
      meaningfulKeyTokens.length > 0 &&
      meaningfulKeyTokens.every((t) => pathTokenSet.has(t))
    ) {
      const overlap = keyTokens.filter((t) => pathTokenSet.has(t)).length;
      score = Math.min(0.88, 0.6 + (overlap / Math.max(keyTokens.length, pathTokens.length)) * 0.28);
      reason = 'matched all primary key tokens';
    } else {
      const matchedTokens = keyTokens.filter((t) => pathTokenSet.has(t));
      const matchedMeaningful = meaningfulKeyTokens.filter((t) => pathTokenSet.has(t));
      if (matchedMeaningful.length > 0) {
        score =
          (matchedTokens.length / Math.max(keyTokenSet.size, 1)) * 0.55 +
          (matchedMeaningful.length / Math.max(meaningfulKeyTokens.length, 1)) * 0.25;
        reason = `matched tokens: ${matchedMeaningful.join(', ')}`;
      } else if (pathCompact.includes(keyCompact) && keyCompact.length >= 5) {
        score = 0.5;
        reason = 'substring match in entry path';
      }
    }

    if (score >= 0.4) {
      candidates.push({
        vaultId,
        entryId: entry.id,
        path: entry.path || entry.id,
        handle,
        score: Math.round(score * 100) / 100,
        reason,
      });
    }
  }

  return candidates
    .sort((a, b) => b.score - a.score || a.handle.localeCompare(b.handle))
    .slice(0, 5);
}

function assertNoWildcardHosts(allowedHosts: readonly string[], key: string): void {
  for (const host of allowedHosts) {
    if (host.includes('*')) {
      throw new PolicyViolationError(
        `Wildcard host "${host}" is not permitted in onboarding BrokerPolicy for "${key}".`
      );
    }
  }
}

/**
 * Drafts a least-privilege CanonicalBrokerPolicy for an environment variable key.
 * Invariants:
 * - brokerable: true
 * - require_touch: true (unless explicitly overridden, never raw read)
 * - allow_raw_read: false (always enforced)
 * - zero wildcard hosts (no `*` or `*.domain.tld`)
 */
export function draftBrokerPolicyForEnvKey(
  key: string,
  overrides?: Partial<BrokerPolicy>
): { policy: CanonicalBrokerPolicy; rationale: string } {
  const upper = key.toUpperCase();
  const matchedRule = PROVIDER_POLICY_RULES.find((rule) =>
    rule.prefixes.some((prefix) => upper.startsWith(prefix))
  );

  const basePolicy: Partial<BrokerPolicy> = matchedRule
    ? {
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: [...matchedRule.allowedHosts],
        inject_mode: matchedRule.injectMode,
        ...(matchedRule.headerTemplate ? { header_template: matchedRule.headerTemplate } : {}),
        require_touch: true,
        max_lease_seconds: matchedRule.maxLeaseSeconds ?? DEFAULT_LEASE_SECONDS,
      }
    : {
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: [],
        inject_mode: 'env',
        require_touch: true,
        max_lease_seconds: DEFAULT_LEASE_SECONDS,
      };

  const merged: Partial<BrokerPolicy> = {
    ...basePolicy,
    ...overrides,
    // Fail-closed security invariants for AI agent onboarding:
    brokerable: true,
    allow_raw_read: false,
    require_touch: overrides?.require_touch !== undefined ? Boolean(overrides.require_touch) : true,
  };

  if (merged.allowed_hosts) {
    assertNoWildcardHosts(merged.allowed_hosts, key);
  }

  const normalized = normalizeBrokerPolicy(merged);
  assertNoWildcardHosts(normalized.allowed_hosts, key);

  const rationale = matchedRule
    ? `Least-privilege HTTP header rule scoped strictly to ${normalized.allowed_hosts.join(', ') || 'exact host'} with touch required and raw reads blocked.`
    : 'Default least-privilege env injection rule (no network hosts, touch required, raw reads blocked).';

  return { policy: normalized, rationale };
}

/**
 * Generates `.env.void` containing strictly opaque `void://` handles (zero raw secrets).
 */
export function buildEnvVoidContent(
  entries: ReadonlyArray<{
    key: string;
    action: RepoOnboardingVarAction;
    handle?: string;
  }>
): string {
  const lines: string[] = [
    '# Generated by Void Repo Onboarding Wizard',
    '# Contains exclusively opaque void:// handles (zero raw secrets).',
    '# Execute with: void-run --env .env.void -- <command>',
    '',
  ];

  for (const item of entries) {
    if (!ENV_KEY_RE.test(item.key)) {
      throw new PolicyViolationError(`Invalid environment variable key: "${item.key}".`);
    }
    if (item.action === 'skip' || !item.handle) {
      lines.push(`# SKIPPED: ${item.key}`);
      continue;
    }
    const parsed = parseOpaqueHandle(item.handle);
    lines.push(`${item.key}=${parsed.canonical}`);
  }

  const output = `${lines.join('\n')}\n`;
  validateEnvVoidHandlesOnly(output);
  return output;
}

/**
 * Asserts that every active assignment line in `.env.void` maps to a strictly valid opaque `void://` handle.
 */
export function validateEnvVoidHandlesOnly(content: string): void {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) {
      throw new PolicyViolationError(`Invalid line ${i + 1} in .env.void: expected KEY=void://...`);
    }
    const key = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    if (!ENV_KEY_RE.test(key)) {
      throw new PolicyViolationError(`Invalid key on line ${i + 1} in .env.void: "${key}".`);
    }
    if (!value.startsWith('void://')) {
      throw new PolicyViolationError(
        `Refusing non-opaque value for "${key}" in .env.void; only void:// handles are allowed.`
      );
    }
    parseOpaqueHandle(value);
  }
}

/**
 * Emits a valid `void-mcp` JSON client configuration matching RFC 0001 #28 (`src/cli/voidMcp.ts`).
 */
export function buildVoidMcpClientConfig(options: {
  command?: string;
  args?: string[];
  serverName?: string;
} = {}): VoidMcpClientConfig {
  const serverName = options.serverName?.trim() || VOID_MCP_SERVER_NAME;
  const command = options.command?.trim() || VOID_MCP_COMMAND;
  const args = Array.isArray(options.args)
    ? options.args.filter((a) => typeof a === 'string')
    : [];

  return {
    mcpServers: {
      [serverName]: {
        command,
        args,
      },
    } as VoidMcpClientConfig['mcpServers'],
  };
}

/**
 * Builds a strictly sanitized metadata-only prompt payload for optional AI assistance.
 * Contains ONLY variable keys and non-secret boolean/comment flags — never any real `.env` file content.
 */
export function buildSanitizedOnboardingPromptContext(scan: RepoOnboardingScanResult): string {
  const payload = {
    templateFile: path.basename(scan.templateFile),
    excludedSecretFileCount: scan.excludedFiles.length,
    variables: scan.variables.map((v) => ({
      key: v.key,
      isLikelySecret: v.isLikelySecret,
      hasExampleValue: v.hasExampleValue,
      suggestedAction: v.suggestedAction,
    })),
  };
  return JSON.stringify(payload, null, 2);
}

function assertTargetPathInsideDir(dirPath: string, filename: string): string {
  const resolvedDir = path.resolve(dirPath);
  const resolvedTarget = path.resolve(resolvedDir, filename);
  const relative = path.relative(resolvedDir, resolvedTarget);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new PolicyViolationError(`Target path "${filename}" escapes repository directory.`);
  }
  if (isForbiddenEnvFile(path.basename(resolvedTarget))) {
    throw new PolicyViolationError(
      `Refusing to access forbidden secret environment file "${path.basename(resolvedTarget)}".`
    );
  }
  return resolvedTarget;
}

function resolveMcpConfigFilename(filename?: string): string {
  const target = filename?.trim() || DEFAULT_MCP_CONFIG_FILENAME;
  if (!ALLOWED_MCP_FILENAME_SET.has(target)) {
    throw new PolicyViolationError(
      `Unsupported MCP config filename "${target}". Allowed: ${ALLOWED_MCP_CONFIG_FILENAMES.join(', ')}.`
    );
  }
  return target;
}

function defaultPwgenOptionsForKey(key: string): PasswordOptions {
  const upper = key.toUpperCase();
  if (upper.includes('HEX') || upper.includes('SALT')) {
    return {
      length: 32,
      useLower: true,
      useUpper: false,
      useDigits: true,
      useSymbols: false,
    };
  }
  return {
    length: 32,
    useLower: true,
    useUpper: true,
    useDigits: true,
    useSymbols: true,
    avoidAmbiguous: true,
  };
}

/**
 * Step 1 — Scan `.env.example` (or `.env.sample` / `.env.template`) inside a user-selected directory.
 * Strictly excludes and NEVER reads real `.env`, `.env.local`, `.env.production`, `.env.development`, etc.
 */
export async function scanRepoForOnboarding(
  dirPath: string,
  deps: RepoOnboardingScanDeps = {}
): Promise<RepoOnboardingScanResult> {
  if (typeof dirPath !== 'string' || !dirPath.trim()) {
    throw new PolicyViolationError('Repository directory path is required.');
  }

  const resolvedDir = path.resolve(dirPath.trim());
  const dirStat = await fsPromises.stat(resolvedDir);
  if (!dirStat.isDirectory()) {
    throw new PolicyViolationError(`Selected path is not a directory: "${resolvedDir}".`);
  }

  const dirEntries = await fsPromises.readdir(resolvedDir);
  const excludedFiles: string[] = [];
  const availableTemplates: string[] = [];

  for (const name of dirEntries) {
    if (isForbiddenEnvFile(name)) {
      excludedFiles.push(name);
      continue;
    }
    if (isAllowedEnvTemplateFile(name)) {
      availableTemplates.push(name);
    }
  }

  excludedFiles.sort();

  const warnings: string[] = [];
  if (excludedFiles.length > 0) {
    deps.logger?.info?.(
      `[repoOnboarding] Excluded ${excludedFiles.length} secret env file(s) from scan (never read).`
    );
    warnings.push(
      `Excluded ${excludedFiles.length} real env file(s) from reading, AI context, and logs: ${excludedFiles.join(', ')}.`
    );
  }

  // Pick the preferred template filename deterministically
  let selectedTemplate: string | undefined;
  for (const preferred of ALLOWED_ENV_TEMPLATE_FILENAMES) {
    const match = availableTemplates.find((name) => name.toLowerCase() === preferred);
    if (match) {
      selectedTemplate = match;
      break;
    }
  }

  if (!selectedTemplate) {
    throw new Error(
      `No env template file found in "${resolvedDir}". Expected one of: ${ALLOWED_ENV_TEMPLATE_FILENAMES.join(', ')}.`
    );
  }

  // Defense-in-depth: confirm target is allowlisted and does not symlink out or into a real `.env` file
  const candidatePath = assertTargetPathInsideDir(resolvedDir, selectedTemplate);
  const realDir = await fsPromises.realpath(resolvedDir);
  const realTarget = await fsPromises.realpath(candidatePath);
  const relReal = path.relative(realDir, realTarget);
  if (!relReal || relReal.startsWith('..') || path.isAbsolute(relReal)) {
    throw new PolicyViolationError(
      `Refusing to read template "${selectedTemplate}" because it resolves outside the selected repository.`
    );
  }
  const realBase = path.basename(realTarget);
  if (isForbiddenEnvFile(realBase) || !isAllowedEnvTemplateFile(realBase)) {
    throw new PolicyViolationError(
      `Refusing to read "${selectedTemplate}" because it resolves to disallowed file "${realBase}".`
    );
  }

  const readFileFn = deps.readFile ?? fsPromises.readFile;
  const content = await readFileFn(realTarget, 'utf8');
  const parsedVars = parseEnvTemplateContent(content);

  const vaultEntries = deps.listVaultEntries ? await deps.listVaultEntries() : [];
  const defaultVaultId = deps.defaultVaultId?.trim() || vaultEntries[0]?.vaultId || 'default';

  const variables: RepoOnboardingScannedVar[] = parsedVars.map((item) => {
    const matches = matchVaultEntries(item.key, vaultEntries, defaultVaultId);
    const bestMatch = matches[0];
    const suggestedPath = suggestVaultPathForKey(item.key);

    let suggestedAction: RepoOnboardingVarAction = 'skip';
    let suggestedHandle: string | undefined;

    if (bestMatch && bestMatch.score >= 0.6) {
      suggestedAction = 'match_existing';
      suggestedHandle = bestMatch.handle;
    } else if (item.isLikelySecret) {
      suggestedAction = 'generate_new';
    }

    return {
      ...item,
      matches,
      suggestedAction,
      suggestedVaultId: bestMatch?.vaultId ?? defaultVaultId,
      suggestedPath,
      ...(suggestedHandle ? { suggestedHandle } : {}),
    };
  });

  deps.logger?.info?.(
    `[repoOnboarding] Scanned ${selectedTemplate}: ${variables.length} variable(s) found.`
  );

  return {
    dirPath: resolvedDir,
    templateFile: selectedTemplate,
    templatePath: realTarget,
    excludedFiles,
    defaultVaultId,
    variables,
    warnings,
  };
}

/**
 * Step 3 — Pure read-only preview of `.env.void`, drafted least-privilege `BrokerPolicy` rules,
 * planned CSPRNG secret entries (without generating or exposing raw values), and `void-mcp` client JSON.
 */
export async function previewRepoOnboarding(
  input: RepoOnboardingPreviewInput
): Promise<RepoOnboardingPreviewResult> {
  if (!input || typeof input.dirPath !== 'string' || !input.dirPath.trim()) {
    throw new PolicyViolationError('Repository directory path is required.');
  }
  if (!Array.isArray(input.mappings)) {
    throw new PolicyViolationError('Variable mappings array is required.');
  }

  const resolvedDir = path.resolve(input.dirPath.trim());
  const envVoidPath = assertTargetPathInsideDir(resolvedDir, ENV_VOID_FILENAME);
  const mcpConfigFilename = resolveMcpConfigFilename(input.mcpConfigFilename);
  const mcpConfigPath = assertTargetPathInsideDir(resolvedDir, mcpConfigFilename);

  const draftPolicies: RepoOnboardingDraftPolicy[] = [];
  const plannedSecrets: RepoOnboardingPlannedSecret[] = [];
  const skippedKeys: string[] = [];
  const envEntries: Array<{ key: string; action: RepoOnboardingVarAction; handle?: string }> = [];
  const warnings: string[] = [];
  const seenKeys = new Set<string>();

  for (const mapping of input.mappings) {
    if (!mapping || typeof mapping.key !== 'string' || !ENV_KEY_RE.test(mapping.key)) {
      throw new PolicyViolationError(`Invalid environment variable key: "${String(mapping?.key)}".`);
    }
    if (seenKeys.has(mapping.key)) {
      throw new PolicyViolationError(`Duplicate mapping for environment variable "${mapping.key}".`);
    }
    seenKeys.add(mapping.key);

    if (mapping.action === 'skip') {
      skippedKeys.push(mapping.key);
      envEntries.push({ key: mapping.key, action: 'skip' });
      continue;
    }

    if (mapping.action === 'match_existing') {
      if (!mapping.existingHandle) {
        throw new PolicyViolationError(
          `Variable "${mapping.key}" is set to match_existing without an existingHandle.`
        );
      }
      const parsedHandle = parseOpaqueHandle(mapping.existingHandle);
      const { policy, rationale } = draftBrokerPolicyForEnvKey(
        mapping.key,
        mapping.policyOverrides
      );
      draftPolicies.push({
        key: mapping.key,
        handle: parsedHandle.canonical,
        policy,
        action: 'match_existing',
        rationale,
      });
      envEntries.push({
        key: mapping.key,
        action: 'match_existing',
        handle: parsedHandle.canonical,
      });
      continue;
    }

    if (mapping.action === 'generate_new') {
      const vaultId = mapping.targetVaultId?.trim() || 'default';
      const entryPath = (mapping.targetPath?.trim() || suggestVaultPathForKey(mapping.key))
        .replace(/^\/+|\/+$/g, '');
      const handle = formatOpaqueHandle(vaultId, entryPath);
      const pwgenOptions = {
        ...defaultPwgenOptionsForKey(mapping.key),
        ...mapping.pwgenOptions,
      };
      const { policy, rationale } = draftBrokerPolicyForEnvKey(
        mapping.key,
        mapping.policyOverrides
      );

      plannedSecrets.push({
        key: mapping.key,
        vaultId,
        path: entryPath,
        handle,
        pwgenOptions,
      });
      draftPolicies.push({
        key: mapping.key,
        handle,
        policy,
        action: 'generate_new',
        rationale,
      });
      envEntries.push({
        key: mapping.key,
        action: 'generate_new',
        handle,
      });
      continue;
    }

    throw new PolicyViolationError(
      `Unsupported mapping action "${String((mapping as any).action)}" for "${mapping.key}".`
    );
  }

  const envVoidContent = buildEnvVoidContent(envEntries);
  const mcpConfig = buildVoidMcpClientConfig();
  const mcpConfigJson = `${JSON.stringify(mcpConfig, null, 2)}\n`;

  if (plannedSecrets.length > 0) {
    warnings.push(
      `${plannedSecrets.length} new local dev secret(s) will be generated via CSPRNG only upon final confirmation.`
    );
  }

  return {
    dirPath: resolvedDir,
    envVoidPath,
    envVoidContent,
    mcpConfigPath,
    mcpConfigFilename,
    mcpConfig,
    mcpConfigJson,
    writeMcpConfig: Boolean(input.writeMcpConfig),
    draftPolicies,
    plannedSecrets,
    skippedKeys,
    warnings,
  };
}

async function writeFileAtomic(filePath: string, content: string, mode = 0o600): Promise<void> {
  const dir = path.dirname(filePath);
  await fsPromises.mkdir(dir, { recursive: true });
  const tmpPath = `${filePath}.${randomBytes(6).toString('hex')}.tmp`;
  await fsPromises.writeFile(tmpPath, content, { encoding: 'utf8', mode });
  try {
    await fsPromises.chmod(tmpPath, mode);
  } catch {
    // Ignore on filesystems without POSIX mode bits (e.g. Windows)
  }
  await fsPromises.rename(tmpPath, filePath);
  try {
    await fsPromises.chmod(filePath, mode);
  } catch {
    // Ignore on filesystems without POSIX mode bits
  }
}

/**
 * Step 4 — Confirmed Execution.
 * Strictly refuses to write ANY file, secret, or policy unless `plan.confirmed === true`.
 * Never logs or returns raw generated secret values.
 */
export async function executeRepoOnboarding(
  plan: RepoOnboardingExecutePlan,
  deps: RepoOnboardingExecuteDeps = {}
): Promise<RepoOnboardingExecuteResult> {
  if (!plan || plan.confirmed !== true) {
    throw new PolicyViolationError(
      'Repo onboarding execution requires explicit final user confirmation (confirmed: true).'
    );
  }

  const preview = await previewRepoOnboarding({
    dirPath: plan.dirPath,
    mappings: plan.mappings,
    writeMcpConfig: plan.writeMcpConfig,
    mcpConfigFilename: plan.mcpConfigFilename,
  });

  // Final defense-in-depth invariant check before touching disk or vault
  validateEnvVoidHandlesOnly(preview.envVoidContent);
  for (const draft of preview.draftPolicies) {
    assertNoWildcardHosts(draft.policy.allowed_hosts, draft.key);
    if (draft.policy.allow_raw_read) {
      throw new PolicyViolationError(
        `Refusing policy with allow_raw_read: true for "${draft.key}".`
      );
    }
  }

  const writtenFiles: string[] = [];
  const createdSecrets: string[] = [];
  const policiesSaved: string[] = [];
  const warnings = [...preview.warnings];
  const errors: string[] = [];

  const generateFn = deps.generatePassword ?? generateCsprngPassword;

  // 1. Generate and store any new local dev secrets (never logged or returned in plaintext)
  for (const planned of preview.plannedSecrets) {
    if (!deps.putVaultEntry) {
      errors.push(`Cannot create secret ${planned.handle}: vault writer unavailable.`);
      continue;
    }

    const secretValue = generateFn(planned.pwgenOptions);
    const matchedDraft = preview.draftPolicies.find((d) => d.handle === planned.handle);
    const entry: VaultEntry = {
      id: planned.path,
      path: planned.path,
      type: 'api_credential',
      tags: ['repo-onboarding', 'local-dev'],
      updatedAt: Date.now(),
      brokerable: true,
      vaultId: planned.vaultId,
      handle: planned.handle,
      secret: secretValue,
      metadata: {
        env_var: planned.key,
        source: 'void-repo-onboarding',
      },
      body: '',
      ...(matchedDraft ? { policy: matchedDraft.policy } : {}),
    };

    try {
      await deps.putVaultEntry(planned.vaultId, entry);
      createdSecrets.push(planned.handle);
    } catch (err) {
      errors.push(
        `Failed to store generated secret ${planned.handle}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  // 2. Persist drafted least-privilege BrokerPolicy rules
  for (const draft of preview.draftPolicies) {
    if (!deps.setBrokerPolicy) {
      errors.push(`Cannot persist policy for ${draft.handle}: policy store unavailable.`);
      continue;
    }
    try {
      await deps.setBrokerPolicy(draft.handle, draft.policy);
      policiesSaved.push(draft.handle);
    } catch (err) {
      errors.push(
        `Failed to persist policy for ${draft.handle}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  // 3. Write `.env.void` containing strictly opaque void:// handles
  try {
    await writeFileAtomic(preview.envVoidPath, preview.envVoidContent, 0o644);
    writtenFiles.push(preview.envVoidPath);
  } catch (err) {
    errors.push(
      `Failed to write ${ENV_VOID_FILENAME}: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  // 4. Optionally write `void-mcp` client JSON config
  let mcpConfigPath: string | undefined;
  if (preview.writeMcpConfig) {
    try {
      await writeFileAtomic(preview.mcpConfigPath, preview.mcpConfigJson, 0o644);
      writtenFiles.push(preview.mcpConfigPath);
      mcpConfigPath = preview.mcpConfigPath;
    } catch (err) {
      errors.push(
        `Failed to write ${preview.mcpConfigFilename}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  deps.logger?.info?.(
    `[repoOnboarding] Executed onboarding: ${writtenFiles.length} file(s) written, ${createdSecrets.length} secret(s) created, ${policiesSaved.length} policy rule(s) saved.`
  );

  return {
    ok: errors.length === 0,
    dirPath: preview.dirPath,
    writtenFiles,
    createdSecrets,
    policiesSaved,
    ...(mcpConfigPath ? { mcpConfigPath } : {}),
    skippedKeys: preview.skippedKeys,
    warnings,
    errors,
  };
}
