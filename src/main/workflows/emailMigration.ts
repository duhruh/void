import type { EntryType } from '../core/types';

export type BlastRadiusTier = 'critical' | 'high' | 'medium' | 'low';

export type EmailMatchMode = 'email' | 'domain';

/**
 * Metadata-only entry projection safe for email migration planning.
 * Secret payloads, passwords, TOTP seeds, and private keys are strictly excluded.
 */
export interface EmailMigrationEntryInput {
  id: string;
  path: string;
  vaultId?: string;
  type?: EntryType;
  tags?: string[];
  brokerable?: boolean;
  updatedAt?: number;
  metadata?: Record<string, string>;
}

export interface EmailMigrationChecklistItem {
  id: string;
  entryId: string;
  path: string;
  vaultId?: string;
  type: EntryType;
  matchedValue: string;
  matchedField: string;
  phase: 1 | 2 | 3 | 4;
  blastRadius: BlastRadiusTier;
  blastRadiusScore: number;
  rationale: string;
  steps: string[];
  completed: false;
}

export interface EmailMigrationPhase {
  phase: 1 | 2 | 3 | 4;
  label: string;
  blastRadius: BlastRadiusTier;
  description: string;
  items: EmailMigrationChecklistItem[];
}

export interface EmailMigrationPlan {
  target: string;
  normalizedTarget: string;
  newEmail?: string;
  matchMode: EmailMatchMode;
  generatedAt: number;
  totalEntriesScanned: number;
  totalMatched: number;
  phases: EmailMigrationPhase[];
  checklist: EmailMigrationChecklistItem[];
  /** Hard invariant: this workflow never auto-modifies vault entries. */
  autoModified: false;
}

export interface EmailMigrationOptions {
  target: string;
  newEmail?: string;
  now?: number;
}

export interface EmailMigrationIpcRequest {
  target: string;
  newEmail?: string;
  vaultId?: string;
}

const USERNAME_METADATA_KEYS = new Set([
  'username',
  'login',
  'email',
  'user',
  'account',
  'mail',
  'user_email',
  'recovery_email',
  'backup_email',
]);

const URL_METADATA_KEYS = new Set([
  'url',
  'uri',
  'website',
  'site',
  'host',
  'hostname',
  'domain',
  'login_url',
]);

const EMAIL_EXTRACT_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}/gi;

const PHASE_DEFINITIONS: Record<
  1 | 2 | 3 | 4,
  { label: string; blastRadius: BlastRadiusTier; description: string }
> = {
  1: {
    label: 'Identity & Recovery Anchors',
    blastRadius: 'critical',
    description:
      'Update primary email, identity providers, password managers, banking, and DNS/registrar accounts first so recovery flows stay intact.',
  },
  2: {
    label: 'Infrastructure & Developer Access',
    blastRadius: 'high',
    description:
      'Migrate cloud consoles, source control, CI/CD, API credentials, and broker-managed secrets next.',
  },
  3: {
    label: 'Work & Communications',
    blastRadius: 'medium',
    description:
      'Rotate collaboration, SaaS, and active web service accounts tied to the deprecated email.',
  },
  4: {
    label: 'Personal & Low-Impact Accounts',
    blastRadius: 'low',
    description:
      'Finish remaining low-impact logins and archive any accounts you no longer use.',
  },
};

const CRITICAL_KEYWORDS =
  /\b(google|gmail|apple|icloud|microsoft|outlook|proton|fastmail|okta|auth0|1password|bitwarden|lastpass|void|bank|banking|chase|wellsfargo|citi|amex|fidelity|vanguard|schwab|stripe|paypal|coinbase|kraken|binance|irs|gov|ssa|godaddy|namecheap|dns|registrar|porkbun|route53|recovery|root|admin|sso|idp|identity)\b/i;

const HIGH_KEYWORDS =
  /\b(aws|amazon web services|gcp|google cloud|azure|cloudflare|digitalocean|linode|hetzner|fly\.io|vercel|netlify|render|github|gitlab|bitbucket|docker|npm|pypi|crates|terraform|vault|kubernetes|k8s|ssh|ci|cd|jenkins|circleci|datadog|sentry|pagerduty|api)\b/i;

const MEDIUM_KEYWORDS =
  /\b(slack|teams|zoom|discord|linear|jira|confluence|notion|asana|trello|figma|dropbox|box|salesforce|hubspot|zendesk|intercom|shopify|twilio|sendgrid|mailgun|work|corp|company)\b/i;

/**
 * Strips any secret/password/body/TOTP fields from an arbitrary entry object so email migration
 * only ever inspects metadata and usernames.
 */
export function sanitizeEntryForEmailMigration(
  entry: EmailMigrationEntryInput & Record<string, unknown>
): EmailMigrationEntryInput {
  const safeMetadata: Record<string, string> = {};
  if (entry.metadata && typeof entry.metadata === 'object' && !Array.isArray(entry.metadata)) {
    for (const [k, v] of Object.entries(entry.metadata)) {
      if (typeof v !== 'string') continue;
      const lowerKey = k.toLowerCase();
      if (USERNAME_METADATA_KEYS.has(lowerKey) || URL_METADATA_KEYS.has(lowerKey)) {
        safeMetadata[k] = v;
      }
    }
  }
  return {
    id: String(entry.id),
    path: String(entry.path),
    ...(entry.vaultId ? { vaultId: String(entry.vaultId) } : {}),
    ...(entry.type ? { type: entry.type } : {}),
    ...(Array.isArray(entry.tags) ? { tags: entry.tags.filter((t) => typeof t === 'string') } : {}),
    ...(entry.brokerable !== undefined ? { brokerable: Boolean(entry.brokerable) } : {}),
    ...(typeof entry.updatedAt === 'number' && Number.isFinite(entry.updatedAt)
      ? { updatedAt: entry.updatedAt }
      : {}),
    metadata: safeMetadata,
  };
}

export function normalizeMigrationTarget(rawTarget: string): {
  normalizedTarget: string;
  matchMode: EmailMatchMode;
} {
  const trimmed = (rawTarget ?? '').trim().toLowerCase();
  if (!trimmed) {
    throw new Error('Deprecated email address or domain must not be empty.');
  }
  if (/\s/.test(trimmed)) {
    throw new Error('Deprecated email address or domain must not contain whitespace.');
  }

  // Exact email: user@domain.tld
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(trimmed)) {
    return { normalizedTarget: trimmed, matchMode: 'email' };
  }

  // Domain: @domain.tld or domain.tld
  const domain = trimmed.startsWith('@') ? trimmed.slice(1) : trimmed;
  if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)) {
    return { normalizedTarget: domain, matchMode: 'domain' };
  }

  throw new Error(
    `Invalid email address or domain "${rawTarget}". Provide e.g. "old@example.com" or "oldcorp.com".`
  );
}

function matchesTarget(
  candidate: string,
  normalizedTarget: string,
  matchMode: EmailMatchMode
): boolean {
  const lower = candidate.trim().toLowerCase();
  if (!lower) return false;

  if (matchMode === 'email') {
    if (lower === normalizedTarget) return true;
    const found = lower.match(EMAIL_EXTRACT_RE);
    return Boolean(found && found.some((e) => e.toLowerCase() === normalizedTarget));
  }

  // Domain mode: match `@domain` or `@sub.domain`, never `@notdomain`
  const foundEmails = lower.match(EMAIL_EXTRACT_RE);
  if (!foundEmails) return false;
  return foundEmails.some((email) => {
    const atIdx = email.lastIndexOf('@');
    if (atIdx < 0) return false;
    const emailDomain = email.slice(atIdx + 1).toLowerCase();
    return emailDomain === normalizedTarget || emailDomain.endsWith(`.${normalizedTarget}`);
  });
}

function extractHostname(metadata: Record<string, string> | undefined): string {
  if (!metadata) return '';
  for (const [k, v] of Object.entries(metadata)) {
    if (!URL_METADATA_KEYS.has(k.toLowerCase()) || typeof v !== 'string') continue;
    const trimmed = v.trim();
    if (!trimmed) continue;
    if (/^https?:\/\//i.test(trimmed)) {
      try {
        return new URL(trimmed).hostname.toLowerCase();
      } catch {
        continue;
      }
    }
    return trimmed.toLowerCase();
  }
  return '';
}

function classifyBlastRadius(entry: EmailMigrationEntryInput): {
  phase: 1 | 2 | 3 | 4;
  blastRadius: BlastRadiusTier;
  score: number;
  rationale: string;
} {
  const hostname = extractHostname(entry.metadata);
  const tagText = (entry.tags ?? []).join(' ');
  const haystack = `${entry.path} ${hostname} ${tagText}`;
  const entryType: EntryType = entry.type ?? 'login';

  if (
    CRITICAL_KEYWORDS.test(haystack) ||
    /\b(identity|recovery|finance|bank|primary)\b/i.test(tagText)
  ) {
    return {
      phase: 1,
      blastRadius: 'critical',
      score: 95,
      rationale: 'Identity, financial, or recovery anchor — highest blast radius.',
    };
  }

  if (
    HIGH_KEYWORDS.test(haystack) ||
    entry.brokerable === true ||
    entryType === 'api_credential' ||
    entryType === 'key'
  ) {
    const bonus = entry.brokerable ? 5 : 0;
    return {
      phase: 2,
      blastRadius: 'high',
      score: 75 + bonus,
      rationale: entry.brokerable
        ? 'Broker-managed infrastructure or developer credential.'
        : 'Cloud, source control, or API/key credential with elevated blast radius.',
    };
  }

  if (MEDIUM_KEYWORDS.test(haystack) || Boolean(hostname)) {
    return {
      phase: 3,
      blastRadius: 'medium',
      score: MEDIUM_KEYWORDS.test(haystack) ? 55 : 45,
      rationale: MEDIUM_KEYWORDS.test(haystack)
        ? 'Work or communications SaaS account.'
        : 'Active web service account with recorded URL/hostname.',
    };
  }

  return {
    phase: 4,
    blastRadius: 'low',
    score: 25,
    rationale: 'Low-impact or personal account with no elevated infrastructure tags.',
  };
}

function buildSteps(
  entry: EmailMigrationEntryInput,
  matchedValue: string,
  newEmail?: string
): string[] {
  const destination = newEmail?.trim() ? newEmail.trim() : 'your new email address';
  const steps = [
    `Open "${entry.path}" provider settings and confirm active login access.`,
    `Change account email from "${matchedValue}" to "${destination}" and verify confirmation mail.`,
  ];
  if (entry.type === 'api_credential' || entry.type === 'key' || entry.brokerable) {
    steps.push('Verify webhooks, CI notifications, and active Void Broker host policies remain valid.');
  }
  steps.push('Confirm recovery/2FA backup addresses no longer reference the deprecated email.');
  steps.push(`Manually update the username/email metadata in Void for "${entry.path}" (never auto-modified).`);
  return steps;
}

/**
 * Locate every vault entry tied to a deprecated email address or domain using
 * metadata and username inspection ONLY, returning a blast-radius-ordered phased checklist.
 * Strictly read-only: never modifies vault entries.
 */
export function buildEmailMigrationPlan(
  entries: readonly (EmailMigrationEntryInput & Record<string, unknown>)[],
  options: EmailMigrationOptions
): EmailMigrationPlan {
  const { normalizedTarget, matchMode } = normalizeMigrationTarget(options.target);
  const generatedAt = options.now ?? Date.now();
  const safeNewEmail = options.newEmail?.trim() || undefined;

  const matchedItems: EmailMigrationChecklistItem[] = [];

  for (const rawEntry of entries) {
    if (!rawEntry || typeof rawEntry !== 'object') continue;
    const entry = sanitizeEntryForEmailMigration(rawEntry);
    const meta = entry.metadata ?? {};

    let matchedField = '';
    let matchedValue = '';

    for (const [key, value] of Object.entries(meta)) {
      if (!USERNAME_METADATA_KEYS.has(key.toLowerCase())) continue;
      if (matchesTarget(value, normalizedTarget, matchMode)) {
        matchedField = `metadata.${key}`;
        matchedValue = value.trim();
        break;
      }
    }

    // Fallback: inspect entry path only if it contains an email-like token
    if (!matchedField && matchesTarget(entry.path, normalizedTarget, matchMode)) {
      const emailInPath = entry.path.match(EMAIL_EXTRACT_RE)?.find((e) =>
        matchesTarget(e, normalizedTarget, matchMode)
      );
      matchedField = 'path';
      matchedValue = emailInPath ?? entry.path;
    }

    if (!matchedField) continue;

    const classification = classifyBlastRadius(entry);
    matchedItems.push({
      id: `email-mig-${entry.id}`,
      entryId: entry.id,
      path: entry.path,
      ...(entry.vaultId ? { vaultId: entry.vaultId } : {}),
      type: entry.type ?? 'login',
      matchedValue,
      matchedField,
      phase: classification.phase,
      blastRadius: classification.blastRadius,
      blastRadiusScore: classification.score,
      rationale: classification.rationale,
      steps: buildSteps(entry, matchedValue, safeNewEmail),
      completed: false,
    });
  }

  matchedItems.sort((a, b) => {
    if (a.phase !== b.phase) return a.phase - b.phase;
    if (b.blastRadiusScore !== a.blastRadiusScore) return b.blastRadiusScore - a.blastRadiusScore;
    return a.path.localeCompare(b.path);
  });

  const phases: EmailMigrationPhase[] = ([1, 2, 3, 4] as const).map((phaseNum) => {
    const def = PHASE_DEFINITIONS[phaseNum];
    return {
      phase: phaseNum,
      label: def.label,
      blastRadius: def.blastRadius,
      description: def.description,
      items: matchedItems.filter((item) => item.phase === phaseNum),
    };
  });

  return {
    target: options.target.trim(),
    normalizedTarget,
    ...(safeNewEmail ? { newEmail: safeNewEmail } : {}),
    matchMode,
    generatedAt,
    totalEntriesScanned: entries.length,
    totalMatched: matchedItems.length,
    phases,
    checklist: matchedItems,
    autoModified: false,
  };
}
