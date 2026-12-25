import type { BrokerLease } from '../broker/types';
import type { EntryType } from '../core/types';

export type PanicPriorityTier = 'critical' | 'high' | 'medium' | 'low';

export interface IncidentEntryInput {
  id: string;
  path: string;
  vaultId?: string;
  type?: EntryType;
  tags?: string[];
  brokerable?: boolean;
  updatedAt?: number;
  metadata?: Record<string, string>;
}

export interface RevokedLeaseSummary {
  leaseId: string;
  callerName: string;
  handle: string;
  scope: string;
  expiresAt: number;
}

export interface AffectedCredentialItem {
  entryId: string;
  path: string;
  vaultId?: string;
  type: EntryType;
  priority: PanicPriorityTier;
  score: number;
  matchedBy: string[];
  hadActiveLease: boolean;
  brokerable: boolean;
  action: string;
}

export interface IncidentPanicDeps {
  listActiveLeases: () => BrokerLease[];
  purgeAllLeases: () => number;
  purgeClipboard: () => boolean | Promise<boolean>;
  purgeInMemoryCaches: () => void | Promise<void>;
  listEntries?: () => IncidentEntryInput[] | Promise<IncidentEntryInput[]>;
  now?: () => number;
}

export interface IncidentPanicRequest {
  /** Optional compromised device name, key ID, recipient ID, or tag to scope affected credentials. */
  compromisedSelector?: string;
  vaultId?: string;
}

export interface IncidentPanicReport {
  executedAt: number;
  compromisedSelector?: string;
  revokedLeaseCount: number;
  revokedLeases: RevokedLeaseSummary[];
  clipboardPurged: boolean;
  cachesPurged: boolean;
  affectedCredentials: AffectedCredentialItem[];
  rotationChecklist: AffectedCredentialItem[];
  warnings: string[];
  /** Hard invariant: Incident / Panic Mode is 100% deterministic and never invokes AI. */
  aiUsed: false;
}

const LINKED_METADATA_KEYS = new Set([
  'device',
  'device_id',
  'deviceid',
  'key',
  'key_id',
  'keyid',
  'recipient',
  'recipients',
  'yubikey',
  'hardware_key',
  'machine',
  'host',
  'hostname',
  'owner',
  'note',
  'notes',
]);

const CRITICAL_RE =
  /\b(root|admin|bank|finance|chase|fidelity|vanguard|stripe|paypal|coinbase|google|apple|microsoft|proton|okta|auth0|1password|bitwarden|recovery|dns|registrar|master)\b/i;
const HIGH_RE =
  /\b(aws|gcp|azure|cloudflare|github|gitlab|bitbucket|ssh|docker|npm|pypi|terraform|kubernetes|k8s|prod|production|api)\b/i;

function computePanicPriority(
  entry: IncidentEntryInput,
  hadActiveLease: boolean
): { priority: PanicPriorityTier; score: number } {
  const haystack = `${entry.path} ${(entry.tags ?? []).join(' ')}`;
  let score = 20;
  if (CRITICAL_RE.test(haystack)) score += 50;
  else if (
    HIGH_RE.test(haystack) ||
    entry.brokerable === true ||
    entry.type === 'api_credential' ||
    entry.type === 'key'
  ) {
    score += 35;
  }

  if (hadActiveLease) score += 30;
  if (entry.brokerable) score += 10;

  const clamped = Math.min(100, score);
  const priority: PanicPriorityTier =
    clamped >= 75 ? 'critical' : clamped >= 55 ? 'high' : clamped >= 35 ? 'medium' : 'low';
  return { priority, score: clamped };
}

function buildRotationAction(entry: IncidentEntryInput, hadActiveLease: boolean): string {
  if (hadActiveLease) {
    return `Immediately revoke/rotate "${entry.path}" — it had an active Void Broker lease during the incident.`;
  }
  if (entry.type === 'api_credential' || entry.type === 'key') {
    return `Revoke existing API key/token for "${entry.path}" at provider and generate a new credential.`;
  }
  return `Change password, revoke active sessions, and verify MFA/recovery settings for "${entry.path}".`;
}

function matchEntryAgainstSelector(
  entry: IncidentEntryInput,
  selectorLower: string
): string[] {
  const matches: string[] = [];

  if (entry.path.toLowerCase().includes(selectorLower)) {
    matches.push('path');
  }
  if (Array.isArray(entry.tags) && entry.tags.some((t) => t.toLowerCase().includes(selectorLower))) {
    matches.push('tags');
  }
  if (entry.metadata && typeof entry.metadata === 'object') {
    for (const [key, value] of Object.entries(entry.metadata)) {
      if (typeof value !== 'string') continue;
      if (!LINKED_METADATA_KEYS.has(key.toLowerCase())) continue;
      if (value.toLowerCase().includes(selectorLower)) {
        matches.push(`metadata.${key}`);
      }
    }
  }
  return matches;
}

/**
 * Deterministic one-command Incident / Panic Mode:
 * 1. Captures active lease summaries (non-secret) and immediately revokes 100% of Void Broker leases.
 * 2. Purges clipboard and in-RAM caches (independent of AI state).
 * 3. Identifies every credential linked to a compromised device/key (or active leases/brokerable items).
 * 4. Outputs a blast-radius-prioritized rotation checklist.
 *
 * Works identically when AI is completely disabled. Never invokes any AI provider.
 */
export async function runIncidentPanic(
  deps: IncidentPanicDeps,
  request: IncidentPanicRequest = {}
): Promise<IncidentPanicReport> {
  const executedAt = deps.now ? deps.now() : Date.now();
  const warnings: string[] = [];
  const selectorRaw = request.compromisedSelector?.trim() || undefined;
  const selectorLower = selectorRaw?.toLowerCase();

  // 1. Capture active leases (non-secret summary only) and immediately revoke 100% of them.
  let activeLeases: BrokerLease[] = [];
  try {
    activeLeases = deps.listActiveLeases() ?? [];
  } catch (err: unknown) {
    warnings.push(`Could not enumerate leases before purge: ${err instanceof Error ? err.message : 'error'}`);
  }

  const revokedLeases: RevokedLeaseSummary[] = activeLeases.map((lease) => ({
    leaseId: lease.leaseId,
    callerName: lease.callerName,
    handle: lease.handle,
    scope: lease.scope,
    expiresAt: lease.expiresAt,
  }));

  let purgedCount = 0;
  try {
    purgedCount = deps.purgeAllLeases();
  } catch (err: unknown) {
    warnings.push(`Lease purge encountered an error: ${err instanceof Error ? err.message : 'error'}`);
  }
  const revokedLeaseCount = Math.max(purgedCount, revokedLeases.length);

  // Track handles that held active leases so they are prioritized first.
  const leasedHandlesLower = new Set(revokedLeases.map((l) => l.handle.toLowerCase()));

  // 2. Purge clipboard.
  let clipboardPurged = false;
  try {
    clipboardPurged = Boolean(await deps.purgeClipboard());
  } catch (err: unknown) {
    warnings.push(`Clipboard purge error: ${err instanceof Error ? err.message : 'error'}`);
  }

  // 3. Purge all in-RAM caches.
  let cachesPurged = false;
  try {
    await deps.purgeInMemoryCaches();
    cachesPurged = true;
  } catch (err: unknown) {
    warnings.push(`In-memory cache purge error: ${err instanceof Error ? err.message : 'error'}`);
  }

  // 4. Enumerate affected credentials and build prioritized rotation checklist.
  const affectedCredentials: AffectedCredentialItem[] = [];
  if (deps.listEntries) {
    try {
      const entries = await deps.listEntries();
      for (const entry of entries) {
        if (!entry || typeof entry !== 'object') continue;
        const matchedBy: string[] = [];

        const entryHandleLower = `void://${entry.vaultId ? `${entry.vaultId}/` : ''}${entry.path}`.toLowerCase();
        const hadActiveLease =
          leasedHandlesLower.has(entryHandleLower) ||
          Array.from(leasedHandlesLower).some((h) => h.endsWith(`/${entry.path.toLowerCase()}`));

        if (hadActiveLease) {
          matchedBy.push('active_lease');
        }

        if (selectorLower) {
          matchedBy.push(...matchEntryAgainstSelector(entry, selectorLower));
        } else if (entry.brokerable || entry.type === 'api_credential' || entry.type === 'key') {
          matchedBy.push(entry.brokerable ? 'brokerable' : `type:${entry.type}`);
        }

        if (matchedBy.length === 0) continue;

        const { priority, score } = computePanicPriority(entry, hadActiveLease);
        affectedCredentials.push({
          entryId: entry.id,
          path: entry.path,
          ...(entry.vaultId ? { vaultId: entry.vaultId } : {}),
          type: entry.type ?? 'login',
          priority,
          score,
          matchedBy: Array.from(new Set(matchedBy)),
          hadActiveLease,
          brokerable: Boolean(entry.brokerable),
          action: buildRotationAction(entry, hadActiveLease),
        });
      }
    } catch (err: unknown) {
      warnings.push(
        `Could not scan vault entries for affected credentials: ${err instanceof Error ? err.message : 'error'}`
      );
    }
  }

  const ordered = [...affectedCredentials].sort((a, b) => {
    if (a.hadActiveLease !== b.hadActiveLease) return a.hadActiveLease ? -1 : 1;
    if (b.score !== a.score) return b.score - a.score;
    return a.path.localeCompare(b.path);
  });

  return {
    executedAt,
    ...(selectorRaw ? { compromisedSelector: selectorRaw } : {}),
    revokedLeaseCount,
    revokedLeases,
    clipboardPurged,
    cachesPurged,
    affectedCredentials: ordered,
    rotationChecklist: ordered,
    warnings,
    aiUsed: false,
  };
}
