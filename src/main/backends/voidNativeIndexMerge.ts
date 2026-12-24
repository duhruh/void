import { createHash, randomUUID } from 'crypto';
import type { BrokerPolicy, EntryType } from '../core/types';

export const OPAQUE_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const HOSTNAME_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

const INJECT_MODE_RANK: Record<NonNullable<BrokerPolicy['inject_mode']>, number> = {
  http_header: 1,
  http_query: 2,
  env: 3,
  raw_break_glass: 4,
  raw: 4,
};

export interface VoidNativeIndexEntry {
  uuid: string;
  path: string;
  type: EntryType;
  tags: string[];
  updatedAt: number;
  brokerable: boolean;
  policy?: BrokerPolicy;
  blobUuid?: string;
  payloadHash?: string;
  payloadUnavailable?: boolean;
  conflictOf?: string;
  conflictReason?: string;
  deviceId?: string;
}

export interface VoidNativeTombstone {
  uuid: string;
  deletedAt: number;
  deviceId?: string;
}

export interface VoidNativeIndex {
  version: 1;
  updatedAt: number;
  entries: Record<string, VoidNativeIndexEntry>;
  tombstones: Record<string, VoidNativeTombstone>;
}

export type PolicyEscalationReason =
  | 'brokerable_enabled'
  | 'allow_raw_read_enabled'
  | 'allowed_hosts_added'
  | 'wildcard_host_introduced'
  | 'require_touch_disabled'
  | 'max_lease_seconds_increased'
  | 'inject_mode_widened'
  | 'header_template_modified'
  | 'query_param_modified';

export interface PolicyEscalation {
  uuid: string;
  path: string;
  previousPath?: string;
  previousPolicy?: BrokerPolicy;
  proposedPolicy: BrokerPolicy;
  reasons: PolicyEscalationReason[];
  detectedAt: number;
}

export interface IndexMergeConflict {
  kind: 'concurrent_edit' | 'edit_vs_delete';
  originalUuid: string;
  conflictUuid?: string;
  path: string;
  keptSide: 'local' | 'remote';
  conflictCopyPath?: string;
  reason: string;
}

export interface MergeVoidNativeIndicesOptions {
  generateUuid?: () => string;
  localTrustedPolicies?: Record<string, BrokerPolicy>;
  now?: number;
}

export interface MergeVoidNativeIndicesResult {
  merged: VoidNativeIndex;
  conflicts: IndexMergeConflict[];
  pendingPolicyEscalations: PolicyEscalation[];
  changedFromLocal: boolean;
  changedFromRemote: boolean;
}

export function createEmptyVoidNativeIndex(now = Date.now()): VoidNativeIndex {
  return {
    version: 1,
    updatedAt: now,
    entries: {},
    tombstones: {},
  };
}

export function createDefaultDenyPolicy(): BrokerPolicy {
  return {
    brokerable: false,
    allow_raw_read: false,
    allowed_hosts: [],
    require_touch: true,
    max_lease_seconds: 0,
  };
}

export function isValidAllowedHost(host: unknown): host is string {
  if (typeof host !== 'string' || host.length === 0 || host.length > 253) {
    return false;
  }
  if (/[\s\u0000-\u001f\u007f]/.test(host)) {
    return false;
  }
  if (/[:/\\?#@]/.test(host)) {
    return false;
  }
  if (host === '*') {
    return true;
  }
  const hostname = host.startsWith('*.') ? host.slice(2) : host;
  if (hostname.length === 0 || hostname.includes('*')) {
    return false;
  }
  const labels = hostname.split('.');
  return labels.every((label) => HOSTNAME_LABEL_RE.test(label));
}

export function isValidBrokerPolicy(value: unknown): value is BrokerPolicy {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (
    typeof obj.brokerable !== 'boolean' ||
    typeof obj.allow_raw_read !== 'boolean' ||
    typeof obj.require_touch !== 'boolean'
  ) {
    return false;
  }
  if (
    typeof obj.max_lease_seconds !== 'number' ||
    !Number.isFinite(obj.max_lease_seconds) ||
    obj.max_lease_seconds < 0
  ) {
    return false;
  }
  if (!Array.isArray(obj.allowed_hosts) || !obj.allowed_hosts.every(isValidAllowedHost)) {
    return false;
  }
  if (
    obj.inject_mode !== undefined &&
    obj.inject_mode !== 'http_header' &&
    obj.inject_mode !== 'http_query' &&
    obj.inject_mode !== 'env' &&
    obj.inject_mode !== 'raw_break_glass' &&
    obj.inject_mode !== 'raw'
  ) {
    return false;
  }
  if (obj.header_template !== undefined && typeof obj.header_template !== 'string') {
    return false;
  }
  if (obj.query_param !== undefined && typeof obj.query_param !== 'string') {
    return false;
  }
  return true;
}

/**
 * Computes a deterministic SHA-256 hex digest of an entry's encrypted payload fields
 * using canonically sorted JSON keys so concurrent secret/body/metadata edits are
 * detected during encrypted index merges.
 */
export function computeEntryPayloadHash(payload: {
  secret: string;
  metadata: Record<string, string>;
  body: string;
  totpUri?: string;
  attachmentRef?: string;
  blobUuid?: string;
}): string {
  const sortedMetadata: Record<string, string> = {};
  for (const key of Object.keys(payload.metadata ?? {}).sort()) {
    sortedMetadata[key] = payload.metadata[key];
  }
  const canonical: Record<string, unknown> = {
    attachmentRef: payload.attachmentRef ?? null,
    blobUuid: payload.blobUuid ?? null,
    body: payload.body,
    metadata: sortedMetadata,
    secret: payload.secret,
  };
  if (payload.totpUri !== undefined && payload.totpUri !== '') {
    canonical.totpUri = payload.totpUri;
  }
  return createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

function getInjectModeRank(mode: unknown): number {
  if (mode === undefined) {
    return 0;
  }
  if (typeof mode === 'string' && Object.prototype.hasOwnProperty.call(INJECT_MODE_RANK, mode)) {
    return INJECT_MODE_RANK[mode as NonNullable<BrokerPolicy['inject_mode']>];
  }
  return Number.POSITIVE_INFINITY;
}

function clonePolicy(policy: BrokerPolicy): BrokerPolicy {
  return {
    ...policy,
    allowed_hosts: [...policy.allowed_hosts],
  };
}

function cloneEntry(entry: VoidNativeIndexEntry): VoidNativeIndexEntry {
  return {
    ...entry,
    tags: [...entry.tags],
    ...(entry.policy !== undefined ? { policy: clonePolicy(entry.policy) } : {}),
  };
}

function cloneTombstone(tombstone: VoidNativeTombstone): VoidNativeTombstone {
  return { ...tombstone };
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase();
}

function normalizeHosts(hosts: string[]): string[] {
  return Array.from(new Set(hosts.map(normalizeHost))).sort();
}

function normalizeTags(tags: string[]): string[] {
  return Array.from(new Set(tags)).sort();
}

function isWildcardHost(host: string): boolean {
  return host.includes('*');
}

function policiesEqual(a: BrokerPolicy | undefined, b: BrokerPolicy | undefined): boolean {
  if (a === undefined && b === undefined) {
    return true;
  }
  if (a === undefined || b === undefined) {
    return false;
  }
  const hostsA = normalizeHosts(a.allowed_hosts);
  const hostsB = normalizeHosts(b.allowed_hosts);
  if (hostsA.length !== hostsB.length || hostsA.some((h, i) => h !== hostsB[i])) {
    return false;
  }
  return (
    a.brokerable === b.brokerable &&
    a.allow_raw_read === b.allow_raw_read &&
    a.inject_mode === b.inject_mode &&
    a.header_template === b.header_template &&
    a.query_param === b.query_param &&
    a.require_touch === b.require_touch &&
    a.max_lease_seconds === b.max_lease_seconds
  );
}

function entriesContentEqual(a: VoidNativeIndexEntry, b: VoidNativeIndexEntry): boolean {
  const tagsA = normalizeTags(a.tags);
  const tagsB = normalizeTags(b.tags);
  if (tagsA.length !== tagsB.length || tagsA.some((t, i) => t !== tagsB[i])) {
    return false;
  }
  if (a.payloadHash !== undefined || b.payloadHash !== undefined) {
    if (a.payloadHash !== b.payloadHash) {
      return false;
    }
  }
  return (
    a.uuid === b.uuid &&
    a.path === b.path &&
    a.type === b.type &&
    a.brokerable === b.brokerable &&
    a.blobUuid === b.blobUuid &&
    Boolean(a.payloadUnavailable) === Boolean(b.payloadUnavailable) &&
    a.conflictOf === b.conflictOf &&
    a.conflictReason === b.conflictReason &&
    policiesEqual(a.policy, b.policy)
  );
}

function indicesStructurallyEqual(a: VoidNativeIndex, b: VoidNativeIndex): boolean {
  const entryKeysA = Object.keys(a.entries).sort();
  const entryKeysB = Object.keys(b.entries).sort();
  if (entryKeysA.length !== entryKeysB.length) {
    return false;
  }
  for (let i = 0; i < entryKeysA.length; i += 1) {
    const key = entryKeysA[i];
    if (key !== entryKeysB[i]) {
      return false;
    }
    const ea = a.entries[key];
    const eb = b.entries[key];
    if (!entriesContentEqual(ea, eb) || ea.updatedAt !== eb.updatedAt) {
      return false;
    }
  }

  const tombKeysA = Object.keys(a.tombstones).sort();
  const tombKeysB = Object.keys(b.tombstones).sort();
  if (tombKeysA.length !== tombKeysB.length) {
    return false;
  }
  for (let i = 0; i < tombKeysA.length; i += 1) {
    const key = tombKeysA[i];
    if (key !== tombKeysB[i]) {
      return false;
    }
    if (a.tombstones[key].deletedAt !== b.tombstones[key].deletedAt) {
      return false;
    }
  }

  return true;
}

/**
 * Detects whether transitioning from `previous` BrokerPolicy to `next` escalates privileges.
 * Narrowing or restricting policies always returns an empty array.
 */
export function isPolicyEscalation(
  previous: BrokerPolicy | undefined,
  next: BrokerPolicy | undefined
): PolicyEscalationReason[] {
  if (next === undefined) {
    return [];
  }

  const reasons: PolicyEscalationReason[] = [];

  const prevBrokerable = previous?.brokerable ?? false;
  const prevAllowRawRead = previous?.allow_raw_read ?? false;
  const prevHosts = new Set(normalizeHosts(Array.isArray(previous?.allowed_hosts) ? previous.allowed_hosts : []));
  const prevRequireTouch = previous?.require_touch ?? true;
  const prevMaxLease =
    typeof previous?.max_lease_seconds === 'number' &&
    Number.isFinite(previous.max_lease_seconds) &&
    previous.max_lease_seconds >= 0
      ? previous.max_lease_seconds
      : 0;
  const prevInjectMode = previous?.inject_mode;
  const prevHeaderTemplate = previous?.header_template;
  const prevQueryParam = previous?.query_param;

  if (!prevBrokerable && next.brokerable) {
    reasons.push('brokerable_enabled');
  }

  if (!prevAllowRawRead && next.allow_raw_read) {
    reasons.push('allow_raw_read_enabled');
  }

  let addedHost = false;
  let addedWildcard = false;
  if (!Array.isArray(next.allowed_hosts)) {
    addedHost = true;
  } else {
    const nextHosts = normalizeHosts(next.allowed_hosts);
    for (const host of nextHosts) {
      if (!isValidAllowedHost(host) || !prevHosts.has(host)) {
        addedHost = true;
        if (isWildcardHost(host)) {
          addedWildcard = true;
        }
      }
    }
  }
  if (addedHost) {
    reasons.push('allowed_hosts_added');
  }
  if (addedWildcard) {
    reasons.push('wildcard_host_introduced');
  }

  if (prevRequireTouch && !next.require_touch) {
    reasons.push('require_touch_disabled');
  }

  const nextMaxLease: unknown = next.max_lease_seconds;
  if (
    typeof nextMaxLease !== 'number' ||
    !Number.isFinite(nextMaxLease) ||
    nextMaxLease < 0 ||
    nextMaxLease > prevMaxLease
  ) {
    reasons.push('max_lease_seconds_increased');
  }

  if (getInjectModeRank(next.inject_mode) > getInjectModeRank(prevInjectMode)) {
    reasons.push('inject_mode_widened');
  }

  if (prevHeaderTemplate !== next.header_template) {
    reasons.push('header_template_modified');
  }

  if (prevQueryParam !== next.query_param) {
    reasons.push('query_param_modified');
  }

  return reasons;
}

function getEffectivePolicyForEntry(
  entry: VoidNativeIndexEntry | undefined
): BrokerPolicy | undefined {
  if (!entry) {
    return undefined;
  }
  if (entry.policy !== undefined) {
    return entry.policy;
  }
  if (entry.brokerable) {
    return {
      ...createDefaultDenyPolicy(),
      brokerable: true,
    };
  }
  return undefined;
}

function anchorRemoteEntryPolicy(
  remoteEntry: VoidNativeIndexEntry,
  trustedPolicy: BrokerPolicy | undefined,
  pendingPolicyEscalations: PolicyEscalation[],
  now: number,
  options?: { targetUuid?: string; targetPath?: string; previousPath?: string }
): VoidNativeIndexEntry {
  const proposedPolicy = getEffectivePolicyForEntry(remoteEntry);
  const reasons = isPolicyEscalation(trustedPolicy, proposedPolicy);

  if (reasons.length === 0) {
    return cloneEntry(remoteEntry);
  }

  const safePolicy = trustedPolicy ? clonePolicy(trustedPolicy) : createDefaultDenyPolicy();
  pendingPolicyEscalations.push({
    uuid: options?.targetUuid ?? remoteEntry.uuid,
    path: options?.targetPath ?? remoteEntry.path,
    ...(options?.previousPath !== undefined ? { previousPath: options.previousPath } : {}),
    ...(trustedPolicy !== undefined ? { previousPolicy: clonePolicy(trustedPolicy) } : {}),
    proposedPolicy: clonePolicy(proposedPolicy!),
    reasons,
    detectedAt: now,
  });

  return {
    ...cloneEntry(remoteEntry),
    brokerable: safePolicy.brokerable,
    policy: safePolicy,
  };
}

/**
 * Symmetric deterministic comparison returning > 0 when `remoteE` should win over `localE`,
 * < 0 when `localE` should win, and 0 if tie-break fields are identical.
 */
function compareEntriesDeterministic(
  localE: VoidNativeIndexEntry,
  remoteE: VoidNativeIndexEntry
): number {
  if (remoteE.updatedAt !== localE.updatedAt) {
    return remoteE.updatedAt > localE.updatedAt ? 1 : -1;
  }
  const localDevice = localE.deviceId ?? '';
  const remoteDevice = remoteE.deviceId ?? '';
  if (remoteDevice !== localDevice) {
    return remoteDevice > localDevice ? 1 : -1;
  }
  const localHash = localE.payloadHash ?? '';
  const remoteHash = remoteE.payloadHash ?? '';
  if (remoteHash !== localHash) {
    return remoteHash > localHash ? 1 : -1;
  }
  if (remoteE.path !== localE.path) {
    return remoteE.path > localE.path ? 1 : -1;
  }
  return 0;
}

function resolveSideState(
  entry: VoidNativeIndexEntry | undefined,
  tombstone: VoidNativeTombstone | undefined
): { entry?: VoidNativeIndexEntry; tombstone?: VoidNativeTombstone } {
  if (entry && tombstone) {
    if (entry.updatedAt > tombstone.deletedAt) {
      return { entry };
    }
    return { tombstone };
  }
  if (entry) {
    return { entry };
  }
  if (tombstone) {
    return { tombstone };
  }
  return {};
}

function formatConflictPath(originalPath: string): string {
  return `${originalPath} (conflict)`;
}

/**
 * Deterministic 3-way JSON index merge by entry UUID, `updatedAt`, and delete tombstones,
 * with zero-data-loss conflict copies and remote `BrokerPolicy` trust anchoring.
 */
export function mergeVoidNativeIndices(
  base: VoidNativeIndex | null,
  local: VoidNativeIndex,
  remote: VoidNativeIndex,
  options: MergeVoidNativeIndicesOptions = {}
): MergeVoidNativeIndicesResult {
  const generateUuid = options.generateUuid ?? (() => randomUUID());
  const localTrustedPolicies = options.localTrustedPolicies ?? {};
  const now = options.now ?? Date.now();

  const mergedEntries: Record<string, VoidNativeIndexEntry> = {};
  const mergedTombstones: Record<string, VoidNativeTombstone> = {};
  const conflicts: IndexMergeConflict[] = [];
  const pendingPolicyEscalations: PolicyEscalation[] = [];

  const allUuids = new Set<string>([
    ...(base ? Object.keys(base.entries) : []),
    ...(base ? Object.keys(base.tombstones) : []),
    ...Object.keys(local.entries),
    ...Object.keys(local.tombstones),
    ...Object.keys(remote.entries),
    ...Object.keys(remote.tombstones),
  ]);

  const sortedUuids = Array.from(allUuids).sort();

  for (const uuid of sortedUuids) {
    const baseState = base
      ? resolveSideState(base.entries[uuid], base.tombstones[uuid])
      : {};
    const localState = resolveSideState(local.entries[uuid], local.tombstones[uuid]);
    const remoteState = resolveSideState(remote.entries[uuid], remote.tombstones[uuid]);

    const baseE = baseState.entry;
    const localE = localState.entry;
    const localT = localState.tombstone;
    const remoteE = remoteState.entry;
    const remoteT = remoteState.tombstone;

    const getTrustedPolicy = (): BrokerPolicy | undefined => {
      if (Object.prototype.hasOwnProperty.call(localTrustedPolicies, uuid)) {
        return localTrustedPolicies[uuid];
      }
      if (localE !== undefined) {
        return getEffectivePolicyForEntry(localE);
      }
      if (baseE !== undefined) {
        return getEffectivePolicyForEntry(baseE);
      }
      return undefined;
    };

    // Case 1: Both sides deleted
    if (localT && remoteT) {
      const remoteTombWins =
        remoteT.deletedAt !== localT.deletedAt
          ? remoteT.deletedAt > localT.deletedAt
          : (remoteT.deviceId ?? '') > (localT.deviceId ?? '');
      mergedTombstones[uuid] = cloneTombstone(remoteTombWins ? remoteT : localT);
      continue;
    }

    // Case 2: Only local has entry
    if (localE && !remoteE && !remoteT) {
      mergedEntries[uuid] = cloneEntry(localE);
      continue;
    }

    // Case 3: Only remote has entry
    if (remoteE && !localE && !localT) {
      mergedEntries[uuid] = anchorRemoteEntryPolicy(
        remoteE,
        getTrustedPolicy(),
        pendingPolicyEscalations,
        now
      );
      continue;
    }

    // Case 4: Only local has tombstone
    if (localT && !remoteE && !remoteT) {
      mergedTombstones[uuid] = cloneTombstone(localT);
      continue;
    }

    // Case 5: Only remote has tombstone
    if (remoteT && !localE && !localT) {
      mergedTombstones[uuid] = cloneTombstone(remoteT);
      continue;
    }

    // Case 6: Local deleted, remote has entry
    if (localT && remoteE) {
      const remoteEdited = baseE
        ? !entriesContentEqual(baseE, remoteE)
        : remoteE.updatedAt > localT.deletedAt;

      if (remoteEdited) {
        const anchored = anchorRemoteEntryPolicy(
          remoteE,
          getTrustedPolicy(),
          pendingPolicyEscalations,
          now
        );
        mergedEntries[uuid] = anchored;
        conflicts.push({
          kind: 'edit_vs_delete',
          originalUuid: uuid,
          path: anchored.path,
          keptSide: 'remote',
          reason: 'Remote edited entry while local deleted it; preserving edited entry.',
        });
      } else {
        mergedTombstones[uuid] = cloneTombstone(localT);
      }
      continue;
    }

    // Case 7: Remote deleted, local has entry
    if (remoteT && localE) {
      const localEdited = baseE
        ? !entriesContentEqual(baseE, localE)
        : localE.updatedAt > remoteT.deletedAt;

      if (localEdited) {
        mergedEntries[uuid] = cloneEntry(localE);
        conflicts.push({
          kind: 'edit_vs_delete',
          originalUuid: uuid,
          path: localE.path,
          keptSide: 'local',
          reason: 'Local edited entry while remote deleted it; preserving edited entry.',
        });
      } else {
        mergedTombstones[uuid] = cloneTombstone(remoteT);
      }
      continue;
    }

    // Case 8: Both sides have entry
    if (localE && remoteE) {
      if (entriesContentEqual(localE, remoteE)) {
        mergedEntries[uuid] = cloneEntry(
          compareEntriesDeterministic(localE, remoteE) > 0 ? remoteE : localE
        );
        continue;
      }

      if (baseE) {
        const localChanged = !entriesContentEqual(baseE, localE);
        const remoteChanged = !entriesContentEqual(baseE, remoteE);

        if (localChanged && !remoteChanged) {
          mergedEntries[uuid] = cloneEntry(localE);
          continue;
        }
        if (!localChanged && remoteChanged) {
          mergedEntries[uuid] = anchorRemoteEntryPolicy(
            remoteE,
            getTrustedPolicy(),
            pendingPolicyEscalations,
            now,
            localE.path !== remoteE.path ? { previousPath: localE.path } : undefined
          );
          continue;
        }
      }

      // Concurrent divergence on the same UUID: keep deterministic winner at original UUID and save conflict copy
      const remoteWins = compareEntriesDeterministic(localE, remoteE) > 0;
      const conflictUuid = generateUuid();
      const trustedPolicy = getTrustedPolicy();
      const previousPath = localE.path !== remoteE.path ? localE.path : undefined;

      if (remoteWins) {
        const winner = anchorRemoteEntryPolicy(
          remoteE,
          trustedPolicy,
          pendingPolicyEscalations,
          now,
          previousPath !== undefined ? { previousPath } : undefined
        );
        const conflictPath = formatConflictPath(localE.path);
        const conflictCopy: VoidNativeIndexEntry = {
          ...cloneEntry(localE),
          uuid: conflictUuid,
          path: conflictPath,
          conflictOf: uuid,
          conflictReason: 'concurrent_edit',
        };
        mergedEntries[uuid] = winner;
        mergedEntries[conflictUuid] = conflictCopy;
        conflicts.push({
          kind: 'concurrent_edit',
          originalUuid: uuid,
          conflictUuid,
          path: winner.path,
          keptSide: 'remote',
          conflictCopyPath: conflictPath,
          reason: 'Both local and remote modified this entry concurrently.',
        });
      } else {
        const winner = cloneEntry(localE);
        const conflictPath = formatConflictPath(remoteE.path);
        const anchoredRemote = anchorRemoteEntryPolicy(
          remoteE,
          trustedPolicy,
          pendingPolicyEscalations,
          now,
          {
            targetUuid: conflictUuid,
            targetPath: conflictPath,
            ...(previousPath !== undefined ? { previousPath } : {}),
          }
        );
        const conflictCopy: VoidNativeIndexEntry = {
          ...anchoredRemote,
          uuid: conflictUuid,
          path: conflictPath,
          conflictOf: uuid,
          conflictReason: 'concurrent_edit',
        };
        mergedEntries[uuid] = winner;
        mergedEntries[conflictUuid] = conflictCopy;
        conflicts.push({
          kind: 'concurrent_edit',
          originalUuid: uuid,
          conflictUuid,
          path: winner.path,
          keptSide: 'local',
          conflictCopyPath: conflictPath,
          reason: 'Both local and remote modified this entry concurrently.',
        });
      }
    }
  }

  const candidateMerged: VoidNativeIndex = {
    version: 1,
    updatedAt: Math.max(local.updatedAt, remote.updatedAt),
    entries: mergedEntries,
    tombstones: mergedTombstones,
  };

  const changedFromLocal = !indicesStructurallyEqual(candidateMerged, local);
  const changedFromRemote = !indicesStructurallyEqual(candidateMerged, remote);

  if (changedFromLocal || changedFromRemote) {
    candidateMerged.updatedAt = Math.max(now, local.updatedAt, remote.updatedAt);
  }

  return {
    merged: candidateMerged,
    conflicts,
    pendingPolicyEscalations,
    changedFromLocal,
    changedFromRemote,
  };
}
