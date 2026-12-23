import { randomUUID } from 'crypto';
import type { BrokerPolicy, EntryType } from '../core/types';

export interface VoidNativeIndexEntry {
  uuid: string;
  path: string;
  type: EntryType;
  tags: string[];
  updatedAt: number;
  brokerable: boolean;
  policy?: BrokerPolicy;
  blobUuid?: string;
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
  | 'header_template_modified';

export interface PolicyEscalation {
  uuid: string;
  path: string;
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
  return (
    a.uuid === b.uuid &&
    a.path === b.path &&
    a.type === b.type &&
    a.brokerable === b.brokerable &&
    a.blobUuid === b.blobUuid &&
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
  const prevHosts = new Set(normalizeHosts(previous?.allowed_hosts ?? []));
  const prevRequireTouch = previous?.require_touch ?? true;
  const prevMaxLease = previous?.max_lease_seconds ?? 0;
  const prevInjectMode = previous?.inject_mode;
  const prevHeaderTemplate = previous?.header_template;

  if (!prevBrokerable && next.brokerable) {
    reasons.push('brokerable_enabled');
  }

  if (!prevAllowRawRead && next.allow_raw_read) {
    reasons.push('allow_raw_read_enabled');
  }

  const nextHosts = normalizeHosts(next.allowed_hosts);
  let addedHost = false;
  let addedWildcard = false;
  for (const host of nextHosts) {
    if (!prevHosts.has(host)) {
      addedHost = true;
      if (isWildcardHost(host)) {
        addedWildcard = true;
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

  if (next.max_lease_seconds > prevMaxLease) {
    reasons.push('max_lease_seconds_increased');
  }

  if (next.inject_mode === 'raw' && prevInjectMode !== 'raw') {
    reasons.push('inject_mode_widened');
  }

  if (next.brokerable && prevHeaderTemplate !== next.header_template) {
    reasons.push('header_template_modified');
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
  now: number
): VoidNativeIndexEntry {
  const proposedPolicy = getEffectivePolicyForEntry(remoteEntry);
  const reasons = isPolicyEscalation(trustedPolicy, proposedPolicy);

  if (reasons.length === 0) {
    return cloneEntry(remoteEntry);
  }

  const safePolicy = trustedPolicy ? clonePolicy(trustedPolicy) : createDefaultDenyPolicy();
  pendingPolicyEscalations.push({
    uuid: remoteEntry.uuid,
    path: remoteEntry.path,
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
      mergedTombstones[uuid] = cloneTombstone(
        remoteT.deletedAt > localT.deletedAt ? remoteT : localT
      );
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
          remoteE.updatedAt > localE.updatedAt ? remoteE : localE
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
            now
          );
          continue;
        }
      }

      // Concurrent divergence on the same UUID: keep newer at original UUID and save conflict copy
      const remoteWins = remoteE.updatedAt > localE.updatedAt;
      const conflictUuid = generateUuid();
      const trustedPolicy = getTrustedPolicy();

      if (remoteWins) {
        const winner = anchorRemoteEntryPolicy(
          remoteE,
          trustedPolicy,
          pendingPolicyEscalations,
          now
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
        const anchoredRemote = anchorRemoteEntryPolicy(
          remoteE,
          trustedPolicy,
          pendingPolicyEscalations,
          now
        );
        const conflictPath = formatConflictPath(anchoredRemote.path);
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
