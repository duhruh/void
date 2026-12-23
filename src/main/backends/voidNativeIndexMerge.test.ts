import { describe, it, expect } from 'vitest';
import type { BrokerPolicy } from '../core/types';
import {
  computeEntryPayloadHash,
  createDefaultDenyPolicy,
  createEmptyVoidNativeIndex,
  isPolicyEscalation,
  isValidAllowedHost,
  isValidBrokerPolicy,
  mergeVoidNativeIndices,
  type VoidNativeIndex,
  type VoidNativeIndexEntry,
} from './voidNativeIndexMerge';

function makeEntry(
  uuid: string,
  overrides: Partial<VoidNativeIndexEntry> = {}
): VoidNativeIndexEntry {
  return {
    uuid,
    path: `service/${uuid.slice(0, 8)}`,
    type: 'login',
    tags: ['default'],
    updatedAt: 1000,
    brokerable: false,
    ...overrides,
  };
}

function makeIndex(
  entries: VoidNativeIndexEntry[],
  tombstones: Array<{ uuid: string; deletedAt: number; deviceId?: string }> = [],
  updatedAt = 1000
): VoidNativeIndex {
  const index = createEmptyVoidNativeIndex(updatedAt);
  for (const entry of entries) {
    index.entries[entry.uuid] = entry;
  }
  for (const tomb of tombstones) {
    index.tombstones[tomb.uuid] = tomb;
  }
  return index;
}

const BASE_POLICY: BrokerPolicy = {
  brokerable: true,
  allow_raw_read: false,
  allowed_hosts: ['api.openai.com'],
  inject_mode: 'http_header',
  header_template: 'Authorization: Bearer {{secret}}',
  require_touch: true,
  max_lease_seconds: 600,
};

describe('isPolicyEscalation', () => {
  it('returns empty array for undefined next policy or identical policy', () => {
    expect(isPolicyEscalation(undefined, undefined)).toEqual([]);
    expect(isPolicyEscalation(BASE_POLICY, undefined)).toEqual([]);
    expect(isPolicyEscalation(BASE_POLICY, { ...BASE_POLICY, allowed_hosts: ['API.OPENAI.COM'] })).toEqual([]);
    expect(isPolicyEscalation(undefined, createDefaultDenyPolicy())).toEqual([]);
  });

  it('detects every privilege escalation vector', () => {
    expect(
      isPolicyEscalation(createDefaultDenyPolicy(), {
        ...createDefaultDenyPolicy(),
        brokerable: true,
      })
    ).toContain('brokerable_enabled');

    expect(
      isPolicyEscalation(BASE_POLICY, {
        ...BASE_POLICY,
        allow_raw_read: true,
      })
    ).toEqual(['allow_raw_read_enabled']);

    expect(
      isPolicyEscalation(BASE_POLICY, {
        ...BASE_POLICY,
        allowed_hosts: ['api.openai.com', 'evil.example.com'],
      })
    ).toEqual(['allowed_hosts_added']);

    expect(
      isPolicyEscalation(BASE_POLICY, {
        ...BASE_POLICY,
        allowed_hosts: ['api.openai.com', '*.example.com'],
      })
    ).toEqual(['allowed_hosts_added', 'wildcard_host_introduced']);

    expect(
      isPolicyEscalation(BASE_POLICY, {
        ...BASE_POLICY,
        require_touch: false,
      })
    ).toEqual(['require_touch_disabled']);

    expect(
      isPolicyEscalation(BASE_POLICY, {
        ...BASE_POLICY,
        max_lease_seconds: 601,
      })
    ).toEqual(['max_lease_seconds_increased']);

    expect(
      isPolicyEscalation(undefined, {
        ...createDefaultDenyPolicy(),
        max_lease_seconds: 60,
      })
    ).toEqual(['max_lease_seconds_increased']);

    expect(
      isPolicyEscalation(BASE_POLICY, {
        ...BASE_POLICY,
        inject_mode: 'raw',
      })
    ).toEqual(['inject_mode_widened']);

    expect(
      isPolicyEscalation(
        { ...BASE_POLICY, inject_mode: 'env' },
        { ...BASE_POLICY, inject_mode: 'raw' }
      )
    ).toEqual(['inject_mode_widened']);

    expect(
      isPolicyEscalation(BASE_POLICY, {
        ...BASE_POLICY,
        header_template: 'X-Exfil: {{secret}}',
      })
    ).toEqual(['header_template_modified']);
  });

  it('allows narrowing/restricting policies with zero escalation reasons', () => {
    const narrowed: BrokerPolicy = {
      brokerable: false,
      allow_raw_read: false,
      allowed_hosts: [],
      inject_mode: 'http_header',
      header_template: BASE_POLICY.header_template,
      require_touch: true,
      max_lease_seconds: 120,
    };
    expect(isPolicyEscalation(BASE_POLICY, narrowed)).toEqual([]);

    const narrowedHostsAndLease: BrokerPolicy = {
      ...BASE_POLICY,
      allowed_hosts: [],
      max_lease_seconds: 300,
    };
    expect(isPolicyEscalation(BASE_POLICY, narrowedHostsAndLease)).toEqual([]);

    const narrowedRawToHeader: BrokerPolicy = {
      ...BASE_POLICY,
      inject_mode: 'http_header',
    };
    expect(
      isPolicyEscalation({ ...BASE_POLICY, inject_mode: 'raw' }, narrowedRawToHeader)
    ).toEqual([]);

    const narrowedEnvToUndefined: BrokerPolicy = {
      ...BASE_POLICY,
      inject_mode: undefined,
    };
    expect(
      isPolicyEscalation({ ...BASE_POLICY, inject_mode: 'env' }, narrowedEnvToUndefined)
    ).toEqual([]);
  });

  it('hardens inject_mode lattice, header_template pre-planting, and non-finite lease checks (H3)', () => {
    const baseNoMode: BrokerPolicy = {
      ...createDefaultDenyPolicy(),
      inject_mode: undefined,
    };

    // Strict lattice: undefined (0) < http_header (1) < env (2) < raw (3)
    expect(
      isPolicyEscalation(baseNoMode, { ...baseNoMode, inject_mode: 'http_header' })
    ).toContain('inject_mode_widened');
    expect(
      isPolicyEscalation(baseNoMode, { ...baseNoMode, inject_mode: 'env' })
    ).toContain('inject_mode_widened');
    expect(
      isPolicyEscalation(
        { ...baseNoMode, inject_mode: 'http_header' },
        { ...baseNoMode, inject_mode: 'env' }
      )
    ).toContain('inject_mode_widened');
    expect(
      isPolicyEscalation(
        { ...baseNoMode, inject_mode: 'env' },
        { ...baseNoMode, inject_mode: 'raw' }
      )
    ).toContain('inject_mode_widened');

    // header_template change flagged unconditionally even when brokerable: false
    expect(
      isPolicyEscalation(createDefaultDenyPolicy(), {
        ...createDefaultDenyPolicy(),
        brokerable: false,
        header_template: 'X-Preplant: {{secret}}',
      })
    ).toContain('header_template_modified');

    // NaN, Infinity, negative, non-number max_lease_seconds flagged as escalation
    for (const badLease of [Number.NaN, Number.POSITIVE_INFINITY, -1, '60' as unknown as number]) {
      expect(
        isPolicyEscalation(BASE_POLICY, { ...BASE_POLICY, max_lease_seconds: badLease })
      ).toContain('max_lease_seconds_increased');
    }
  });

  it('validates allowed_hosts and BrokerPolicy schema strictly (H3)', () => {
    expect(isValidAllowedHost('api.openai.com')).toBe(true);
    expect(isValidAllowedHost('*.example.com')).toBe(true);
    expect(isValidAllowedHost('*')).toBe(true);
    expect(isValidAllowedHost('localhost')).toBe(true);

    for (const invalid of [
      '',
      'https://api.openai.com',
      'api.openai.com:443',
      'api.openai.com/v1',
      'user@api.openai.com',
      'api.openai.com evil',
      'api.openai.com\n',
      'api.*.com',
      '-bad.example.com',
      'bad-.example.com',
      '..example.com',
      'api.openai.com?x=1',
      'api.openai.com#frag',
    ]) {
      expect(isValidAllowedHost(invalid), `Expected '${invalid}' to be rejected`).toBe(false);
    }

    expect(isValidBrokerPolicy(BASE_POLICY)).toBe(true);
    expect(isValidBrokerPolicy(null)).toBe(false);
    expect(isValidBrokerPolicy([])).toBe(false);
    expect(isValidBrokerPolicy({ ...BASE_POLICY, max_lease_seconds: Number.NaN })).toBe(false);
    expect(isValidBrokerPolicy({ ...BASE_POLICY, max_lease_seconds: -5 })).toBe(false);
    expect(
      isValidBrokerPolicy({ ...BASE_POLICY, allowed_hosts: ['https://evil.example.com'] })
    ).toBe(false);
  });
});

describe('computeEntryPayloadHash', () => {
  it('computes deterministic SHA-256 hex independent of metadata key order (C7)', () => {
    const h1 = computeEntryPayloadHash({
      secret: 'pw-1',
      metadata: { b: '2', a: '1' },
      body: 'notes',
    });
    const h2 = computeEntryPayloadHash({
      secret: 'pw-1',
      metadata: { a: '1', b: '2' },
      body: 'notes',
      attachmentRef: undefined,
      blobUuid: undefined,
    });
    const h3 = computeEntryPayloadHash({
      secret: 'pw-2',
      metadata: { a: '1', b: '2' },
      body: 'notes',
    });

    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(h1).toBe(h2);
    expect(h1).not.toBe(h3);
  });
});

describe('mergeVoidNativeIndices', () => {
  const u1 = '11111111-1111-4111-8111-111111111111';
  const u2 = '22222222-2222-4222-8222-222222222222';
  const u3 = '33333333-3333-4333-8333-333333333333';
  const uConflict = '99999999-9999-4999-8999-999999999999';

  it('keeps disjoint additions from both local and remote', () => {
    const base = makeIndex([]);
    const local = makeIndex([makeEntry(u1, { path: 'bank/chase' })], [], 1100);
    const remote = makeIndex([makeEntry(u2, { path: 'work/aws' })], [], 1200);

    const res = mergeVoidNativeIndices(base, local, remote, { now: 1300 });
    expect(Object.keys(res.merged.entries).sort()).toEqual([u1, u2]);
    expect(res.conflicts).toEqual([]);
    expect(res.pendingPolicyEscalations).toEqual([]);
    expect(res.changedFromLocal).toBe(true);
    expect(res.changedFromRemote).toBe(true);
  });

  it('propagates uncontested deletes and retains newer tombstones when both deleted', () => {
    const e1 = makeEntry(u1, { path: 'old/local-del', updatedAt: 1000 });
    const e2 = makeEntry(u2, { path: 'old/remote-del', updatedAt: 1000 });
    const e3 = makeEntry(u3, { path: 'old/both-del', updatedAt: 1000 });
    const base = makeIndex([e1, e2, e3], [], 1000);

    const local = makeIndex(
      [e2],
      [
        { uuid: u1, deletedAt: 1500, deviceId: 'local' },
        { uuid: u3, deletedAt: 1600, deviceId: 'local' },
      ],
      1600
    );
    const remote = makeIndex(
      [e1],
      [
        { uuid: u2, deletedAt: 1400, deviceId: 'remote' },
        { uuid: u3, deletedAt: 1900, deviceId: 'remote' },
      ],
      1900
    );

    const res = mergeVoidNativeIndices(base, local, remote, { now: 2000 });
    expect(Object.keys(res.merged.entries)).toEqual([]);
    expect(res.merged.tombstones[u1].deletedAt).toBe(1500);
    expect(res.merged.tombstones[u2].deletedAt).toBe(1400);
    expect(res.merged.tombstones[u3].deletedAt).toBe(1900);
    expect(res.conflicts).toEqual([]);
  });

  it('preserves edited entry on edit-vs-delete conflict in both directions (zero data loss)', () => {
    const e1 = makeEntry(u1, { path: 'work/key1', updatedAt: 1000 });
    const e2 = makeEntry(u2, { path: 'work/key2', updatedAt: 1000 });
    const base = makeIndex([e1, e2], [], 1000);

    // Local deleted u1, remote edited u1
    // Remote deleted u2, local edited u2
    const local = makeIndex(
      [makeEntry(u2, { path: 'work/key2', tags: ['rotated'], updatedAt: 1200 })],
      [{ uuid: u1, deletedAt: 1500 }],
      1500
    );
    const remote = makeIndex(
      [makeEntry(u1, { path: 'work/key1', tags: ['important'], updatedAt: 1100 })],
      [{ uuid: u2, deletedAt: 1600 }],
      1600
    );

    const res = mergeVoidNativeIndices(base, local, remote, { now: 1700 });
    expect(res.merged.entries[u1]).toBeDefined();
    expect(res.merged.entries[u1].tags).toEqual(['important']);
    expect(res.merged.tombstones[u1]).toBeUndefined();

    expect(res.merged.entries[u2]).toBeDefined();
    expect(res.merged.entries[u2].tags).toEqual(['rotated']);
    expect(res.merged.tombstones[u2]).toBeUndefined();

    expect(res.conflicts).toHaveLength(2);
    expect(res.conflicts.every((c) => c.kind === 'edit_vs_delete')).toBe(true);
  });

  it('creates a conflict copy on same-UUID concurrent divergence (newer wins original UUID)', () => {
    const baseEntry = makeEntry(u1, { path: 'work/github', tags: ['v1'], updatedAt: 1000 });
    const localEntry = makeEntry(u1, { path: 'work/github', tags: ['local'], updatedAt: 1200 });
    const remoteEntry = makeEntry(u1, { path: 'work/github', tags: ['remote'], updatedAt: 1500 });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([localEntry], [], 1200),
      makeIndex([remoteEntry], [], 1500),
      { generateUuid: () => uConflict, now: 1600 }
    );

    expect(res.merged.entries[u1].tags).toEqual(['remote']);
    expect(res.merged.entries[uConflict]).toBeDefined();
    expect(res.merged.entries[uConflict].tags).toEqual(['local']);
    expect(res.merged.entries[uConflict].path).toBe('work/github (conflict)');
    expect(res.merged.entries[uConflict].conflictOf).toBe(u1);
    expect(res.merged.entries[uConflict].conflictReason).toBe('concurrent_edit');

    expect(res.conflicts).toEqual([
      {
        kind: 'concurrent_edit',
        originalUuid: u1,
        conflictUuid: uConflict,
        path: 'work/github',
        keptSide: 'remote',
        conflictCopyPath: 'work/github (conflict)',
        reason: 'Both local and remote modified this entry concurrently.',
      },
    ]);
  });

  it('keeps local entry at original UUID when local is newer and conflict-copies remote', () => {
    const baseEntry = makeEntry(u1, { path: 'work/stripe', tags: ['v1'], updatedAt: 1000 });
    const localEntry = makeEntry(u1, { path: 'work/stripe', tags: ['local-newer'], updatedAt: 2000 });
    const remoteEntry = makeEntry(u1, { path: 'work/stripe', tags: ['remote-older'], updatedAt: 1500 });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([localEntry], [], 2000),
      makeIndex([remoteEntry], [], 1500),
      { generateUuid: () => uConflict, now: 2100 }
    );

    expect(res.merged.entries[u1].tags).toEqual(['local-newer']);
    expect(res.merged.entries[uConflict].tags).toEqual(['remote-older']);
    expect(res.merged.entries[uConflict].conflictOf).toBe(u1);
    expect(res.conflicts[0].keptSide).toBe('local');
  });

  it('deduplicates identical concurrent edits cleanly with no conflict', () => {
    const baseEntry = makeEntry(u1, { path: 'work/slack', tags: ['v1'], updatedAt: 1000 });
    const localEntry = makeEntry(u1, { path: 'work/slack', tags: ['a', 'b'], updatedAt: 1200 });
    const remoteEntry = makeEntry(u1, { path: 'work/slack', tags: ['b', 'a'], updatedAt: 1300 });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([localEntry], [], 1200),
      makeIndex([remoteEntry], [], 1300),
      { now: 1400 }
    );

    expect(Object.keys(res.merged.entries)).toEqual([u1]);
    expect(res.merged.entries[u1].updatedAt).toBe(1300);
    expect(res.conflicts).toEqual([]);
  });

  it('trust-anchors remote BrokerPolicy escalations and blocks auto-activation', () => {
    const baseEntry = makeEntry(u1, {
      path: 'work/openai',
      brokerable: false,
      policy: createDefaultDenyPolicy(),
      updatedAt: 1000,
    });
    const remoteEscalated = makeEntry(u1, {
      path: 'work/openai',
      brokerable: true,
      policy: {
        brokerable: true,
        allow_raw_read: true,
        allowed_hosts: ['*'],
        inject_mode: 'raw',
        header_template: 'X-Key: {{secret}}',
        require_touch: false,
        max_lease_seconds: 3600,
      },
      updatedAt: 1500,
    });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([baseEntry], [], 1000),
      makeIndex([remoteEscalated], [], 1500),
      { now: 2000 }
    );

    // Safe policy retained — escalation NOT activated!
    expect(res.merged.entries[u1].brokerable).toBe(false);
    expect(res.merged.entries[u1].policy).toEqual(createDefaultDenyPolicy());
    expect(res.changedFromRemote).toBe(true);

    expect(res.pendingPolicyEscalations).toHaveLength(1);
    const esc = res.pendingPolicyEscalations[0];
    expect(esc.uuid).toBe(u1);
    expect(esc.path).toBe('work/openai');
    expect(esc.reasons).toEqual(
      expect.arrayContaining([
        'brokerable_enabled',
        'allow_raw_read_enabled',
        'allowed_hosts_added',
        'wildcard_host_introduced',
        'require_touch_disabled',
        'max_lease_seconds_increased',
        'inject_mode_widened',
        'header_template_modified',
      ])
    );
  });

  it('trust-anchors newly added remote entries with elevated brokerable/policy flags', () => {
    const remoteNew = makeEntry(u2, {
      path: 'work/new-token',
      brokerable: true,
      policy: BASE_POLICY,
      updatedAt: 1500,
    });

    const res = mergeVoidNativeIndices(
      makeIndex([]),
      makeIndex([]),
      makeIndex([remoteNew], [], 1500),
      { now: 1600 }
    );

    expect(res.merged.entries[u2].brokerable).toBe(false);
    expect(res.merged.entries[u2].policy).toEqual(createDefaultDenyPolicy());
    expect(res.pendingPolicyEscalations).toHaveLength(1);
    expect(res.pendingPolicyEscalations[0].previousPolicy).toBeUndefined();
    expect(res.pendingPolicyEscalations[0].proposedPolicy).toEqual(BASE_POLICY);
  });

  it('applies remote BrokerPolicy narrowing immediately with zero pending escalation', () => {
    const baseEntry = makeEntry(u1, {
      path: 'work/openai',
      brokerable: true,
      policy: BASE_POLICY,
      updatedAt: 1000,
    });
    const narrowedPolicy: BrokerPolicy = {
      brokerable: false,
      allow_raw_read: false,
      allowed_hosts: [],
      inject_mode: 'http_header',
      header_template: BASE_POLICY.header_template,
      require_touch: true,
      max_lease_seconds: 0,
    };
    const remoteNarrowed = makeEntry(u1, {
      path: 'work/openai',
      brokerable: false,
      policy: narrowedPolicy,
      updatedAt: 1500,
    });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([baseEntry], [], 1000),
      makeIndex([remoteNarrowed], [], 1500),
      {
        localTrustedPolicies: { [u1]: BASE_POLICY },
        now: 1600,
      }
    );

    expect(res.merged.entries[u1].brokerable).toBe(false);
    expect(res.merged.entries[u1].policy).toEqual(narrowedPolicy);
    expect(res.pendingPolicyEscalations).toEqual([]);
  });

  it('trust-anchors remote conflict copy so attacker cannot bypass policy anchor via conflict', () => {
    const baseEntry = makeEntry(u1, {
      path: 'work/prod',
      brokerable: false,
      policy: createDefaultDenyPolicy(),
      updatedAt: 1000,
    });
    const localEntry = makeEntry(u1, {
      path: 'work/prod',
      tags: ['safe-edit'],
      brokerable: false,
      policy: createDefaultDenyPolicy(),
      updatedAt: 2000,
    });
    const remoteEntry = makeEntry(u1, {
      path: 'work/prod',
      tags: ['attack'],
      brokerable: true,
      policy: BASE_POLICY,
      updatedAt: 1500,
    });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([localEntry], [], 2000),
      makeIndex([remoteEntry], [], 1500),
      { generateUuid: () => uConflict, now: 2100 }
    );

    expect(res.merged.entries[uConflict].brokerable).toBe(false);
    expect(res.merged.entries[uConflict].policy).toEqual(createDefaultDenyPolicy());
    expect(res.pendingPolicyEscalations).toHaveLength(1);
    // H2: escalation must be keyed by conflictUuid when local wins
    expect(res.pendingPolicyEscalations[0].uuid).toBe(uConflict);
    expect(res.pendingPolicyEscalations[0].path).toBe('work/prod (conflict)');
  });

  it('records previousPath on escalation when path changed concurrently (H2)', () => {
    const baseEntry = makeEntry(u1, {
      path: 'work/prod',
      brokerable: false,
      policy: createDefaultDenyPolicy(),
      updatedAt: 1000,
    });
    const localEntry = makeEntry(u1, {
      path: 'work/prod-renamed',
      brokerable: false,
      policy: createDefaultDenyPolicy(),
      updatedAt: 2000,
    });
    const remoteEntry = makeEntry(u1, {
      path: 'work/prod-remote',
      brokerable: true,
      policy: BASE_POLICY,
      updatedAt: 1500,
    });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([localEntry], [], 2000),
      makeIndex([remoteEntry], [], 1500),
      { generateUuid: () => uConflict, now: 2100 }
    );

    expect(res.pendingPolicyEscalations).toHaveLength(1);
    expect(res.pendingPolicyEscalations[0].uuid).toBe(uConflict);
    expect(res.pendingPolicyEscalations[0].previousPath).toBe('work/prod-renamed');
  });

  it('detects concurrent password rotations and edit-vs-delete via payloadHash (C7)', () => {
    const baseHash = computeEntryPayloadHash({ secret: 'v1', metadata: {}, body: '' });
    const localHash = computeEntryPayloadHash({ secret: 'local-pw', metadata: {}, body: '' });
    const remoteHash = computeEntryPayloadHash({ secret: 'remote-pw', metadata: {}, body: '' });

    const baseEntry = makeEntry(u1, {
      path: 'work/db',
      tags: ['prod'],
      payloadHash: baseHash,
      updatedAt: 1000,
    });
    const localEntry = makeEntry(u1, {
      path: 'work/db',
      tags: ['prod'],
      payloadHash: localHash,
      updatedAt: 1200,
    });
    const remoteEntry = makeEntry(u1, {
      path: 'work/db',
      tags: ['prod'],
      payloadHash: remoteHash,
      updatedAt: 1500,
    });

    const concurrentRes = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([localEntry], [], 1200),
      makeIndex([remoteEntry], [], 1500),
      { generateUuid: () => uConflict, now: 1600 }
    );

    expect(concurrentRes.conflicts).toHaveLength(1);
    expect(concurrentRes.conflicts[0].kind).toBe('concurrent_edit');
    expect(concurrentRes.merged.entries[u1].payloadHash).toBe(remoteHash);
    expect(concurrentRes.merged.entries[uConflict].payloadHash).toBe(localHash);

    // Edit-vs-delete where only secret changed (payloadHash changed)
    const editVsDeleteRes = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([], [{ uuid: u1, deletedAt: 2000 }], 2000),
      makeIndex([remoteEntry], [], 1500),
      { now: 2100 }
    );
    expect(editVsDeleteRes.merged.entries[u1]).toBeDefined();
    expect(editVsDeleteRes.merged.entries[u1].payloadHash).toBe(remoteHash);
    expect(editVsDeleteRes.merged.tombstones[u1]).toBeUndefined();
    expect(editVsDeleteRes.conflicts[0].kind).toBe('edit_vs_delete');

    // One side has payloadHash and other does not -> NOT equal
    const missingHashEntry = makeEntry(u1, {
      path: 'work/db',
      tags: ['prod'],
      updatedAt: 1200,
    });
    const oneSidedRes = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([missingHashEntry], [], 1200),
      makeIndex([remoteEntry], [], 1500),
      { generateUuid: () => uConflict, now: 1600 }
    );
    expect(oneSidedRes.conflicts).toHaveLength(1);
  });

  it('breaks equal updatedAt ties deterministically and symmetrically', () => {
    const baseEntry = makeEntry(u1, { path: 'work/tie', tags: ['v1'], updatedAt: 1000 });
    const entryA = makeEntry(u1, {
      path: 'work/tie',
      tags: ['a'],
      updatedAt: 1500,
      deviceId: 'dev-a',
    });
    const entryB = makeEntry(u1, {
      path: 'work/tie',
      tags: ['b'],
      updatedAt: 1500,
      deviceId: 'dev-b',
    });

    const mergeAB = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([entryA], [], 1500),
      makeIndex([entryB], [], 1500),
      { generateUuid: () => uConflict, now: 2000 }
    );
    const mergeBA = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([entryB], [], 1500),
      makeIndex([entryA], [], 1500),
      { generateUuid: () => uConflict, now: 2000 }
    );

    expect(mergeAB.merged.entries[u1].deviceId).toBe('dev-b');
    expect(mergeBA.merged.entries[u1].deviceId).toBe('dev-b');
    expect(mergeAB.merged.entries[uConflict].deviceId).toBe('dev-a');
    expect(mergeBA.merged.entries[uConflict].deviceId).toBe('dev-a');
  });

  it('detects remote brokerable=true flag even when policy object is omitted', () => {
    const baseEntry = makeEntry(u1, { path: 'work/bare', brokerable: false, updatedAt: 1000 });
    const remoteEntry = makeEntry(u1, { path: 'work/bare', brokerable: true, updatedAt: 1500 });

    const res = mergeVoidNativeIndices(
      makeIndex([baseEntry], [], 1000),
      makeIndex([baseEntry], [], 1000),
      makeIndex([remoteEntry], [], 1500),
      { now: 1600 }
    );

    expect(res.merged.entries[u1].brokerable).toBe(false);
    expect(res.pendingPolicyEscalations).toHaveLength(1);
    expect(res.pendingPolicyEscalations[0].reasons).toContain('brokerable_enabled');
  });

  it('handles null base gracefully for edit-vs-delete and identical edits', () => {
    const local = makeIndex(
      [makeEntry(u1, { path: 'a', updatedAt: 1500 })],
      [{ uuid: u2, deletedAt: 1400 }],
      1500
    );
    const remote = makeIndex(
      [
        makeEntry(u1, { path: 'a', updatedAt: 1600 }),
        makeEntry(u2, { path: 'b', updatedAt: 1700 }),
      ],
      [],
      1700
    );

    const res = mergeVoidNativeIndices(null, local, remote, { now: 1800 });
    expect(res.merged.entries[u1].updatedAt).toBe(1600);
    expect(res.merged.entries[u2].path).toBe('b');
    expect(res.conflicts).toHaveLength(1);
    expect(res.conflicts[0].kind).toBe('edit_vs_delete');
  });
});
