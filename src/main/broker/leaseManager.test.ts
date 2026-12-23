import { describe, it, expect } from 'vitest';
import { LeaseManager } from './leaseManager';

describe('LeaseManager', () => {
  it('grants, looks up, expires, and caps leases strictly in memory', () => {
    let nowMs = 1_000_000;
    let idSeq = 0;
    const manager = new LeaseManager({
      now: () => nowMs,
      generateId: () => `lease-${++idSeq}`,
      maxLeaseSeconds: 600,
    });

    const lease = manager.grant({
      callerFingerprint: 'fp-agent-1',
      callerName: 'agent.exe',
      callerPid: 1234,
      handle: 'void://work/api/openai',
      scope: 'http:api.openai.com',
      injectMode: 'http_header',
      ttlSeconds: 9999,
      maxLeaseSeconds: 120,
      touchVerified: true,
    });

    expect(lease.leaseId).toBe('lease-1');
    expect(lease.expiresAt).toBe(nowMs + 120_000);
    expect(manager.findActive('fp-agent-1', 'void://work/api/openai', 'http:api.openai.com')).toEqual(lease);
    // Scoped strictly by caller, handle, and scope
    expect(manager.findActive('fp-agent-2', 'void://work/api/openai', 'http:api.openai.com')).toBeNull();
    expect(manager.findActive('fp-agent-1', 'void://work/api/other', 'http:api.openai.com')).toBeNull();
    expect(manager.findActive('fp-agent-1', 'void://work/api/openai', 'http:evil.com')).toBeNull();

    // Advance just before expiry
    nowMs += 119_999;
    expect(manager.listActive()).toHaveLength(1);

    // Advance to expiry
    nowMs += 1;
    expect(manager.findActive('fp-agent-1', 'void://work/api/openai', 'http:api.openai.com')).toBeNull();
    expect(manager.listActive()).toHaveLength(0);
  });

  it('consumes one-shot leases atomically without affecting multi-use leases', () => {
    const manager = new LeaseManager({ now: () => 5000 });

    manager.grant({
      callerFingerprint: 'fp-1',
      callerName: 'cli',
      handle: 'void://work/one',
      scope: 'env:TOKEN',
      injectMode: 'env',
      ttlSeconds: 60,
      touchVerified: true,
      oneShot: true,
    });

    manager.grant({
      callerFingerprint: 'fp-1',
      callerName: 'cli',
      handle: 'void://work/multi',
      scope: 'http:api.example.com',
      injectMode: 'http_header',
      ttlSeconds: 60,
      touchVerified: true,
      oneShot: false,
    });

    expect(manager.consumeOneShot('fp-1', 'void://work/one', 'env:TOKEN')).not.toBeNull();
    expect(manager.consumeOneShot('fp-1', 'void://work/one', 'env:TOKEN')).toBeNull();

    expect(manager.consumeOneShot('fp-1', 'void://work/multi', 'http:api.example.com')).not.toBeNull();
    expect(manager.consumeOneShot('fp-1', 'void://work/multi', 'http:api.example.com')).not.toBeNull();
  });

  it('revokes by leaseId, caller, handle, and purgeAll', () => {
    const manager = new LeaseManager({ now: () => 5000 });
    const l1 = manager.grant({
      callerFingerprint: 'fp-a',
      callerName: 'a',
      handle: 'void://v/one',
      scope: 'http:a.com',
      injectMode: 'http_header',
      ttlSeconds: 60,
      touchVerified: true,
    });
    manager.grant({
      callerFingerprint: 'fp-a',
      callerName: 'a',
      handle: 'void://v/two',
      scope: 'http:b.com',
      injectMode: 'http_header',
      ttlSeconds: 60,
      touchVerified: true,
    });
    manager.grant({
      callerFingerprint: 'fp-b',
      callerName: 'b',
      handle: 'void://v/one',
      scope: 'http:a.com',
      injectMode: 'http_header',
      ttlSeconds: 60,
      touchVerified: true,
    });
    manager.grant({
      callerFingerprint: 'fp-c',
      callerName: 'c',
      handle: 'void://v/three',
      scope: 'http:c.com',
      injectMode: 'http_header',
      ttlSeconds: 60,
      touchVerified: true,
    });

    expect(manager.revoke(l1.leaseId)).toBe(true);
    expect(manager.revoke(l1.leaseId)).toBe(false);
    expect(manager.revokeForCaller('fp-a')).toBe(1);
    expect(manager.revokeForHandle('void://v/one')).toBe(1);
    expect(manager.listActive()).toHaveLength(1);
    expect(manager.purgeAll()).toBe(1);
    expect(manager.listActive()).toHaveLength(0);
  });
});
