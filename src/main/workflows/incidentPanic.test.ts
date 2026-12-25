import { describe, it, expect, vi } from 'vitest';
import { LeaseManager } from '../broker/leaseManager';
import { runIncidentPanic } from './incidentPanic';

describe('incidentPanic workflow', () => {
  it('revokes 100% of active broker leases, purges clipboard and caches, and builds prioritized checklist with zero AI', async () => {
    const leaseManager = new LeaseManager({ now: () => 1_000_000 });
    leaseManager.grant({
      callerFingerprint: 'fp-agent-1',
      callerName: 'cursor-agent',
      handle: 'void://default/cloud/aws-prod',
      scope: 'http:sts.amazonaws.com',
      injectMode: 'http_header',
      ttlSeconds: 300,
      touchVerified: true,
    });
    leaseManager.grant({
      callerFingerprint: 'fp-agent-2',
      callerName: 'claude-cli',
      handle: 'void://default/api/openai',
      scope: 'http:api.openai.com',
      injectMode: 'http_header',
      ttlSeconds: 300,
      touchVerified: true,
    });
    expect(leaseManager.listActive()).toHaveLength(2);

    const purgeClipboard = vi.fn().mockReturnValue(true);
    const purgeInMemoryCaches = vi.fn().mockResolvedValue(undefined);

    const entries = [
      {
        id: 'aws',
        path: 'cloud/aws-prod',
        vaultId: 'default',
        type: 'api_credential' as const,
        brokerable: true,
        metadata: { device: 'macbook-pro-lost', key_id: 'yk-5c-01' },
      },
      {
        id: 'openai',
        path: 'api/openai',
        vaultId: 'default',
        type: 'api_credential' as const,
        brokerable: true,
        metadata: { device: 'desktop' },
      },
      {
        id: 'bank',
        path: 'finance/chase-bank',
        vaultId: 'default',
        type: 'login' as const,
        brokerable: false,
        metadata: { device: 'macbook-pro-lost' },
      },
      {
        id: 'safe',
        path: 'personal/recipes',
        vaultId: 'default',
        type: 'login' as const,
        brokerable: false,
        metadata: { device: 'home-ipad' },
      },
    ];

    const report = await runIncidentPanic(
      {
        listActiveLeases: () => leaseManager.listActive(),
        purgeAllLeases: () => leaseManager.purgeAll(),
        purgeClipboard,
        purgeInMemoryCaches,
        listEntries: () => entries,
        now: () => 1_000_500,
      },
      { compromisedSelector: 'macbook-pro-lost' }
    );

    // 100% of leases revoked immediately
    expect(leaseManager.listActive()).toHaveLength(0);
    expect(report.revokedLeaseCount).toBe(2);
    expect(report.revokedLeases).toHaveLength(2);
    expect(purgeClipboard).toHaveBeenCalledTimes(1);
    expect(purgeInMemoryCaches).toHaveBeenCalledTimes(1);
    expect(report.clipboardPurged).toBe(true);
    expect(report.cachesPurged).toBe(true);
    expect(report.aiUsed).toBe(false);
    expect(report.warnings).toHaveLength(0);

    // Includes active-lease entries + selector-matched entries, excludes unrelated
    const ids = report.rotationChecklist.map((i) => i.entryId);
    expect(ids).toContain('aws');
    expect(ids).toContain('openai');
    expect(ids).toContain('bank');
    expect(ids).not.toContain('safe');

    // Active-lease entries appear before non-leased entries
    expect(report.rotationChecklist[0].hadActiveLease).toBe(true);
    expect(report.rotationChecklist[1].hadActiveLease).toBe(true);
    expect(report.rotationChecklist[2].entryId).toBe('bank');
  });

  it('continues and records warnings if a purge callback throws', async () => {
    const leaseManager = new LeaseManager({ now: () => 1_000 });
    leaseManager.grant({
      callerFingerprint: 'fp-1',
      callerName: 'agent',
      handle: 'void://default/api/stripe',
      scope: 'http:api.stripe.com',
      injectMode: 'http_header',
      ttlSeconds: 60,
      touchVerified: true,
    });

    const report = await runIncidentPanic({
      listActiveLeases: () => leaseManager.listActive(),
      purgeAllLeases: () => leaseManager.purgeAll(),
      purgeClipboard: () => {
        throw new Error('clipboard unavailable');
      },
      purgeInMemoryCaches: () => undefined,
    });

    expect(leaseManager.listActive()).toHaveLength(0);
    expect(report.revokedLeaseCount).toBe(1);
    expect(report.clipboardPurged).toBe(false);
    expect(report.cachesPurged).toBe(true);
    expect(report.warnings.length).toBeGreaterThanOrEqual(1);
    expect(report.aiUsed).toBe(false);
  });
});
