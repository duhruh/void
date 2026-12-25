import { describe, it, expect, vi } from 'vitest';
import {
  BRIEFING_MAX_ACTION_ITEMS,
  BriefingService,
  buildDeterministicDigest,
  computeActivityStats,
  rankPrioritizedActions,
} from './briefingService';
import { AiOrchestrator } from './orchestrator';
import { LeaseManager } from '../../broker/leaseManager';
import type { AuditLogEntry } from '../../gatekeeper/auditLog';
import type { SecurityPostureReport } from '../../securityPosture';
import type { VaultEntrySummary } from '../types';
import type { AiProvider } from './types';

function makeAuditEntry(overrides: Partial<AuditLogEntry> & Pick<AuditLogEntry, 'eventType' | 'decision'>): AuditLogEntry {
  return {
    timestamp: '2026-12-24T12:00:00.000Z',
    eventId: `evt-${Math.random().toString(36).slice(2, 10)}`,
    prevHash: '0'.repeat(64),
    entryHash: '1'.repeat(64),
    caller: { id: 'agent-cli', pid: 4242, verified: true },
    targetHandle: 'void://default/api/openai',
    touchVerified: false,
    ...overrides,
  };
}

function makeStubPostureReport(checks: SecurityPostureReport['checks']): SecurityPostureReport {
  return {
    overallStatus: checks.some((c) => c.severity === 'risk') ? 'risk' : 'warn',
    checkedAt: '2026-12-24T12:00:00.000Z',
    checks,
    yubikey: { dec: 'on', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
    gpgAgent: {
      defaultCacheTtl: 600,
      maxCacheTtl: 7200,
      defaultCacheTtlExplicit: true,
      maxCacheTtlExplicit: true,
    },
    recipientCount: 1,
    algorithms: {
      available: true,
      algorithms: ['ed25519'],
      hasClassicalOnly: true,
      hasPostQuantum: false,
      keyCount: 1,
    },
    pinentryActive: true,
  };
}

describe('BriefingService', () => {
  const fixedNow = Date.parse('2026-12-24T18:00:00.000Z');

  it('produces a crisp deterministic digest when AI is disabled', async () => {
    const entries: AuditLogEntry[] = [
      makeAuditEntry({ eventType: 'broker_request', decision: 'approved' }),
      makeAuditEntry({ eventType: 'broker_request', decision: 'approved_once' }),
      makeAuditEntry({
        eventType: 'policy_deny',
        decision: 'denied',
        metadata: { hostRedirect: true, reason: 'disallowed_host' },
      }),
      makeAuditEntry({ eventType: 'firewall_intercept', decision: 'redacted' }),
      makeAuditEntry({
        eventType: 'broker_request',
        decision: 'denied',
        caller: { id: 'unknown-shell', verified: false },
      }),
      makeAuditEntry({ eventType: 'vault_read', decision: 'approved' }),
    ];

    const leaseManager = new LeaseManager({ now: () => fixedNow });
    const lease = leaseManager.grant({
      callerFingerprint: 'secret-fp-hash-should-not-leak',
      callerName: 'claude-code',
      callerPid: 9123,
      handle: 'void://default/api/openai',
      scope: 'http:api.openai.com',
      injectMode: 'http_header',
      ttlSeconds: 300,
      touchVerified: true,
    });

    const aiOrchestrator = new AiOrchestrator();
    const service = new BriefingService({
      auditLog: {
        query: vi.fn().mockResolvedValue(entries),
        verify: vi.fn().mockResolvedValue({
          valid: true,
          totalEntries: entries.length,
          lastHash: 'a'.repeat(64),
        }),
      },
      leaseManager,
      aiOrchestrator,
      now: () => fixedNow,
    });

    const snapshot = await service.getBriefing();
    expect(snapshot.aiEnabled).toBe(false);
    expect(snapshot.digest.source).toBe('deterministic');
    expect(snapshot.digest.aiEnhanced).toBe(false);
    expect(snapshot.digest.stats.brokerRequests).toBe(3);
    expect(snapshot.digest.stats.blockedHostRedirects).toBe(1);
    expect(snapshot.digest.stats.firewallSaves).toBe(1);
    expect(snapshot.digest.stats.unusualParentProcesses).toBe(1);
    expect(snapshot.digest.summary).toContain('3 broker calls');
    expect(snapshot.digest.summary).toContain('1 blocked host redirect');
    expect(snapshot.digest.summary).toContain('1 paste firewall save');
    expect(snapshot.digest.summary).toContain('1 unusual caller process');

    // Safe lease metadata only (no callerFingerprint leaked)
    expect(snapshot.activeLeases).toHaveLength(1);
    expect(snapshot.activeLeases[0].leaseId).toBe(lease.leaseId);
    expect(snapshot.activeLeases[0].callerName).toBe('claude-code');
    expect(snapshot.activeLeases[0].remainingSeconds).toBe(300);
    expect('callerFingerprint' in snapshot.activeLeases[0]).toBe(false);
  });

  it('enriches the digest via Tier-2 briefing_digest when local AI is enabled', async () => {
    const aiOrchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'local-runtime',
        localRuntime: { kind: 'ollama' },
      },
    });
    const mockLocalProvider: AiProvider = {
      id: 'local-ollama',
      kind: 'local-runtime',
      locality: 'on-device',
      capabilities: ['briefing_digest'],
      isAvailable: vi.fn().mockResolvedValue(true),
      embed: vi.fn(),
      completeStructured: vi.fn().mockResolvedValue({
        headline: 'Calm day with two scoped broker calls',
        summary: 'All requests stayed inside approved hosts. Click here [evil](javascript:alert(1)).',
        highlights: ['No secret leaks detected', 'Audit chain intact'],
      }),
      streamText: vi.fn(),
    };
    aiOrchestrator.registerProvider(mockLocalProvider);

    const service = new BriefingService({
      auditLog: {
        query: vi.fn().mockResolvedValue([
          makeAuditEntry({ eventType: 'broker_request', decision: 'approved' }),
        ]),
        verify: vi.fn().mockResolvedValue({
          valid: true,
          totalEntries: 1,
          lastHash: 'b'.repeat(64),
        }),
      },
      leaseManager: new LeaseManager({ now: () => fixedNow }),
      aiOrchestrator,
      now: () => fixedNow,
    });

    const snapshot = await service.getBriefing();
    expect(snapshot.aiEnabled).toBe(true);
    expect(snapshot.digest.source).toBe('ai-local');
    expect(snapshot.digest.aiEnhanced).toBe(true);
    expect(snapshot.digest.headline).toBe('Calm day with two scoped broker calls');
    expect(snapshot.digest.summary).not.toContain('javascript:');
    expect(snapshot.digest.summary).toContain('[blocked-link]');
    expect(mockLocalProvider.completeStructured).toHaveBeenCalledWith(
      expect.any(String),
      expect.stringContaining('<void_untrusted_data'),
      'briefing_digest.v1',
      expect.objectContaining({
        tier: 2,
        capability: 'briefing_digest',
        allowCloud: false,
      })
    );
  });

  it('falls back cleanly to deterministic digest when AI provider errors', async () => {
    const aiOrchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'local-runtime',
      },
    });
    const failingProvider: AiProvider = {
      id: 'local-broken',
      kind: 'local-runtime',
      locality: 'on-device',
      capabilities: ['briefing_digest'],
      isAvailable: vi.fn().mockResolvedValue(true),
      embed: vi.fn(),
      completeStructured: vi.fn().mockRejectedValue(new Error('timeout')),
      streamText: vi.fn(),
    };
    aiOrchestrator.registerProvider(failingProvider);

    const service = new BriefingService({
      auditLog: {
        query: vi.fn().mockResolvedValue([]),
        verify: vi.fn().mockResolvedValue({
          valid: true,
          totalEntries: 0,
          lastHash: '0'.repeat(64),
        }),
      },
      leaseManager: new LeaseManager({ now: () => fixedNow }),
      aiOrchestrator,
      now: () => fixedNow,
    });

    const snapshot = await service.getBriefing();
    expect(snapshot.digest.source).toBe('deterministic');
    expect(snapshot.digest.aiEnhanced).toBe(false);
    expect(snapshot.digest.headline).toBe('All quiet in your vault');
  });

  it('strictly caps prioritized action queue at 3 blast-radius-ranked items', () => {
    const staleDate = fixedNow - 240 * 24 * 60 * 60 * 1000;
    const vaultEntries: VaultEntrySummary[] = [
      {
        id: '1',
        path: 'work/aws/prod-root-key',
        title: 'prod-root-key',
        type: 'api_credential',
        tags: ['classical'],
        updatedAt: staleDate,
        brokerable: true,
        vaultId: 'default',
        handle: 'void://default/work/aws/prod-root-key',
      },
      {
        id: '2',
        path: 'work/legacy/db',
        title: 'db',
        type: 'login',
        tags: ['gpg'],
        updatedAt: fixedNow,
        brokerable: false,
      },
    ];

    const entries: AuditLogEntry[] = [
      makeAuditEntry({ eventType: 'broker_request', decision: 'approved_once', caller: { id: 'codex' }, targetHandle: 'void://default/api/github' }),
      makeAuditEntry({ eventType: 'broker_request', decision: 'approved_once', caller: { id: 'codex' }, targetHandle: 'void://default/api/github' }),
      makeAuditEntry({ eventType: 'broker_request', decision: 'approved_once', caller: { id: 'codex' }, targetHandle: 'void://default/api/github' }),
      makeAuditEntry({ eventType: 'policy_deny', decision: 'denied', metadata: { hostRedirect: true } }),
    ];

    const posture = makeStubPostureReport([
      {
        id: 'gpg-agent-ttl',
        title: 'GPG cache TTL is permissive',
        severity: 'warn',
        statusLabel: 'Warn',
        summary: 'Shorten cache TTL.',
      },
      {
        id: 'yubikey-touch',
        title: 'YubiKey touch policy disabled',
        severity: 'risk',
        statusLabel: 'Risk',
        summary: 'Require physical touch for decrypt operations.',
      },
      {
        id: 'age-pq',
        title: 'Classical-only recipients remain',
        severity: 'warn',
        statusLabel: 'Warn',
        summary: 'Upgrade vault recipients to post-quantum hybrid age keys.',
      },
    ]);

    const stats = computeActivityStats(entries);
    const ranked = rankPrioritizedActions({
      entries,
      stats,
      auditChainValid: false,
      postureReport: posture,
      vaultEntries,
      nowMs: fixedNow,
    });

    expect(ranked.length).toBe(BRIEFING_MAX_ACTION_ITEMS);
    expect(ranked.length).toBeLessThanOrEqual(3);
    // Highest blast-radius first: invalid audit chain (100), stale prod AWS key (90), YubiKey/PQ
    expect(ranked[0].kind).toBe('verify_audit');
    expect(ranked[1].kind).toBe('rotate_key');
    expect(ranked[0].blastRadiusScore).toBeGreaterThanOrEqual(ranked[1].blastRadiusScore);
    expect(ranked[1].blastRadiusScore).toBeGreaterThanOrEqual(ranked[2].blastRadiusScore);
  });

  it('builds quiet digest when no audit events exist', () => {
    const stats = computeActivityStats([]);
    const digest = buildDeterministicDigest(stats, 24, '2026-12-24T18:00:00.000Z', true);
    expect(digest.headline).toBe('All quiet in your vault');
    expect(digest.summary).toContain('24 hours');
  });
});
