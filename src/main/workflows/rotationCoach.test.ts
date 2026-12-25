import { describe, it, expect, vi } from 'vitest';
import { AiOrchestrator } from '../core/ai/orchestrator';
import type { AiProvider } from '../core/ai/types';
import { buildRotationCoachPlan, detectPasswordReuseInRam } from './rotationCoach';

const DAY_MS = 24 * 60 * 60 * 1000;
const NOW = 1_750_000_000_000;

function makeMockLocalProvider(response: unknown): {
  provider: AiProvider;
  completeSpy: ReturnType<typeof vi.fn>;
} {
  const completeSpy = vi.fn().mockResolvedValue(response);
  const provider: AiProvider = {
    id: 'mock-local',
    kind: 'local-runtime',
    locality: 'on-device',
    capabilities: ['classify_secret'],
    isAvailable: async () => true,
    embed: async () => [],
    completeStructured: completeSpy,
    async *streamText() {},
  };
  return { provider, completeSpy };
}

describe('rotationCoach workflow', () => {
  it('detects password reuse using ephemeral in-RAM HMAC without exposing secrets or digests', () => {
    const entries = [
      { id: 'a', path: 'work/github', secret: 'shared-secret-value-123' },
      { id: 'b', path: 'work/gitlab', secret: 'shared-secret-value-123' },
      { id: 'c', path: 'personal/unique', secret: 'unique-secret-456' },
    ];

    const result = detectPasswordReuseInRam(entries);
    expect(result.reuseGroupCount).toBe(1);
    expect(result.reuseByEntryId.get('a')).toEqual(['work/gitlab']);
    expect(result.reuseByEntryId.get('b')).toEqual(['work/github']);
    expect(result.reuseByEntryId.has('c')).toBe(false);
    expect(JSON.stringify(Array.from(result.reuseByEntryId.entries()))).not.toContain(
      'shared-secret-value-123'
    );
  });

  it('flags reuse, age >90d, age >180d, and classical-only history deterministically when AI is disabled', async () => {
    const entries = [
      {
        id: 'fresh',
        path: 'personal/fresh',
        secret: 'unique-fresh',
        updatedAt: NOW - 10 * DAY_MS,
        classicalOnlyHistory: false,
      },
      {
        id: 'warn90',
        path: 'saas/notion',
        secret: 'unique-90',
        updatedAt: NOW - 120 * DAY_MS,
      },
      {
        id: 'old180',
        path: 'cloud/aws-prod',
        type: 'api_credential' as const,
        brokerable: true,
        secret: 'reused-pw-xyz',
        updatedAt: NOW - 200 * DAY_MS,
        classicalOnlyHistory: true,
      },
      {
        id: 'dup',
        path: 'personal/blog',
        secret: 'reused-pw-xyz',
        updatedAt: NOW - 5 * DAY_MS,
      },
    ];

    const plan = await buildRotationCoachPlan(entries, { now: NOW });
    expect(plan.autoModified).toBe(false);
    expect(plan.aiStatus).toBe('disabled');
    expect(plan.summary.totalScanned).toBe(4);
    expect(plan.summary.flaggedCount).toBe(3);
    expect(plan.summary.reusedGroups).toBe(1);
    expect(plan.summary.reusedEntries).toBe(2);
    expect(plan.summary.staleOver90d).toBe(2);
    expect(plan.summary.staleOver180d).toBe(1);
    expect(plan.summary.classicalOnlyCount).toBe(1);

    // Highest blast radius entry comes first
    expect(plan.recommendations[0].entryId).toBe('old180');
    expect(plan.recommendations[0].priority).toBe('critical');
    expect(plan.recommendations[0].signals).toEqual(
      expect.arrayContaining(['reused', 'age_over_180d', 'classical_only_history'])
    );

    const serialized = JSON.stringify(plan);
    expect(serialized).not.toContain('reused-pw-xyz');
    expect(serialized).not.toContain('unique-fresh');
  });

  it('sends strictly Tier-2 metadata (zero secrets or HMAC hashes) when AI ranking is enabled', async () => {
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'local-runtime',
      },
    });
    const { provider, completeSpy } = makeMockLocalProvider({
      rankings: [
        {
          entryId: 'blog',
          priorityBoost: 20,
          reason: 'Reused with production infrastructure.',
        },
        {
          entryId: 'non-existent-id',
          priorityBoost: 25,
          reason: 'Should be ignored.',
        },
      ],
    });
    orchestrator.registerProvider(provider);

    const entries = [
      {
        id: 'prod',
        path: 'cloud/aws',
        secret: 'SUPER-SECRET-TOKEN-999',
        updatedAt: NOW - 200 * DAY_MS,
      },
      {
        id: 'blog',
        path: 'personal/blog',
        secret: 'SUPER-SECRET-TOKEN-999',
        updatedAt: NOW - 100 * DAY_MS,
      },
    ];

    const plan = await buildRotationCoachPlan(entries, {
      now: NOW,
      useAi: true,
      aiOrchestrator: orchestrator,
    });

    expect(plan.aiStatus).toBe('used');
    expect(plan.autoModified).toBe(false);
    expect(completeSpy).toHaveBeenCalledTimes(1);

    const [, userPayload] = completeSpy.mock.calls[0];
    expect(userPayload).not.toContain('SUPER-SECRET-TOKEN-999');
    expect(userPayload).not.toContain('secret');

    const blogRec = plan.recommendations.find((r) => r.entryId === 'blog');
    expect(blogRec?.aiRanked).toBe(true);
    expect(blogRec?.score).toBe(blogRec!.deterministicScore + 20);
    expect(blogRec?.aiReason).toContain('Reused with production');
  });
});
