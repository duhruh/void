import { describe, it, expect, vi } from 'vitest';
import {
  AiOrchestrator,
  AiSecurityError,
  DisabledProvider,
  DISABLED_PROVIDER_ID,
  type AiCapability,
  type AiProvider,
} from './index';
import { AI_REDACTED_PLACEHOLDER } from './scrubber';

function createMockProvider(overrides: Partial<AiProvider> & Pick<AiProvider, 'id' | 'kind' | 'locality' | 'capabilities'>): AiProvider {
  return {
    isAvailable: vi.fn(async () => true),
    embed: vi.fn(async (texts) => texts.map(() => [0.1, 0.2, 0.3])),
    completeStructured: vi.fn(async (_sys, user) => ({ echoed: user }) as never),
    streamText: vi.fn(async function* (_sys, user) {
      yield `part1: ${user} `;
      yield '[bad](javascript:alert(1))';
    }),
    ...overrides,
  };
}

describe('AiOrchestrator & DisabledProvider', () => {
  it('defaults to DisabledProvider with zero availability and fails closed', async () => {
    const orchestrator = new AiOrchestrator();
    const status = await orchestrator.getStatusSnapshot();

    expect(status.enabled).toBe(false);
    expect(status.activeTier1ProviderId).toBe(DISABLED_PROVIDER_ID);
    expect(status.activeTier2ProviderId).toBe(DISABLED_PROVIDER_ID);
    expect(status.cloudActive).toBe(false);

    const disabled = new DisabledProvider();
    expect(await disabled.isAvailable()).toBe(false);

    await expect(
      orchestrator.embed(['hello'], { tier: 1, capability: 'embed', allowCloud: false })
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' });
  });

  it('hard-blocks Tier 0 data from all AI providers', async () => {
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'embedded-micro',
        tier2Provider: 'local-runtime',
      },
    });
    const local = createMockProvider({
      id: 'local',
      kind: 'local-runtime',
      locality: 'on-device',
      capabilities: ['doc_qa'],
    });
    orchestrator.registerProvider(local);

    await expect(
      orchestrator.completeStructured(
        'sys',
        'payload',
        's1',
        { tier: 0 as unknown as 1, capability: 'doc_qa', allowCloud: false }
      )
    ).rejects.toMatchObject({ code: 'TIER_0_FORBIDDEN' });
    expect(local.completeStructured).not.toHaveBeenCalled();
  });

  it('never routes Tier 1 requests to cloud even when allowCloud=true', async () => {
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'embedded-micro',
        tier2Provider: 'cloud-metadata',
        cloudMetadata: {
          enabled: true,
          confirmedCapabilities: ['embed', 'doc_qa'],
        },
      },
    });
    const cloud = createMockProvider({
      id: 'cloud',
      kind: 'cloud-metadata',
      locality: 'cloud',
      capabilities: ['embed', 'doc_qa'],
    });
    orchestrator.registerProvider(cloud);

    await expect(
      orchestrator.embed(['sensitive note body'], {
        tier: 1,
        capability: 'embed',
        allowCloud: true,
      })
    ).rejects.toMatchObject({ code: 'CLOUD_FORBIDDEN_FOR_TIER_1' });
    expect(cloud.embed).not.toHaveBeenCalled();
  });

  it('enforces Decision #5 per-capability confirmation before cloud Tier-2 egress', async () => {
    const cloud = createMockProvider({
      id: 'cloud-meta',
      kind: 'cloud-metadata',
      locality: 'cloud',
      capabilities: ['draft_policy', 'briefing_digest'],
    });
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'cloud-metadata',
        cloudMetadata: {
          enabled: true,
          confirmedCapabilities: [],
        },
      },
      activeSecretsSupplier: () => ['my-vault-password-999'],
    });
    orchestrator.registerProvider(cloud);

    // Unconfirmed capability fails closed
    await expect(
      orchestrator.completeStructured(
        'draft policy',
        'host=api.github.com',
        'policy-v1',
        { tier: 2, capability: 'draft_policy', allowCloud: true }
      )
    ).rejects.toMatchObject({ code: 'CLOUD_CAPABILITY_UNCONFIRMED' });
    expect(cloud.completeStructured).not.toHaveBeenCalled();

    // Confirm only draft_policy
    orchestrator.confirmCloudCapability('draft_policy');
    const res = await orchestrator.completeStructured<{ echoed: string }>(
      'draft policy',
      'host=api.github.com leak=my-vault-password-999 key=ghp_1234567890abcdefghijklmnopqrstuv',
      'policy-v1',
      { tier: 2, capability: 'draft_policy', allowCloud: true }
    );
    expect(res.echoed).not.toContain('my-vault-password-999');
    expect(res.echoed).not.toContain('ghp_1234567890abcdefghijklmnopqrstuv');
    expect(res.echoed).toContain(AI_REDACTED_PLACEHOLDER);

    // Another unconfirmed capability still blocks
    await expect(
      orchestrator.completeStructured(
        'digest',
        'entries=3',
        'briefing-v1',
        { tier: 2, capability: 'briefing_digest' as AiCapability, allowCloud: true }
      )
    ).rejects.toMatchObject({ code: 'CLOUD_CAPABILITY_UNCONFIRMED' });

    // Revoking immediately re-blocks
    orchestrator.revokeCloudCapability('draft_policy');
    await expect(
      orchestrator.completeStructured(
        'draft policy',
        'host=api.github.com',
        'policy-v1',
        { tier: 2, capability: 'draft_policy', allowCloud: true }
      )
    ).rejects.toMatchObject({ code: 'CLOUD_CAPABILITY_UNCONFIRMED' });
  });

  it('hard-blocks Tier-0 markers before calling a confirmed cloud provider', async () => {
    const cloud = createMockProvider({
      id: 'cloud-meta',
      kind: 'cloud-metadata',
      locality: 'cloud',
      capabilities: ['draft_policy'],
    });
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'cloud-metadata',
        cloudMetadata: {
          enabled: true,
          confirmedCapabilities: ['draft_policy'],
        },
      },
    });
    orchestrator.registerProvider(cloud);

    await expect(
      orchestrator.completeStructured(
        'sys',
        'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
        'policy-v1',
        { tier: 2, capability: 'draft_policy', allowCloud: true }
      )
    ).rejects.toMatchObject({ code: 'TIER_0_FORBIDDEN' });
    expect(cloud.completeStructured).not.toHaveBeenCalled();
  });

  it('prefers on-device fallback for Tier-2 when allowCloud is false', async () => {
    const local = createMockProvider({
      id: 'local-ollama',
      kind: 'local-runtime',
      locality: 'on-device',
      capabilities: ['draft_policy'],
    });
    const cloud = createMockProvider({
      id: 'cloud-meta',
      kind: 'cloud-metadata',
      locality: 'cloud',
      capabilities: ['draft_policy'],
    });
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'cloud-metadata',
        cloudMetadata: {
          enabled: true,
          confirmedCapabilities: ['draft_policy'],
        },
      },
    });
    orchestrator.registerProvider(local);
    orchestrator.registerProvider(cloud);

    await orchestrator.completeStructured('sys', 'metadata', 'policy-v1', {
      tier: 2,
      capability: 'draft_policy',
      allowCloud: false,
    });
    expect(local.completeStructured).toHaveBeenCalledTimes(1);
    expect(cloud.completeStructured).not.toHaveBeenCalled();
  });

  it('sanitizes streamed output chunks and aborts active streams on clearVolatileState()', async () => {
    const local = createMockProvider({
      id: 'local-ollama',
      kind: 'local-runtime',
      locality: 'on-device',
      capabilities: ['doc_qa'],
    });
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'local-runtime',
      },
    });
    orchestrator.registerProvider(local);

    const chunks: string[] = [];
    for await (const c of orchestrator.streamText('sys', 'hello', {
      tier: 1,
      capability: 'doc_qa',
      allowCloud: false,
    })) {
      chunks.push(c);
    }
    expect(chunks.join('')).toContain('part1: hello');
    expect(chunks.join('')).not.toContain('javascript:');
    expect(chunks.join('')).toContain('[blocked-link]');

    const { controller } = orchestrator.createManagedStream();
    expect(controller.signal.aborted).toBe(false);
    expect(orchestrator.clearVolatileState()).toBe(1);
    expect(controller.signal.aborted).toBe(true);

    // Aborted signal rejects immediately
    await expect(
      orchestrator.embed(['x'], {
        tier: 1,
        capability: 'embed',
        allowCloud: false,
        signal: controller.signal,
      })
    ).rejects.toBeInstanceOf(AiSecurityError);
  });
});
