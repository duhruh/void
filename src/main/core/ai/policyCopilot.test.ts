import { describe, expect, it, vi } from 'vitest';
import { AiOrchestrator } from './orchestrator';
import {
  POLICY_COPILOT_SCHEMA_ID,
  draftBrokerPolicy,
  recognizeTokenPrefix,
  validateDraftBrokerPolicy,
} from './policyCopilot';
import { DEFAULT_AI_CONFIG, type AiProvider } from './types';

function makeMockProvider(overrides: Partial<AiProvider> = {}): AiProvider {
  return {
    id: overrides.id ?? 'mock-local',
    kind: overrides.kind ?? 'local-runtime',
    locality: overrides.locality ?? 'on-device',
    capabilities: overrides.capabilities ?? ['draft_policy'],
    isAvailable: overrides.isAvailable ?? vi.fn().mockResolvedValue(true),
    embed: overrides.embed ?? vi.fn().mockResolvedValue([]),
    completeStructured: overrides.completeStructured ?? vi.fn().mockResolvedValue({}),
    streamText: overrides.streamText ?? vi.fn(),
  };
}

describe('policyCopilot', () => {
  describe('recognizeTokenPrefix', () => {
    it.each([
      ['ghp_1234567890abcdefghijklmnop', 'github', 'ghp_', 'api.github.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['github_pat_11ABCDEFG_secretValue', 'github', 'github_pat_', 'api.github.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['sk-proj-superSecretOpenAIKey123456', 'openai', 'sk-proj-', 'api.openai.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['sk-ant-api03-secretAnthropicKey', 'anthropic', 'sk-ant-', 'api.anthropic.com', 'http_header', 'x-api-key: {{secret}}'],
      ['AKIAIOSFODNN7EXAMPLE', 'aws', 'AKIA', '*.amazonaws.com', 'env', undefined],
      ['sk_test_51ABC1234567890', 'stripe', 'sk_test_', 'api.stripe.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['sk_live_51XYZ9876543210', 'stripe', 'sk_live_', 'api.stripe.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['rk_test_51ABC1234567890', 'stripe', 'rk_test_', 'api.stripe.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['rk_live_51XYZ9876543210', 'stripe', 'rk_live_', 'api.stripe.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['rk_genericRestricted123', 'stripe', 'rk_', 'api.stripe.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['xoxb-123456-789012-abcdef', 'slack', 'xoxb-', 'slack.com', 'http_header', 'Authorization: Bearer {{secret}}'],
      ['glpat-abcdefghijklmnopqrst', 'gitlab', 'glpat-', 'gitlab.com', 'http_header', 'PRIVATE-TOKEN: {{secret}}'],
    ] as const)(
      'recognizes %s as least-privilege %s draft without exposing raw suffix',
      (token, expectedProvider, expectedPrefix, expectedHost, expectedMode, expectedHeader) => {
        const result = recognizeTokenPrefix(token);
        expect(result.matched).toBe(true);
        expect(result.provider?.providerId).toBe(expectedProvider);
        expect(result.provider?.matchedPrefix).toBe(expectedPrefix);
        expect(result.policy.brokerable).toBe(true);
        expect(result.policy.allow_raw_read).toBe(false);
        expect(result.policy.require_touch).toBe(true);
        expect(result.policy.allowed_hosts).toEqual([expectedHost]);
        expect(result.policy.inject_mode).toBe(expectedMode);
        if (expectedHeader) {
          expect(result.policy.header_template).toBe(expectedHeader);
        }
        // Raw secret suffix must never appear in metadata or rationale
        const serialized = JSON.stringify(result);
        expect(serialized).not.toContain(token);
      }
    );

    it('returns default-deny policy for unknown or empty token prefix', () => {
      const unknown = recognizeTokenPrefix('custom_mystery_token');
      expect(unknown.matched).toBe(false);
      expect(unknown.provider).toBeNull();
      expect(unknown.policy.brokerable).toBe(false);
      expect(unknown.policy.allow_raw_read).toBe(false);
      expect(unknown.policy.require_touch).toBe(true);
      expect(unknown.policy.allowed_hosts).toEqual([]);

      const empty = recognizeTokenPrefix('');
      expect(empty.matched).toBe(false);
      expect(empty.policy.brokerable).toBe(false);
    });
  });

  describe('validateDraftBrokerPolicy', () => {
    it('accepts a valid least-privilege BrokerPolicy draft', () => {
      const result = validateDraftBrokerPolicy({
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: ['api.github.com'],
        inject_mode: 'http_header',
        header_template: 'Authorization: Bearer {{secret}}',
        require_touch: true,
        max_lease_seconds: 600,
      });
      expect(result.valid).toBe(true);
      expect(result.errors).toEqual([]);
      expect(result.normalized).toEqual({
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: ['api.github.com'],
        inject_mode: 'http_header',
        header_template: 'Authorization: Bearer {{secret}}',
        require_touch: true,
        max_lease_seconds: 600,
      });
    });

    it('rejects bare wildcard "*", broad TLD wildcards, and wildcard IPs', () => {
      const result = validateDraftBrokerPolicy({
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: ['*', '*.com', '*.127.0.0.1'],
        inject_mode: 'http_header',
        header_template: 'Authorization: Bearer {{secret}}',
        require_touch: true,
        max_lease_seconds: 600,
      });
      expect(result.valid).toBe(false);
      const wildcardErrors = result.errors.filter((e) => e.code === 'WILDCARD_HOST_REJECTED');
      expect(wildcardErrors.length).toBe(3);
    });

    it('rejects allow_raw_read: true and raw_break_glass inject_mode', () => {
      const result = validateDraftBrokerPolicy({
        brokerable: true,
        allow_raw_read: true,
        allowed_hosts: ['api.openai.com'],
        inject_mode: 'raw_break_glass',
        require_touch: true,
        max_lease_seconds: 300,
      });
      expect(result.valid).toBe(false);
      expect(result.errors.map((e) => e.code)).toContain('RAW_READ_REJECTED');
      expect(result.errors.map((e) => e.code)).toContain('RAW_BREAK_GLASS_MODE');
    });

    it('rejects malformed header templates (missing placeholder, CRLF, missing colon, bad name)', () => {
      for (const badTemplate of [
        'Authorization: Bearer NO_PLACEHOLDER',
        'Authorization: Bearer {{secret}}\r\nX-Injected: true',
        'Authorization Bearer {{secret}}',
        'Bad Header Name: {{secret}}',
        '',
      ]) {
        const result = validateDraftBrokerPolicy({
          brokerable: true,
          allow_raw_read: false,
          allowed_hosts: ['api.example.com'],
          inject_mode: 'http_header',
          header_template: badTemplate,
          require_touch: true,
          max_lease_seconds: 600,
        });
        expect(result.valid).toBe(false);
        expect(result.errors.map((e) => e.code)).toContain('MALFORMED_HEADER_TEMPLATE');
      }
    });

    it('rejects invalid lease duration and warns on require_touch: false and subdomain wildcards', () => {
      const invalidLease = validateDraftBrokerPolicy({
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: ['*.amazonaws.com'],
        inject_mode: 'env',
        require_touch: false,
        max_lease_seconds: 99999,
      });
      expect(invalidLease.valid).toBe(false);
      expect(invalidLease.errors.map((e) => e.code)).toContain('INVALID_LEASE_SECONDS');
      expect(invalidLease.warnings.map((w) => w.code)).toContain('SUBDOMAIN_WILDCARD_HOST');
      expect(invalidLease.warnings.map((w) => w.code)).toContain('TOUCH_DISABLED');
    });

    it('rejects non-object payloads', () => {
      const result = validateDraftBrokerPolicy('not-an-object');
      expect(result.valid).toBe(false);
      expect(result.errors[0]?.code).toBe('INVALID_SCHEMA');
    });
  });

  describe('draftBrokerPolicy', () => {
    it('works deterministically with AI disabled', async () => {
      const orchestrator = new AiOrchestrator({ initialConfig: DEFAULT_AI_CONFIG });
      const result = await draftBrokerPolicy(
        { tokenPrefix: 'sk-ant-api03-VERYSECRETVALUE', docsSnippet: 'POST https://api.anthropic.com/v1/messages' },
        { aiOrchestrator: orchestrator }
      );
      expect(result.source).toBe('prefix');
      expect(result.aiStatus).toBe('disabled');
      expect(result.recognizedProvider?.providerId).toBe('anthropic');
      expect(result.draft.allowed_hosts).toEqual(['api.anthropic.com']);
      expect(result.draft.header_template).toBe('x-api-key: {{secret}}');
      expect(result.draft.allow_raw_read).toBe(false);
      expect(result.draft.require_touch).toBe(true);
      expect(result.validation.valid).toBe(true);
    });

    it('NEVER transmits raw secret values to Tier-2 AI providers (neither from tokenPrefix nor docsSnippet)', async () => {
      const completeStructured = vi.fn().mockResolvedValue({
        allowed_hosts: ['api.example.com'],
        inject_mode: 'http_header',
        header_template: 'Authorization: Bearer {{secret}}',
        max_lease_seconds: 300,
        require_touch: true,
        allow_raw_read: false,
      });

      const localProvider = makeMockProvider({ completeStructured });
      const orchestrator = new AiOrchestrator({
        initialConfig: {
          ...DEFAULT_AI_CONFIG,
          enabled: true,
          tier2Provider: 'local-runtime',
        },
      });
      orchestrator.registerProvider(localProvider);

      const fullSecret = 'sk-proj-TOP_SECRET_VALUE_NEVER_SEND_1234567890';
      const embeddedOtherSecret = 'ghp_1234567890abcdefghijklmnop123456';

      const result = await draftBrokerPolicy(
        {
          tokenPrefix: fullSecret,
          docsSnippet: `Use header Authorization: Bearer ${fullSecret} and backup ${embeddedOtherSecret} against https://api.example.com`,
        },
        { aiOrchestrator: orchestrator }
      );

      expect(result.aiStatus).toBe('used');
      expect(result.source).toBe('hybrid');
      expect(result.docsScrubbedCount).toBeGreaterThanOrEqual(2);
      expect(completeStructured).toHaveBeenCalledTimes(1);

      const [systemPrompt, userPayload, schemaId, ctx] = completeStructured.mock.calls[0];
      expect(schemaId).toBe(POLICY_COPILOT_SCHEMA_ID);
      expect(ctx).toMatchObject({ tier: 2, capability: 'draft_policy', allowCloud: false });
      expect(systemPrompt).not.toContain(fullSecret);
      expect(systemPrompt).not.toContain('TOP_SECRET_VALUE_NEVER_SEND');
      expect(userPayload).not.toContain(fullSecret);
      expect(userPayload).not.toContain('TOP_SECRET_VALUE_NEVER_SEND');
      expect(userPayload).not.toContain(embeddedOtherSecret);
      // Only the static matched prefix constant is included
      expect(userPayload).toContain('"matchedPrefix":"sk-proj-"');
      expect(userPayload).toContain('[REDACTED:VOID_AI]');
    });

    it('flags and strips wildcard hosts, allow_raw_read: true, and malformed header_template returned by AI', async () => {
      const completeStructured = vi.fn().mockResolvedValue({
        allowed_hosts: ['*', 'api.acme.example'],
        inject_mode: 'http_header',
        header_template: 'X-Bad-Header\r\nInjected: yes',
        max_lease_seconds: 9000,
        require_touch: false,
        allow_raw_read: true,
      });

      const orchestrator = new AiOrchestrator({
        initialConfig: {
          ...DEFAULT_AI_CONFIG,
          enabled: true,
          tier2Provider: 'local-runtime',
        },
      });
      orchestrator.registerProvider(makeMockProvider({ completeStructured }));

      const result = await draftBrokerPolicy(
        {
          tokenPrefix: 'ghp_someSecretValue',
          docsSnippet: 'Acme API documentation at https://api.acme.example',
        },
        { aiOrchestrator: orchestrator }
      );

      expect(result.aiStatus).toBe('used');
      expect(result.validation.valid).toBe(false);
      expect(result.rejectedIssues.map((i) => i.code)).toEqual(
        expect.arrayContaining([
          'WILDCARD_HOST_REJECTED',
          'RAW_READ_REJECTED',
          'MALFORMED_HEADER_TEMPLATE',
          'INVALID_LEASE_SECONDS',
        ])
      );

      // Hardened draft MUST strip unsafe fields and preserve least privilege
      expect(result.draft.allowed_hosts).toEqual(['api.acme.example']);
      expect(result.draft.allowed_hosts).not.toContain('*');
      expect(result.draft.allow_raw_read).toBe(false);
      expect(result.draft.require_touch).toBe(true);
      expect(result.draft.header_template).toBe('Authorization: Bearer {{secret}}');
      expect(result.draft.max_lease_seconds).toBe(3600);
    });

    it('honors CLOUD_CAPABILITY_UNCONFIRMED -> CLOUD_CONFIRMATION_REQUIRED cleanly', async () => {
      const completeStructured = vi.fn();
      const cloudProvider = makeMockProvider({
        id: 'mock-cloud',
        kind: 'cloud-metadata',
        locality: 'cloud',
        completeStructured,
      });

      const orchestrator = new AiOrchestrator({
        initialConfig: {
          ...DEFAULT_AI_CONFIG,
          enabled: true,
          tier2Provider: 'cloud-metadata',
          cloudMetadata: {
            enabled: true,
            confirmedCapabilities: [],
          },
        },
      });
      orchestrator.registerProvider(cloudProvider);

      const result = await draftBrokerPolicy(
        {
          tokenPrefix: 'sk_test_1234567890abcdef',
          docsSnippet: 'Stripe API https://api.stripe.com',
        },
        { aiOrchestrator: orchestrator }
      );

      expect(result.aiStatus).toBe('cloud_confirmation_required');
      expect(result.aiErrorCode).toBe('CLOUD_CONFIRMATION_REQUIRED');
      expect(result.cloudActive).toBe(true);
      expect(completeStructured).not.toHaveBeenCalled();
      // Deterministic prefix draft is still returned safely
      expect(result.draft.allowed_hosts).toEqual(['api.stripe.com']);
      expect(result.source).toBe('prefix');
    });

    it('blocks docs snippets containing Tier-0 markers before invoking AI', async () => {
      const completeStructured = vi.fn();
      const orchestrator = new AiOrchestrator({
        initialConfig: {
          ...DEFAULT_AI_CONFIG,
          enabled: true,
          tier2Provider: 'local-runtime',
        },
      });
      orchestrator.registerProvider(makeMockProvider({ completeStructured }));

      const result = await draftBrokerPolicy(
        {
          tokenPrefix: 'ghp_1234',
          docsSnippet: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----',
        },
        { aiOrchestrator: orchestrator }
      );

      expect(result.aiStatus).toBe('error');
      expect(result.aiErrorCode).toBe('TIER_0_FORBIDDEN');
      expect(completeStructured).not.toHaveBeenCalled();
      expect(result.draft.allowed_hosts).toEqual(['api.github.com']);
    });

    it('preserves static prefix text when only a static prefix is provided', async () => {
      const completeStructured = vi.fn().mockResolvedValue({
        allowed_hosts: ['api.openai.com'],
        inject_mode: 'http_header',
        header_template: 'Authorization: Bearer {{secret}}',
        max_lease_seconds: 600,
        require_touch: true,
        allow_raw_read: false,
      });
      const orchestrator = new AiOrchestrator({
        initialConfig: {
          ...DEFAULT_AI_CONFIG,
          enabled: true,
          tier2Provider: 'local-runtime',
        },
      });
      orchestrator.registerProvider(makeMockProvider({ completeStructured }));

      const result = await draftBrokerPolicy(
        {
          tokenPrefix: 'sk-proj-',
          docsSnippet: 'OpenAI project keys start with sk-proj- and call https://api.openai.com/v1/responses',
        },
        { aiOrchestrator: orchestrator }
      );

      expect(result.aiStatus).toBe('used');
      expect(result.docsScrubbedCount).toBe(0);
      expect(completeStructured).toHaveBeenCalledTimes(1);
    });
  });
});
