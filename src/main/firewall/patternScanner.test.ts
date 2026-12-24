import { describe, it, expect, vi } from 'vitest';
import { SecretPatternScanner, isValidLuhn } from './patternScanner';
import type { AiOrchestrator } from '../core/ai/orchestrator';

describe('SecretPatternScanner', () => {
  it('detects common API keys, PEM headers, age keys, TOTP URIs, JWTs, and SSNs without returning raw text', () => {
    const scanner = new SecretPatternScanner();
    const samples: Array<{ input: string; expectedType: string }> = [
      { input: 'sk-proj-abcdefghijklmnopqrstuvwxyz123456', expectedType: 'openai_api_key' },
      { input: 'sk-ant-abcdefghijklmnopqrstuvwxyz123456', expectedType: 'anthropic_api_key' },
      { input: 'ghp_1234567890abcdefghijklmnopqrstuv', expectedType: 'github_token' },
      { input: 'AKIAIOSFODNN7EXAMPLE', expectedType: 'aws_access_key' },
      { input: 'sk_live_51AbCdEfGhIjKlMnOpQr', expectedType: 'stripe_secret_key' },
      { input: 'xoxb-123456789012-abcdefghijkl', expectedType: 'slack_token' },
      { input: 'AIzaSyD1234567890abcdefghijklmnopqrstuv', expectedType: 'google_api_key' },
      {
        input: 'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
        expectedType: 'age_secret_key',
      },
      { input: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----', expectedType: 'pem_private_key' },
      { input: 'otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP', expectedType: 'totp_seed_uri' },
      {
        input:
          'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
        expectedType: 'jwt_token',
      },
      { input: 'ssn is 123-45-6789', expectedType: 'us_ssn' },
    ];

    for (const { input, expectedType } of samples) {
      const findings = scanner.scanDeterministic(input);
      expect(findings.some((f) => f.type === expectedType)).toBe(true);
      expect(JSON.stringify(findings)).not.toContain(input);
    }
  });

  it('validates credit card numbers with Luhn and rejects invalid digit runs', () => {
    expect(isValidLuhn('4242424242424242')).toBe(true);
    expect(isValidLuhn('4242424242424243')).toBe(false);
    expect(isValidLuhn('0000000000000000')).toBe(false);

    const scanner = new SecretPatternScanner();
    expect(scanner.scanDeterministic('card 4242 4242 4242 4242')).toMatchObject([
      { type: 'credit_card', source: 'deterministic' },
    ]);
    expect(scanner.scanDeterministic('order 4242 4242 4242 4243')).toEqual([]);
  });

  it('consults local Tier-1 Micro-AI only when deterministic scan finds nothing and degrades gracefully', async () => {
    const mockOrch: Pick<AiOrchestrator, 'completeStructured' | 'getStatusSnapshot'> = {
      getStatusSnapshot: vi.fn(async () => ({
        enabled: true,
        activeTier1ProviderId: 'embedded-micro',
        activeTier2ProviderId: 'disabled',
        cloudActive: false,
        providers: [
          {
            id: 'embedded-micro',
            kind: 'embedded-micro' as const,
            locality: 'on-device' as const,
            capabilities: ['classify_secret' as const],
            available: true,
          },
        ],
      })),
      completeStructured: vi.fn(async () => ({
        isSecret: true,
        detectedTypes: ['custom_bearer_secret'],
        confidence: 0.85,
      })) as AiOrchestrator['completeStructured'],
    };

    const scanner = new SecretPatternScanner({ aiOrchestrator: mockOrch });
    const findings = await scanner.scan('ambiguous vendor token blob');
    expect(findings).toMatchObject([
      { type: 'custom_bearer_secret', source: 'micro-ai', confidence: 0.85 },
    ]);
    expect(mockOrch.completeStructured).toHaveBeenCalledWith(
      expect.any(String),
      'ambiguous vendor token blob',
      'classify-secret-v1',
      { tier: 1, capability: 'classify_secret', allowCloud: false }
    );
  });

  it('does not invoke Micro-AI when AI is disabled', async () => {
    const mockOrch: Pick<AiOrchestrator, 'completeStructured' | 'getStatusSnapshot'> = {
      getStatusSnapshot: vi.fn(async () => ({
        enabled: false,
        activeTier1ProviderId: 'disabled',
        activeTier2ProviderId: 'disabled',
        cloudActive: false,
        providers: [],
      })),
      completeStructured: vi.fn() as AiOrchestrator['completeStructured'],
    };
    const scanner = new SecretPatternScanner({ aiOrchestrator: mockOrch });
    expect(await scanner.scan('hello world')).toEqual([]);
    expect(mockOrch.completeStructured).not.toHaveBeenCalled();
  });
});
