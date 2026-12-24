import { describe, it, expect } from 'vitest';
import {
  AI_REDACTED_PLACEHOLDER,
  detectTier0Markers,
  scrubForCloud,
} from './scrubber';

describe('AI scrubber', () => {
  it('detects explicit Tier-0 material markers', () => {
    expect(detectTier0Markers('plain metadata hostname=api.example.com')).toEqual([]);
    expect(
      detectTier0Markers(
        'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ'
      )
    ).toContain('age_secret_key');
    expect(detectTier0Markers('-----BEGIN OPENSSH PRIVATE KEY-----')).toContain(
      'pem_private_key'
    );
    expect(
      detectTier0Markers('otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP')
    ).toContain('totp_seed_uri');
    expect(
      detectTier0Markers('aesKeyHex: 0123456789abcdef0123456789abcdef')
    ).toContain('aes_key_hex');
  });

  it('scrubs raw, URL-encoded, base64, and base64url vault secrets', () => {
    const secret = 'Super$ecret!Pass/42';
    const b64 = Buffer.from(secret, 'utf8').toString('base64');
    const b64Url = b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const text = `raw=${secret} url=${encodeURIComponent(secret)} b64=${b64} b64u=${b64Url}`;

    const res = scrubForCloud(text, [secret]);
    expect(res.text).not.toContain(secret);
    expect(res.text).not.toContain(encodeURIComponent(secret));
    expect(res.text).not.toContain(b64);
    expect(res.text).not.toContain(b64Url);
    expect(res.replacements).toBeGreaterThanOrEqual(4);
    expect(res.redactedCategories).toContain('vault_secret');
  });

  it('scrubs common API key prefixes, private keys, and JWTs', () => {
    const samples = [
      'key=sk-proj-abcdefghijklmnopqrstuvwxyz123456',
      'gh=ghp_1234567890abcdefghijklmnopqrstuv',
      'aws=AKIAIOSFODNN7EXAMPLE',
      'stripe=sk_live_51AbCdEfGhIjKlMnOpQr',
      'slack=xoxb-123456789012-abcdefghijkl',
      'google=AIzaSyD-1234567890abcdefghijklmnopqrstuvw',
      'jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
      '-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----',
    ];

    for (const sample of samples) {
      const res = scrubForCloud(sample);
      expect(res.replacements).toBeGreaterThan(0);
      expect(res.text).toContain(AI_REDACTED_PLACEHOLDER);
    }
  });

  it('scrubs high-entropy opaque tokens while preserving normal URLs, paths, and UUIDs', () => {
    const opaque = 'aB9dE2fG7hJ4kL8mN3pQ6rS1tU5vW0xY';
    const text = [
      'url=https://api.staging.example.com/v1/billing/customers',
      'path=work/cloud/aws-production-readonly',
      'uuid=550e8400-e29b-41d4-a716-446655440000',
      `token=${opaque}`,
    ].join(' ');

    const res = scrubForCloud(text);
    expect(res.text).toContain('https://api.staging.example.com/v1/billing/customers');
    expect(res.text).toContain('work/cloud/aws-production-readonly');
    expect(res.text).toContain('550e8400-e29b-41d4-a716-446655440000');
    expect(res.text).not.toContain(opaque);
    expect(res.redactedCategories).toContain('high_entropy_token');
  });
});
