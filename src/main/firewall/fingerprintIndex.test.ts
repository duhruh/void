import { describe, it, expect } from 'vitest';
import { SecretFingerprintIndex } from './fingerprintIndex';

describe('SecretFingerprintIndex', () => {
  it('matches exact, substring, URL-encoded, base64, and base64url variants to opaque handles', () => {
    const index = new SecretFingerprintIndex({ minLength: 8 });
    const secret = 'Super$ecret!Pass/99';
    const b64 = Buffer.from(secret, 'utf8').toString('base64');
    const b64Url = b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

    index.rebuild([
      { handle: 'void://work/prod-db', value: secret },
    ]);

    expect(index.matchText(secret)).toMatchObject([
      { handle: 'void://work/prod-db', variant: 'raw', spanStart: 0, spanEnd: secret.length },
    ]);

    const embedded = `prefix ${secret} suffix`;
    const subHits = index.matchText(embedded);
    expect(subHits).toHaveLength(1);
    expect(subHits[0].handle).toBe('void://work/prod-db');
    expect(embedded.slice(subHits[0].spanStart, subHits[0].spanEnd)).toBe(secret);

    expect(index.matchText(`q=${encodeURIComponent(secret)}`)).toMatchObject([
      { handle: 'void://work/prod-db', variant: 'url_encoded' },
    ]);
    expect(index.matchText(`blob:${b64}`)).toMatchObject([
      { handle: 'void://work/prod-db', variant: 'base64' },
    ]);
    expect(index.matchText(`tok=${b64Url}`)).toMatchObject([
      { handle: 'void://work/prod-db', variant: 'base64url' },
    ]);
  });

  it('never retains raw plaintext secret values inside indexed structures', () => {
    const index = new SecretFingerprintIndex();
    const secret = 'UltraUniqueSecretValue!2026#XYZ';
    index.rebuild([{ handle: 'void://personal/master', value: secret }]);

    const serializedState = JSON.stringify(index, (_k, v) => {
      if (v instanceof Map) return Array.from(v.entries());
      if (v instanceof Set) return Array.from(v.values());
      if (v instanceof Uint8Array) return Array.from(v);
      return v;
    });
    expect(serializedState).not.toContain(secret);
    expect(serializedState).toContain('void://personal/master');
  });

  it('ignores short strings below minLength to prevent false positives', () => {
    const index = new SecretFingerprintIndex({ minLength: 8 });
    index.rebuild([
      { handle: 'void://personal/short', value: 'admin1' },
      { handle: 'void://personal/long', value: 'correcthorsebatterystaple' },
    ]);

    expect(index.getStats().indexedSecretCount).toBe(1);
    expect(index.matchText('hello admin1 world')).toEqual([]);
  });

  it('zeroes HMAC key & Bloom filter and clears all matches on purge()', () => {
    const index = new SecretFingerprintIndex();
    const secret = 'RotateMeRightNow!98765';
    index.rebuild([{ handle: 'void://work/api', value: secret }]);
    expect(index.getStats()).toMatchObject({ indexedSecretCount: 1, hmacKeyActive: true });
    expect(index.matchText(secret)).toHaveLength(1);

    index.purge();
    expect(index.getStats()).toEqual({
      indexedSecretCount: 0,
      indexedVariantCount: 0,
      hmacKeyActive: false,
    });
    expect(index.matchText(secret)).toEqual([]);
  });
});
