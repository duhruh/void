import { describe, it, expect } from 'vitest';
import {
  DEFAULT_ORIGIN_TTL_MS,
  OriginBridge,
  decodeNativeMessage,
  encodeNativeMessage,
  isOriginMismatch,
  normalizeOrigin,
} from './originBridge';

describe('normalizeOrigin', () => {
  it('normalizes valid http and https origins', () => {
    expect(normalizeOrigin('https://ChatGPT.COM')).toEqual({
      origin: 'https://chatgpt.com',
      hostname: 'chatgpt.com',
    });
    expect(normalizeOrigin('https://github.com:443')).toEqual({
      origin: 'https://github.com',
      hostname: 'github.com',
    });
    expect(normalizeOrigin('http://localhost:3000')).toEqual({
      origin: 'http://localhost:3000',
      hostname: 'localhost',
    });
  });

  it('rejects disallowed schemes, credentials, paths, query strings, and fragments', () => {
    expect(normalizeOrigin('javascript:alert(1)')).toBeNull();
    expect(normalizeOrigin('file:///etc/passwd')).toBeNull();
    expect(normalizeOrigin('data:text/html,<h1>hi</h1>')).toBeNull();
    expect(normalizeOrigin('chrome://extensions')).toBeNull();
    expect(normalizeOrigin('ftp://example.com')).toBeNull();
    expect(normalizeOrigin('https://user:pass@example.com')).toBeNull();
    expect(normalizeOrigin('https://user@example.com')).toBeNull();
    expect(normalizeOrigin('https://example.com/login')).toBeNull();
    expect(normalizeOrigin('https://example.com/')).toBeNull();
    expect(normalizeOrigin('https://example.com?token=secret')).toBeNull();
    expect(normalizeOrigin('https://example.com#frag')).toBeNull();
    expect(normalizeOrigin('')).toBeNull();
    expect(normalizeOrigin('not-a-url')).toBeNull();
  });
});

describe('isOriginMismatch', () => {
  it('detects exact domain mismatches and avoids suffix spoofing', () => {
    expect(isOriginMismatch(['github.com'], 'https://chatgpt.com')).toBe(true);
    expect(isOriginMismatch(['github.com'], 'https://github.com')).toBe(false);
    expect(isOriginMismatch(['https://github.com'], 'https://github.com')).toBe(false);
    expect(isOriginMismatch(['github.com'], 'https://github.com.evil.com')).toBe(true);
    expect(isOriginMismatch(['github.com'], 'https://api.github.com')).toBe(true);
    expect(isOriginMismatch(['*.github.com'], 'https://api.github.com')).toBe(false);
    expect(isOriginMismatch(['*.github.com'], 'https://github.com')).toBe(true);
    expect(isOriginMismatch(['localhost:3000'], 'http://localhost:3000')).toBe(false);
    expect(isOriginMismatch(['localhost:3000'], 'http://localhost:8080')).toBe(true);
  });

  it('returns false when no hosts are restricted or origin is missing', () => {
    expect(isOriginMismatch(undefined, 'https://chatgpt.com')).toBe(false);
    expect(isOriginMismatch([], 'https://chatgpt.com')).toBe(false);
    expect(isOriginMismatch(['github.com'], undefined)).toBe(false);
    expect(isOriginMismatch(['github.com'], 'javascript:alert(1)')).toBe(true);
  });
});

describe('OriginBridge', () => {
  it('accepts fresh reports, enforces staleness TTL, and rejects mismatched hostnames', () => {
    let now = 1_000_000;
    const bridge = new OriginBridge({ ttlMs: DEFAULT_ORIGIN_TTL_MS, now: () => now });

    expect(bridge.hasFreshOrigin()).toBe(false);
    expect(bridge.getCurrentOrigin()).toBeNull();

    // Hostname mismatch rejected
    expect(
      bridge.reportOrigin({
        origin: 'https://chatgpt.com',
        hostname: 'github.com',
        updatedAt: now,
      })
    ).toBeNull();

    // Already stale report rejected
    expect(
      bridge.reportOrigin({
        origin: 'https://chatgpt.com',
        hostname: 'chatgpt.com',
        updatedAt: now - DEFAULT_ORIGIN_TTL_MS - 1,
      })
    ).toBeNull();

    // Future skew beyond limit rejected
    expect(
      bridge.reportOrigin({
        origin: 'https://chatgpt.com',
        hostname: 'chatgpt.com',
        updatedAt: now + 60_000,
      })
    ).toBeNull();

    // Valid fresh report accepted
    const accepted = bridge.reportOrigin({
      origin: 'https://ChatGPT.com',
      hostname: 'chatgpt.com',
      updatedAt: now,
    });
    expect(accepted).toEqual({
      origin: 'https://chatgpt.com',
      hostname: 'chatgpt.com',
      updatedAt: now,
      receivedAt: now,
    });
    expect(bridge.hasFreshOrigin()).toBe(true);

    // Still valid inside TTL
    now += DEFAULT_ORIGIN_TTL_MS - 100;
    expect(bridge.getCurrentOrigin()?.origin).toBe('https://chatgpt.com');

    // Expired past TTL
    now += 200;
    expect(bridge.hasFreshOrigin()).toBe(false);
    expect(bridge.getCurrentOrigin()).toBeNull();
  });

  it('encodes and decodes native messaging length-prefixed frames cleanly', () => {
    const payload = { origin: 'https://github.com', hostname: 'github.com', updatedAt: 12345 };
    const encoded = encodeNativeMessage(payload);
    expect(decodeNativeMessage(encoded.subarray(0, 3))).toBeNull();

    const decoded = decodeNativeMessage(encoded);
    expect(decoded?.message).toEqual(payload);
    expect(decoded?.remaining.length).toBe(0);
  });
});
