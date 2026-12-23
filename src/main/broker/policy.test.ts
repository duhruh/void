import { describe, it, expect } from 'vitest';
import type { CallerAttribution } from '../gatekeeper/types';
import {
  buildCallerFingerprint,
  DEFAULT_BROKER_POLICY,
  isHostAllowed,
  MAX_LEASE_SECONDS,
  MIN_LEASE_SECONDS,
  normalizeBrokerPolicy,
  validateHeaderTemplate,
  validateHostPattern,
  validateQueryParam,
} from './policy';

describe('broker policy schema & normalization', () => {
  it('provides strict default-deny defaults', () => {
    expect(DEFAULT_BROKER_POLICY).toEqual({
      brokerable: false,
      allow_raw_read: false,
      allowed_hosts: [],
      inject_mode: 'http_header',
      require_touch: true,
      max_lease_seconds: 600,
    });
  });

  it('normalizes legacy raw mode to raw_break_glass and clamps max_lease_seconds', () => {
    const normalized = normalizeBrokerPolicy({
      brokerable: true,
      inject_mode: 'raw',
      allowed_hosts: ['API.OPENAI.COM', '*.anthropic.com', 'api.openai.com'],
      max_lease_seconds: 99999,
      header_template: 'Authorization: Bearer {{secret}}',
      query_param: 'api_key',
    });

    expect(normalized.inject_mode).toBe('raw_break_glass');
    expect(normalized.max_lease_seconds).toBe(MAX_LEASE_SECONDS);
    expect(normalized.allowed_hosts).toEqual(['*.anthropic.com', 'api.openai.com']);
    expect(normalized.require_touch).toBe(true);
    expect(normalized.allow_raw_read).toBe(false);
    expect(normalized.header_template).toBe('Authorization: Bearer {{secret}}');
    expect(normalized.query_param).toBe('api_key');

    const minClamped = normalizeBrokerPolicy({ max_lease_seconds: 0 });
    expect(minClamped.max_lease_seconds).toBe(MIN_LEASE_SECONDS);

    const negClamped = normalizeBrokerPolicy({ max_lease_seconds: -50 });
    expect(negClamped.max_lease_seconds).toBe(MIN_LEASE_SECONDS);
  });

  it('validates header_template and query_param strictly', () => {
    expect(validateHeaderTemplate('Authorization: Bearer {{secret}}')).toBe(
      'Authorization: Bearer {{secret}}'
    );
    expect(() => validateHeaderTemplate('Authorization: Bearer nope')).toThrow();
    expect(() => validateHeaderTemplate('Authorization: Bearer {{secret}}\r\nX-Evil: 1')).toThrow();
    expect(() => validateHeaderTemplate('Bearer {{secret}}')).toThrow();
    expect(() => validateHeaderTemplate('Bad Header: {{secret}}')).toThrow();

    expect(validateQueryParam('api_key')).toBe('api_key');
    expect(validateQueryParam('access-token.v2')).toBe('access-token.v2');
    expect(() => validateQueryParam('123bad')).toThrow();
    expect(() => validateQueryParam('key=val')).toThrow();
    expect(() => validateQueryParam('key&evil=1')).toThrow();
    expect(() => validateQueryParam('')).toThrow();
  });

  it('rejects invalid inject_mode, non-finite lease seconds, and invalid hosts', () => {
    expect(() => normalizeBrokerPolicy({ inject_mode: 'magic' as any })).toThrow();
    expect(() => normalizeBrokerPolicy({ max_lease_seconds: Number.NaN })).toThrow();
    expect(() => normalizeBrokerPolicy({ max_lease_seconds: Number.POSITIVE_INFINITY })).toThrow();
    expect(() => normalizeBrokerPolicy({ allowed_hosts: ['*'] })).toThrow();
    expect(() => normalizeBrokerPolicy({ allowed_hosts: ['https://api.openai.com'] })).toThrow();
  });
});

describe('validateHostPattern & isHostAllowed', () => {
  it('accepts exact hosts, valid subdomain wildcards, and exact IP literals', () => {
    expect(validateHostPattern('api.openai.com')).toEqual({
      valid: true,
      normalized: 'api.openai.com',
      isWildcard: false,
    });
    expect(validateHostPattern('*.openai.com')).toEqual({
      valid: true,
      normalized: '*.openai.com',
      isWildcard: true,
    });
    expect(validateHostPattern('127.0.0.1')).toEqual({
      valid: true,
      normalized: '127.0.0.1',
      isWildcard: false,
    });
    expect(validateHostPattern('::1')).toEqual({
      valid: true,
      normalized: '::1',
      isWildcard: false,
    });
  });

  it('rejects bare *, TLD wildcards, wildcard IPs, schemes, ports, paths, and whitespace', () => {
    const invalid = [
      '*',
      '*.com',
      '*.localhost',
      'api.*.com',
      '*openai.com',
      '*.127.0.0.1',
      'https://api.openai.com',
      'api.openai.com:443',
      'api.openai.com/v1',
      'api.openai.com?a=1',
      'api.openai.com#hash',
      'user@api.openai.com',
      ' api.openai.com',
      'api.openai.com\n',
      '',
    ];
    for (const pattern of invalid) {
      expect(validateHostPattern(pattern).valid, `Expected '${pattern}' to fail`).toBe(false);
    }
  });

  it('enforces strict exact and subdomain wildcard matching', () => {
    expect(isHostAllowed('api.openai.com', ['api.openai.com'])).toBe(true);
    expect(isHostAllowed('API.OPENAI.COM', ['api.openai.com'])).toBe(true);
    expect(isHostAllowed('v1.api.openai.com', ['api.openai.com'])).toBe(false);

    // Subdomain wildcard matches subdomains only — never apex, lookalike, or IP
    expect(isHostAllowed('api.openai.com', ['*.openai.com'])).toBe(true);
    expect(isHostAllowed('v1.api.openai.com', ['*.openai.com'])).toBe(true);
    expect(isHostAllowed('openai.com', ['*.openai.com'])).toBe(false);
    expect(isHostAllowed('evilopenai.com', ['*.openai.com'])).toBe(false);
    expect(isHostAllowed('127.0.0.1', ['*.openai.com'])).toBe(false);
    expect(isHostAllowed('127.0.0.1', ['*'])).toBe(false);
    expect(isHostAllowed('api.openai.com', ['*'])).toBe(false);

    // Exact IP literal allowed only when explicitly listed
    expect(isHostAllowed('127.0.0.1', ['127.0.0.1'])).toBe(true);
    expect(isHostAllowed('127.0.0.2', ['127.0.0.1'])).toBe(false);
    expect(isHostAllowed('[::1]', ['::1'])).toBe(true);

    // Port suffixes rejected
    expect(isHostAllowed('api.openai.com:443', ['api.openai.com'])).toBe(false);
  });
});

describe('buildCallerFingerprint', () => {
  it('returns deterministic SHA-256 fingerprint bound to identity, binary, and pid', () => {
    const baseCaller: CallerAttribution = {
      pid: 4242,
      sid: 'S-1-5-21-100',
      executablePath: 'C:\\Program Files\\Agent\\agent.exe',
      processName: 'agent.exe',
      verified: true,
      transport: 'named-pipe',
    };

    const fp1 = buildCallerFingerprint(baseCaller);
    const fp2 = buildCallerFingerprint({ ...baseCaller });
    expect(fp1).toBe(fp2);
    expect(fp1).toMatch(/^[0-9a-f]{64}$/);

    expect(buildCallerFingerprint({ ...baseCaller, pid: 4243 })).not.toBe(fp1);
    expect(buildCallerFingerprint({ ...baseCaller, sid: 'S-1-5-21-999' })).not.toBe(fp1);
    expect(
      buildCallerFingerprint({ ...baseCaller, executablePath: 'C:\\evil\\agent.exe' })
    ).not.toBe(fp1);
    expect(buildCallerFingerprint({ ...baseCaller, uid: 1000, sid: undefined })).not.toBe(fp1);
  });
});
