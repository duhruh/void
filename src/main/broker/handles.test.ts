import { describe, it, expect } from 'vitest';
import {
  BROKER_HANDLE_SCHEME,
  formatOpaqueHandle,
  isValidOpaqueHandle,
  parseOpaqueHandle,
} from './handles';

describe('broker handles', () => {
  it('parses valid opaque void:// handles cleanly', () => {
    const parsed = parseOpaqueHandle('void://work/api/openai');
    expect(parsed).toEqual({
      raw: 'void://work/api/openai',
      canonical: 'void://work/api/openai',
      vaultId: 'work',
      entryId: 'api/openai',
    });

    const simple = parseOpaqueHandle('void://default/token');
    expect(simple.vaultId).toBe('default');
    expect(simple.entryId).toBe('token');
    expect(simple.canonical).toBe(`${BROKER_HANDLE_SCHEME}default/token`);
  });

  it('formats and validates handles consistently', () => {
    expect(formatOpaqueHandle('prod', 'github/token')).toBe('void://prod/github/token');
    expect(isValidOpaqueHandle('void://prod/github/token')).toBe(true);
    expect(isValidOpaqueHandle('void://prod/..%2Fsecret')).toBe(false);
    expect(() => formatOpaqueHandle('prod', '../escape')).toThrow(/INVALID_HANDLE|Invalid/);
  });

  it('rejects traversal, double-encoded traversal, query, fragment, userinfo, control chars, and empty segments', () => {
    const invalidHandles = [
      '',
      'https://work/api-key',
      'VOID://work/api-key',
      'void://work',
      'void:///api-key',
      'void://work/',
      'void://work//nested',
      'void://work/a//b',
      'void://./secret',
      'void://../secret',
      'void://work/../other/secret',
      'void://work/./secret',
      'void://work/%2e%2e/secret',
      'void://work/%252e%252e/secret',
      'void://work/%25252e%25252e/secret',
      'void://work/foo%2fbar',
      'void://work/foo%252fbar',
      'void://%2e%2e/secret',
      'void://user@work/secret',
      'void://work/user@secret',
      'void://work/secret?leak=1',
      'void://work/secret#frag',
      'void://work/secret:443',
      'void://work\\secret',
      'void://work/a\\b',
      'void://work/secret\n',
      'void://work/sec\x00ret',
      'void://work/sec ret',
      'void://work/%E0%A4%A',
    ];

    for (const handle of invalidHandles) {
      expect(isValidOpaqueHandle(handle), `Expected '${handle}' to be invalid`).toBe(false);
      expect(() => parseOpaqueHandle(handle), `Expected '${handle}' to throw`).toThrow();
    }
  });
});
