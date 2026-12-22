import { describe, it, expect } from 'vitest';
import {
  DEFAULT_PASSWORD_LENGTH,
  DEFAULT_PIN_LENGTH,
  sanitizePathSegment,
  normalizeWebsiteInput,
  buildQuickCreateSecret,
  buildPwgenArgs,
  extractGeneratedPassword,
  generateNumericPin,
  parseQuickAccessCommand,
} from './quickCreate';

describe('quickCreate utilities', () => {
  describe('constants', () => {
    it('matches gopass new defaults', () => {
      expect(DEFAULT_PASSWORD_LENGTH).toBe(24);
      expect(DEFAULT_PIN_LENGTH).toBe(4);
    });
  });

  describe('sanitizePathSegment', () => {
    it('trims and removes leading/trailing slashes', () => {
      expect(sanitizePathSegment('  /user@example.com/  ')).toBe('user@example.com');
      expect(sanitizePathSegment('foo/bar')).toBe('foo-bar');
    });
  });

  describe('normalizeWebsiteInput', () => {
    it('returns empty strings for blank input', () => {
      expect(normalizeWebsiteInput('   ')).toEqual({ domain: '', url: '' });
    });

    it('strips scheme, www., path, and query params for domain', () => {
      expect(normalizeWebsiteInput('https://www.GitHub.com/signup?ref=1')).toEqual({
        domain: 'github.com',
        url: 'https://www.GitHub.com/signup?ref=1',
      });
    });

    it('adds https:// when no scheme is provided', () => {
      expect(normalizeWebsiteInput('example.com')).toEqual({
        domain: 'example.com',
        url: 'https://example.com',
      });
    });
  });

  describe('buildQuickCreateSecret', () => {
    it('builds website path and stores redundant metadata', () => {
      expect(
        buildQuickCreateSecret({
          type: 'website',
          domain: 'https://www.github.com/login',
          username: 'alice@example.com',
        })
      ).toEqual({
        path: 'websites/github.com/alice@example.com',
        metadata: {
          username: 'alice@example.com',
          url: 'https://www.github.com/login',
        },
      });
    });

    it('includes non-root store prefix', () => {
      expect(
        buildQuickCreateSecret({
          type: 'website',
          store: 'work',
          domain: 'jira.acme.com',
          username: 'alice',
        })
      ).toEqual({
        path: 'work/websites/jira.acme.com/alice',
        metadata: {
          username: 'alice',
          url: 'https://jira.acme.com',
        },
      });
    });

    it('builds pin path and metadata', () => {
      expect(
        buildQuickCreateSecret({
          type: 'pin',
          domain: 'chase',
          username: 'debit',
        })
      ).toEqual({
        path: 'pins/chase/debit',
        metadata: {
          authority: 'chase',
          application: 'debit',
        },
      });
    });

    it('builds generic path and optional username metadata', () => {
      expect(
        buildQuickCreateSecret({
          type: 'generic',
          domain: '',
          genericPath: '/work/api/stripe/',
          username: 'live-key',
        })
      ).toEqual({
        path: 'work/api/stripe',
        metadata: {
          username: 'live-key',
        },
      });
    });
  });

  describe('buildPwgenArgs', () => {
    it('defaults to single password length without symbols', () => {
      expect(buildPwgenArgs({ length: 24, useSymbols: false, usePassphrase: false })).toBe('-1 24 1');
    });

    it('includes --symbols when enabled', () => {
      expect(buildPwgenArgs({ length: 24, useSymbols: true, usePassphrase: false })).toBe('-1 --symbols 24 1');
    });

    it('returns -1 --xkcd 4 1 when passphrase enabled', () => {
      expect(buildPwgenArgs({ length: 24, useSymbols: true, usePassphrase: true })).toBe('-1 --xkcd 4 1');
    });

    it('clamps out-of-range lengths', () => {
      expect(buildPwgenArgs({ length: 2, useSymbols: false, usePassphrase: false })).toBe('-1 4 1');
      expect(buildPwgenArgs({ length: 200, useSymbols: false, usePassphrase: false })).toBe('-1 128 1');
    });
  });

  describe('extractGeneratedPassword', () => {
    it('returns single password cleanly', () => {
      expect(extractGeneratedPassword('abc123XYZ\n')).toBe('abc123XYZ');
    });

    it('extracts only the first token from a multi-column password grid', () => {
      expect(
        extractGeneratedPassword('5tLoQOGdJvq0S5E2p8xuHk50 nE8tEeAKLWWZYdDAa\nanotherOne fourthOne')
      ).toBe('5tLoQOGdJvq0S5E2p8xuHk50');
    });

    it('preserves full first line for passphrases', () => {
      expect(extractGeneratedPassword('alpha bravo charlie delta\nsecond line', true)).toBe(
        'alpha bravo charlie delta'
      );
    });
  });

  describe('generateNumericPin', () => {
    it('generates numeric PIN of requested length', () => {
      const pin4 = generateNumericPin();
      expect(pin4).toMatch(/^\d{4}$/);

      const pin6 = generateNumericPin(6);
      expect(pin6).toMatch(/^\d{6}$/);

      const pin8 = generateNumericPin(8);
      expect(pin8).toMatch(/^\d{8}$/);
    });
  });

  describe('parseQuickAccessCommand', () => {
    it('returns null for non-commands and unknown commands', () => {
      expect(parseQuickAccessCommand('github')).toBeNull();
      expect(parseQuickAccessCommand('/unknown foo')).toBeNull();
    });

    it('matches /, /n, /ne, /new as open-quick-create', () => {
      for (const q of ['/', '/n', '/ne', '/new', '/NEW']) {
        const res = parseQuickAccessCommand(q);
        expect(res?.kind).toBe('open-quick-create');
        expect(res?.domain).toBe('');
      }
    });

    it('matches /new domain as open-quick-create with normalized domain', () => {
      const res = parseQuickAccessCommand('/new https://www.netflix.com/signup');
      expect(res).toMatchObject({
        kind: 'open-quick-create',
        domain: 'netflix.com',
        username: '',
      });
    });

    it('matches /new domain user as instant-create', () => {
      const res = parseQuickAccessCommand('/new https://www.github.com/signup me@example.com');
      expect(res).toMatchObject({
        kind: 'instant-create',
        domain: 'github.com',
        url: 'https://www.github.com/signup',
        username: 'me@example.com',
        path: 'websites/github.com/me@example.com',
      });
    });
  });
});
