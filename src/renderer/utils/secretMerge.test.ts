import { describe, it, expect } from 'vitest';
import {
  analyzeSecretMerge,
  buildMergedSecret,
  extractSecretParts,
  formatTotpUriLabel,
  isBinarySecretData,
  isOtpAuthUri,
  rankMergeCandidates,
  shouldSuggestSwap,
} from './secretMerge';

const OTP_URI_1 = 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
const OTP_URI_2 = 'otpauth://totp/GitHub:alice?secret=DIFFERENTSECRET&issuer=GitHub';
const STEAM_URI = 'steam://ABCDEFGHIJKLMNOP';

describe('secretMerge utilities (v3.3.10)', () => {
  it('detects otpauth:// and steam:// URIs', () => {
    expect(isOtpAuthUri(OTP_URI_1)).toBe(true);
    expect(isOtpAuthUri('otpauth://hotp/Service:user?secret=ABC&counter=1')).toBe(true);
    expect(isOtpAuthUri(STEAM_URI)).toBe(true);
    expect(isOtpAuthUri('https://example.com')).toBe(false);
    expect(isOtpAuthUri('my-regular-password')).toBe(false);
  });

  it('formats short issuer/account labels from OTP URIs', () => {
    expect(formatTotpUriLabel(OTP_URI_1)).toBe('GitHub:alice');
    expect(formatTotpUriLabel('otpauth://totp/alice?secret=ABC&issuer=Acme')).toBe('Acme (alice)');
  });

  it('merges a TotpMigrationDialog entry (empty password + totpUri) into an account secret', () => {
    const dest = {
      password: 'account-password-123',
      metadata: { username: 'alice', url: 'https://github.com' },
      rawBody: '',
    };
    const source = {
      password: '',
      metadata: { username: 'alice' },
      rawBody: '',
      totpUri: OTP_URI_1,
    };

    const analysis = analyzeSecretMerge(dest, source);
    expect(analysis.hasPasswordConflict).toBe(false);
    expect(analysis.hasTotpConflict).toBe(false);
    expect(analysis.addedTotpFromSource).toBe(true);
    expect(analysis.metadataConflicts).toEqual([]);
    expect(analysis.suggestSwap).toBe(false);
    expect(analysis.autoResolvedSummary.some((s) => s.includes('2FA / TOTP'))).toBe(true);

    const merged = buildMergedSecret(dest, source, {
      passwordChoice: analysis.defaultPasswordChoice,
      totpChoice: analysis.defaultTotpChoice,
      metadataChoices: {},
      notesMode: analysis.defaultNotesMode,
    });
    expect(merged).toEqual({
      password: 'account-password-123',
      metadata: {
        username: 'alice',
        url: 'https://github.com',
      },
      rawBody: '',
      totpUri: OTP_URI_1,
    });
  });

  it('promotes line-1 otpauth:// URI to canonical totpUri without password conflict', () => {
    const dest = {
      password: 'account-password-123',
      metadata: { username: 'alice' },
      rawBody: '',
    };
    const source = {
      password: OTP_URI_1,
      metadata: {},
      rawBody: '',
    };

    const analysis = analyzeSecretMerge(dest, source);
    expect(analysis.hasPasswordConflict).toBe(false);
    expect(analysis.addedTotpFromSource).toBe(true);
    expect(analysis.autoResolvedSummary.some((s) => s.includes('promoted source OTP URI'))).toBe(true);

    const merged = buildMergedSecret(dest, source, {
      passwordChoice: analysis.defaultPasswordChoice,
      totpChoice: analysis.defaultTotpChoice,
      metadataChoices: {},
      notesMode: analysis.defaultNotesMode,
    });
    expect(merged).toEqual({
      password: 'account-password-123',
      metadata: { username: 'alice' },
      rawBody: '',
      totpUri: OTP_URI_1,
    });
  });

  it('lifts standalone OTP URI from rawBody and recovers legacy corrupted otpauth metadata', () => {
    const fromBody = extractSecretParts({
      password: '',
      metadata: {},
      rawBody: `${OTP_URI_1}\nBackup note`,
    });
    expect(fromBody.totpUri).toBe(OTP_URI_1);
    expect(fromBody.remainingNotes).toBe('Backup note');

    const fromLegacy = extractSecretParts({
      password: '',
      metadata: { otpauth: '//totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub' },
      rawBody: '',
    });
    expect(fromLegacy.totpUri).toBe(OTP_URI_1);
    expect(fromLegacy.metadata.otpauth).toBeUndefined();
  });

  it('detects TOTP conflict when both entries have different totpUris', () => {
    const dest = {
      password: 'pw',
      metadata: {},
      rawBody: '',
      totpUri: OTP_URI_1,
    };
    const source = {
      password: 'pw',
      metadata: {},
      rawBody: '',
      totpUri: OTP_URI_2,
    };

    const analysis = analyzeSecretMerge(dest, source);
    expect(analysis.hasTotpConflict).toBe(true);
    expect(analysis.destTotpUri).toBe(OTP_URI_1);
    expect(analysis.sourceTotpUri).toBe(OTP_URI_2);

    const merged = buildMergedSecret(dest, source, {
      passwordChoice: 'destination',
      totpChoice: 'source',
      metadataChoices: {},
      notesMode: 'combine',
    });
    expect(merged.totpUri).toBe(OTP_URI_2);
  });

  it('deduplicates identical totpUris without conflict', () => {
    const dest = { password: 'pw', metadata: {}, rawBody: '', totpUri: OTP_URI_1 };
    const source = { password: '', metadata: {}, rawBody: '', totpUri: OTP_URI_1 };

    const analysis = analyzeSecretMerge(dest, source);
    expect(analysis.hasTotpConflict).toBe(false);
    expect(analysis.addedTotpFromSource).toBe(false);
  });

  it('suggests swapping when destination is OTP-only and source has a real password', () => {
    const otpOnly = { password: '', metadata: {}, rawBody: '', totpUri: OTP_URI_1 };
    const account = { password: 'real-password', metadata: { username: 'alice' }, rawBody: '' };

    expect(shouldSuggestSwap(otpOnly, account)).toBe(true);
    expect(shouldSuggestSwap(account, otpOnly)).toBe(false);
    expect(shouldSuggestSwap(otpOnly, { password: '', metadata: {}, rawBody: '' })).toBe(false);
  });

  it('ranks matching account secrets above unrelated entries', () => {
    const all = [
      'totp/github/alice',
      'personal/banking/chase',
      'work/aws/root',
      'websites/github.com/alice',
      'websites/gitlab.com/bob',
    ];
    const ranked = rankMergeCandidates('totp/github/alice', all);
    expect(ranked[0]).toBe('websites/github.com/alice');
    expect(ranked).not.toContain('totp/github/alice');
  });

  it('detects password, case-insensitive metadata, and notes conflicts cleanly', () => {
    const dest = {
      password: 'password-A',
      metadata: { Username: 'alice', url: 'https://github.com', emptyField: '' },
      rawBody: 'Note A',
    };
    const source = {
      password: 'password-B',
      metadata: { username: 'alice-work', url: 'https://github.com', emptyField: 'filled' },
      rawBody: 'Note B',
    };

    const analysis = analyzeSecretMerge(dest, source);
    expect(analysis.hasPasswordConflict).toBe(true);
    expect(analysis.metadataConflicts.map((c) => c.key)).toEqual(['Username']);
    expect(analysis.addedMetadataKeys).toEqual(['emptyField']);
    expect(analysis.hasNotesConflict).toBe(true);

    const merged = buildMergedSecret(dest, source, {
      passwordChoice: 'source',
      totpChoice: 'destination',
      metadataChoices: { Username: 'source' },
      notesMode: 'combine',
    });
    expect(merged.password).toBe('password-B');
    expect(merged.metadata).toEqual({
      Username: 'alice-work',
      url: 'https://github.com',
      emptyField: 'filled',
    });
    expect(merged.rawBody).toBe('Note A\n\nNote B');
  });

  it('identifies binary file secrets without flagging domain names', () => {
    expect(
      isBinarySecretData('docs/report.pdf', { password: 'x', metadata: {}, rawBody: '' })
    ).toBe(true);
    expect(
      isBinarySecretData('misc/blob', { password: '[Void Secure File]', metadata: {}, rawBody: '' })
    ).toBe(true);
    expect(
      isBinarySecretData('websites/github.com', { password: 'secret', metadata: {}, rawBody: '' })
    ).toBe(false);
    expect(
      isBinarySecretData('websites/example.com/alice', { password: 'secret', metadata: {}, rawBody: '' })
    ).toBe(false);
  });
});
