import { describe, it, expect } from 'vitest';
import {
  base32Decode,
  base32Encode,
  buildTotpUri,
  extractTotpFromSecret,
  generateTotpCode,
  parseTotpInput,
} from './totp';

describe('TOTP engine (RFC 6238 & Steam Guard)', () => {
  // Official RFC 6238 Appendix B secrets
  const SEED_SHA1 = base32Encode(Buffer.from('12345678901234567890', 'ascii'));
  const SEED_SHA256 = base32Encode(Buffer.from('12345678901234567890123456789012', 'ascii'));
  const SEED_SHA512 = base32Encode(
    Buffer.from('1234567890123456789012345678901234567890123456789012345678901234', 'ascii')
  );

  describe('base32Encode / base32Decode', () => {
    it('round-trips arbitrary bytes cleanly', () => {
      const sample = Buffer.from('Hello, Void TOTP!', 'utf8');
      const encoded = base32Encode(sample);
      expect(base32Decode(encoded)).toEqual(sample);
    });

    it('normalizes lowercase, spaces, hyphens, and padding', () => {
      expect(base32Decode('jbsw-y3dp ehpk 3pxp====').toString('hex')).toBe('48656c6c6f21deadbeef');
    });

    it('throws on empty or invalid Base32', () => {
      expect(() => base32Decode('')).toThrow();
      expect(() => base32Decode('123890')).toThrow(/Invalid Base32/);
    });
  });

  describe('RFC 6238 Appendix B official test vectors (8 digits, 30s)', () => {
    const vectors: Array<[number, string, string, string]> = [
      [59, '94287082', '46119246', '90693936'],
      [1111111109, '07081804', '68084774', '25091201'],
      [1111111111, '14050471', '67062674', '99943326'],
      [1234567890, '89005924', '91819424', '93441116'],
      [2000000000, '69279037', '90698825', '38618901'],
      [20000000000, '65353130', '77737706', '47863826'],
    ];

    for (const [ts, sha1Expected, sha256Expected, sha512Expected] of vectors) {
      it(`matches RFC 6238 at unix timestamp ${ts}`, () => {
        const ms = ts * 1000;
        expect(
          generateTotpCode(
            { secret: SEED_SHA1, algorithm: 'SHA1', digits: 8, period: 30, encoder: 'default' },
            ms
          ).code
        ).toBe(sha1Expected);

        expect(
          generateTotpCode(
            { secret: SEED_SHA256, algorithm: 'SHA256', digits: 8, period: 30, encoder: 'default' },
            ms
          ).code
        ).toBe(sha256Expected);

        expect(
          generateTotpCode(
            { secret: SEED_SHA512, algorithm: 'SHA512', digits: 8, period: 30, encoder: 'default' },
            ms
          ).code
        ).toBe(sha512Expected);
      });
    }
  });

  describe('Steam Guard', () => {
    it('generates valid 5-character Steam Guard codes using the Steam alphabet', () => {
      const uri = 'otpauth://totp/Steam:alice?secret=JBSWY3DPEHPK3PXP&issuer=Steam&encoder=steam';
      const parsed = parseTotpInput(uri);
      expect(parsed.encoder).toBe('steam');
      expect(parsed.digits).toBe(5);
      expect(parsed.period).toBe(30);
      expect(parsed.algorithm).toBe('SHA1');

      const res = generateTotpCode(parsed, 1234567890 * 1000);
      expect(res.code).toMatch(/^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
      expect(res.formattedCode).toBe(res.code);
    });

    it('parses steam:// URI scheme', () => {
      const parsed = parseTotpInput('steam://jbsw y3dp ehpk 3pxp');
      expect(parsed.encoder).toBe('steam');
      expect(parsed.secret).toBe('JBSWY3DPEHPK3PXP');
      expect(parsed.issuer).toBe('Steam');
    });
  });

  describe('parseTotpInput & buildTotpUri', () => {
    it('round-trips otpauth://totp URIs with issuer, account, algorithm, digits, and period', () => {
      const original =
        'otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60';
      const parsed = parseTotpInput(original);
      expect(parsed).toEqual({
        secret: 'JBSWY3DPEHPK3PXP',
        issuer: 'GitHub',
        account: 'alice@example.com',
        algorithm: 'SHA256',
        digits: 8,
        period: 60,
        encoder: 'default',
      });

      const rebuilt = buildTotpUri(parsed);
      expect(parseTotpInput(rebuilt)).toEqual(parsed);
    });

    it('rejects counter-based otpauth://hotp/ URIs with a clear message', () => {
      expect(() =>
        parseTotpInput('otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=5')
      ).toThrow(/HOTP is not supported/i);
    });

    it('rejects otpauth-migration:// URIs in single-secret parser', () => {
      expect(() => parseTotpInput('otpauth-migration://offline?data=AAAA')).toThrow(
        /Google Authenticator Transfer/i
      );
    });

    it('flags MD5 as a weak algorithm', () => {
      const res = generateTotpCode(
        'otpauth://totp/Legacy:user?secret=JBSWY3DPEHPK3PXP&algorithm=MD5',
        1000 * 60
      );
      expect(res.isWeakAlgorithm).toBe(true);
    });

    it('formats 6-digit and 8-digit codes with a space and computes remainingSeconds', () => {
      const res6 = generateTotpCode('JBSWY3DPEHPK3PXP', 35 * 1000);
      expect(res6.formattedCode).toMatch(/^\d{3} \d{3}$/);
      expect(res6.remainingSeconds).toBe(25);
      expect(res6.period).toBe(30);

      const res8 = generateTotpCode(
        'otpauth://totp/Test:a?secret=JBSWY3DPEHPK3PXP&digits=8',
        59 * 1000
      );
      expect(res8.formattedCode).toMatch(/^\d{4} \d{4}$/);
      expect(res8.remainingSeconds).toBe(1);
    });
  });

  describe('extractTotpFromSecret', () => {
    it('extracts from totpUri, rawBody, or legacy mangled metadata while ignoring HOTP', () => {
      expect(
        extractTotpFromSecret({
          totpUri: 'otpauth://totp/Acme:a?secret=JBSWY3DPEHPK3PXP',
        })
      ).toContain('otpauth://totp/');

      expect(
        extractTotpFromSecret({
          rawBody: 'some note\notpauth://totp/Acme:a?secret=JBSWY3DPEHPK3PXP\nend',
        })
      ).toContain('secret=JBSWY3DPEHPK3PXP');

      expect(
        extractTotpFromSecret({
          metadata: { otpauth: '//totp/Acme:a?secret=JBSWY3DPEHPK3PXP' },
        })
      ).toContain('secret=JBSWY3DPEHPK3PXP');

      expect(
        extractTotpFromSecret({
          metadata: { totp: 'jbsw y3dp ehpk 3pxp' },
        })
      ).toContain('secret=JBSWY3DPEHPK3PXP');

      expect(
        extractTotpFromSecret({
          rawBody: 'otpauth://hotp/Acme:a?secret=JBSWY3DPEHPK3PXP&counter=1',
        })
      ).toBeUndefined();
    });
  });
});
