import { describe, it, expect } from 'vitest';
import {
  decodeGoogleAuthMigrationUri,
  encodeGoogleAuthMigrationUris,
} from './googleAuthMigration';
import { base32Decode, parseTotpInput } from './totp';

// Minimal helper to build a raw protobuf MigrationPayload for testing HOTP skipping
function varint(n: number): Buffer {
  const bytes: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v > 0) b |= 0x80;
    bytes.push(b);
  } while (v > 0);
  return Buffer.from(bytes);
}

function bytesField(field: number, data: Buffer): Buffer {
  return Buffer.concat([varint((field << 3) | 2), varint(data.length), data]);
}

function varintField(field: number, val: number): Buffer {
  return Buffer.concat([varint((field << 3) | 0), varint(val)]);
}

describe('Google Authenticator Migration Protobuf Codec', () => {
  it('round-trips multiple TOTP accounts with SHA1/SHA256/SHA512 and 6/8 digits', () => {
    const uris = [
      'otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30',
      'otpauth://totp/AWS:admin?secret=KRUGS4ZANFZSAYJA&issuer=AWS&algorithm=SHA256&digits=8&period=30',
      'otpauth://totp/Proton:alice?secret=MFRGGZDFMZTWQ2LK&issuer=Proton&algorithm=SHA512&digits=6&period=30',
    ];

    const encoded = encodeGoogleAuthMigrationUris(uris, 10);
    expect(encoded.skippedIncompatible).toEqual([]);
    expect(encoded.migrationUris).toHaveLength(1);
    expect(encoded.migrationUris[0].startsWith('otpauth-migration://offline?data=')).toBe(true);

    const decoded = decodeGoogleAuthMigrationUri(encoded.migrationUris[0]);
    expect(decoded.version).toBe(1);
    expect(decoded.batchSize).toBe(1);
    expect(decoded.batchIndex).toBe(0);
    expect(decoded.skippedHotp).toEqual([]);
    expect(decoded.entries).toHaveLength(3);

    expect(decoded.entries[0].config).toMatchObject({
      secret: 'JBSWY3DPEHPK3PXP',
      issuer: 'GitHub',
      account: 'alice@example.com',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    });
    expect(decoded.entries[1].config).toMatchObject({
      secret: 'KRUGS4ZANFZSAYJA',
      issuer: 'AWS',
      account: 'admin',
      algorithm: 'SHA256',
      digits: 8,
      period: 30,
    });
    expect(decoded.entries[2].config).toMatchObject({
      secret: 'MFRGGZDFMZTWQ2LK',
      issuer: 'Proton',
      account: 'alice',
      algorithm: 'SHA512',
      digits: 6,
      period: 30,
    });
  });

  it('chunks large exports into multiple QR batches with matching batchId', () => {
    const uris = Array.from({ length: 5 }, (_, i) => {
      return `otpauth://totp/Svc${i}:user${i}?secret=JBSWY3DPEHPK3PXP&issuer=Svc${i}`;
    });

    const encoded = encodeGoogleAuthMigrationUris(uris, 2);
    expect(encoded.migrationUris).toHaveLength(3);

    const batches = encoded.migrationUris.map((u) => decodeGoogleAuthMigrationUri(u));
    const batchIds = new Set(batches.map((b) => b.batchId));
    expect(batchIds.size).toBe(1);
    expect(batches.map((b) => b.batchIndex)).toEqual([0, 1, 2]);
    expect(batches.every((b) => b.batchSize === 3)).toBe(true);
    expect(batches.flatMap((b) => b.entries)).toHaveLength(5);
  });

  it('skips Steam Guard and non-30s entries on export with clear reasons', () => {
    const uris = [
      'otpauth://totp/Steam:gamer?secret=JBSWY3DPEHPK3PXP&issuer=Steam&encoder=steam',
      'otpauth://totp/Bank:me?secret=JBSWY3DPEHPK3PXP&issuer=Bank&period=60',
      'otpauth://totp/OK:me?secret=JBSWY3DPEHPK3PXP&issuer=OK',
    ];

    const encoded = encodeGoogleAuthMigrationUris(uris);
    expect(encoded.migrationUris).toHaveLength(1);
    expect(encoded.skippedIncompatible).toHaveLength(2);
    expect(encoded.skippedIncompatible[0].reason).toMatch(/Steam Guard/i);
    expect(encoded.skippedIncompatible[1].reason).toMatch(/30-second/i);

    const decoded = decodeGoogleAuthMigrationUri(encoded.migrationUris[0]);
    expect(decoded.entries).toHaveLength(1);
    expect(parseTotpInput(decoded.entries[0].uri).issuer).toBe('OK');
  });

  it('skips legacy HOTP entries during decode and reports them in skippedHotp', () => {
    const totpParam = Buffer.concat([
      bytesField(1, base32Decode('JBSWY3DPEHPK3PXP')),
      bytesField(2, Buffer.from('alice', 'utf8')),
      bytesField(3, Buffer.from('GitHub', 'utf8')),
      varintField(4, 1), // SHA1
      varintField(5, 1), // 6 digits
      varintField(6, 2), // TOTP
    ]);

    const hotpParam = Buffer.concat([
      bytesField(1, base32Decode('KRUGS4ZANFZSAYJA')),
      bytesField(2, Buffer.from('legacy-user', 'utf8')),
      bytesField(3, Buffer.from('OldBank', 'utf8')),
      varintField(4, 1), // SHA1
      varintField(5, 1), // 6 digits
      varintField(6, 1), // HOTP
      varintField(7, 42), // counter
    ]);

    const payload = Buffer.concat([
      bytesField(1, totpParam),
      bytesField(1, hotpParam),
      varintField(2, 1),
      varintField(3, 1),
      varintField(4, 0),
      varintField(5, 999),
    ]);

    const uri = `otpauth-migration://offline?data=${encodeURIComponent(payload.toString('base64'))}`;
    const decoded = decodeGoogleAuthMigrationUri(uri);

    expect(decoded.entries).toHaveLength(1);
    expect(decoded.entries[0].config.issuer).toBe('GitHub');
    expect(decoded.skippedHotp).toEqual([{ name: 'legacy-user', issuer: 'OldBank' }]);
  });

  it('rejects invalid migration URIs', () => {
    expect(() => decodeGoogleAuthMigrationUri('otpauth://totp/x?secret=AAAA')).toThrow(
      /otpauth-migration/i
    );
    expect(() => decodeGoogleAuthMigrationUri('otpauth-migration://offline')).toThrow(/data/i);
  });
});
