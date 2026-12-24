import { createCipheriv, randomBytes } from 'crypto';
import { describe, expect, it } from 'vitest';
import { decryptChaCha20Poly1305 } from './chacha20Poly1305';

function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex.replace(/\s+/g, ''), 'hex'));
}

describe('chacha20Poly1305 (RFC 8439)', () => {
  it('decrypts the official RFC 8439 Section 2.8.2 test vector', () => {
    const key = hexToBytes(
      '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'
    );
    const nonce = hexToBytes('070000004041424344454647');
    const aad = hexToBytes('50515253c0c1c2c3c4c5c6c7');
    const ciphertext = hexToBytes(
      'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
        '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
        '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
        '3ff4def08e4b7a9de576d26586cec64b6116'
    );
    const tag = hexToBytes('1ae10b594f09e26a7e902ecbd0600691');
    const expectedPlaintext =
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    const decrypted = decryptChaCha20Poly1305(key, nonce, ciphertext, tag, aad);
    expect(decrypted.toString('utf8')).toBe(expectedPlaintext);
  });

  it('matches OpenSSL chacha20-poly1305 for 0-byte, small, and 64 KiB payloads', () => {
    for (const size of [0, 1, 15, 16, 17, 63, 64, 65, 65_536]) {
      const key = randomBytes(32);
      const nonce = randomBytes(12);
      const plain = size === 0 ? Buffer.alloc(0) : randomBytes(size);

      const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
      const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
      const tag = cipher.getAuthTag();

      const decrypted = decryptChaCha20Poly1305(key, nonce, ct, tag);
      expect(decrypted.equals(plain)).toBe(true);
    }
  });

  it('rejects tampered auth tag, tampered ciphertext, or tampered AAD', () => {
    const key = randomBytes(32);
    const nonce = randomBytes(12);
    const aad = Buffer.from('header-aad', 'utf8');
    const plain = Buffer.from('secret-data', 'utf8');

    const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
    const tag = cipher.getAuthTag();

    const badTag = Buffer.from(tag);
    badTag[0] ^= 0x01;
    expect(() => decryptChaCha20Poly1305(key, nonce, ct, badTag, aad)).toThrow(/mismatch/i);

    const badCt = Buffer.from(ct);
    badCt[0] ^= 0x01;
    expect(() => decryptChaCha20Poly1305(key, nonce, badCt, tag, aad)).toThrow(/mismatch/i);

    expect(() =>
      decryptChaCha20Poly1305(key, nonce, ct, tag, Buffer.from('wrong-aad', 'utf8'))
    ).toThrow(/mismatch/i);
  });
});
