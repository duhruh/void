import { timingSafeEqual } from 'crypto';

const POLY1305_PRIME = (1n << 130n) - 5n;
const POLY1305_R_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
const CHACHA20_CONSTANT_0 = 0x61707865;
const CHACHA20_CONSTANT_1 = 0x3320646e;
const CHACHA20_CONSTANT_2 = 0x79622d32;
const CHACHA20_CONSTANT_3 = 0x6b206574;

function rotl32(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>>
    0
  );
}

function writeU32LE(buf: Uint8Array, offset: number, val: number): void {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 16) & 0xff;
  buf[offset + 3] = (val >>> 24) & 0xff;
}

function quarterRound(s: Uint32Array, a: number, b: number, c: number, d: number): void {
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl32(s[b] ^ s[c], 7);
}

function chacha20Block(
  key: Uint8Array,
  counter: number,
  nonce: Uint8Array,
  out: Uint8Array,
  state: Uint32Array,
  working: Uint32Array
): void {
  state[0] = CHACHA20_CONSTANT_0;
  state[1] = CHACHA20_CONSTANT_1;
  state[2] = CHACHA20_CONSTANT_2;
  state[3] = CHACHA20_CONSTANT_3;
  for (let i = 0; i < 8; i += 1) {
    state[4 + i] = readU32LE(key, i * 4);
  }
  state[12] = counter >>> 0;
  state[13] = readU32LE(nonce, 0);
  state[14] = readU32LE(nonce, 4);
  state[15] = readU32LE(nonce, 8);

  working.set(state);
  for (let i = 0; i < 10; i += 1) {
    // Column rounds
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    // Diagonal rounds
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }

  for (let i = 0; i < 16; i += 1) {
    writeU32LE(out, i * 4, (working[i] + state[i]) >>> 0);
  }
}

function bytesToBigIntLE(bytes: Uint8Array, offset: number, length: number): bigint {
  let result = 0n;
  for (let i = length - 1; i >= 0; i -= 1) {
    result = (result << 8n) | BigInt(bytes[offset + i]);
  }
  return result;
}

function bigIntToBytesLE(value: bigint, out: Buffer, length: number): void {
  let v = value;
  for (let i = 0; i < length; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function poly1305UpdateBlock(
  acc: bigint,
  r: bigint,
  bytes: Uint8Array,
  offset: number,
  length: number
): bigint {
  const n = bytesToBigIntLE(bytes, offset, length) | (1n << BigInt(length * 8));
  return ((acc + n) * r) % POLY1305_PRIME;
}

function computePoly1305Tag(
  oneTimeKey: Uint8Array,
  aad: Uint8Array,
  ciphertext: Uint8Array
): Buffer {
  const r = bytesToBigIntLE(oneTimeKey, 0, 16) & POLY1305_R_CLAMP;
  const s = bytesToBigIntLE(oneTimeKey, 16, 16);

  let acc = 0n;
  const block = new Uint8Array(16);

  const feedPadded = (data: Uint8Array): void => {
    let offset = 0;
    while (offset + 16 <= data.byteLength) {
      acc = poly1305UpdateBlock(acc, r, data, offset, 16);
      offset += 16;
    }
    const rem = data.byteLength - offset;
    if (rem > 0) {
      block.fill(0);
      block.set(data.subarray(offset, offset + rem), 0);
      acc = poly1305UpdateBlock(acc, r, block, 0, 16);
    }
  };

  feedPadded(aad);
  feedPadded(ciphertext);

  // Length trailer: le64(aad.length) || le64(ciphertext.length)
  block.fill(0);
  let aadLen = BigInt(aad.byteLength);
  let ctLen = BigInt(ciphertext.byteLength);
  for (let i = 0; i < 8; i += 1) {
    block[i] = Number(aadLen & 0xffn);
    aadLen >>= 8n;
    block[8 + i] = Number(ctLen & 0xffn);
    ctLen >>= 8n;
  }
  acc = poly1305UpdateBlock(acc, r, block, 0, 16);
  block.fill(0);

  const tag = Buffer.alloc(16);
  bigIntToBytesLE((acc + s) & ((1n << 128n) - 1n), tag, 16);
  return tag;
}

/**
 * Pure-TypeScript RFC 8439 AEAD ChaCha20-Poly1305 decryption.
 * Required inside Electron because BoringSSL builds omit `chacha20-poly1305`
 * from Node's `crypto.createDecipheriv()`.
 */
export function decryptChaCha20Poly1305(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  authTag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0)
): Buffer {
  if (key.byteLength !== 32) {
    throw new Error('ChaCha20-Poly1305 key must be 32 bytes.');
  }
  if (nonce.byteLength !== 12) {
    throw new Error('ChaCha20-Poly1305 nonce must be 12 bytes.');
  }
  if (authTag.byteLength !== 16) {
    throw new Error('ChaCha20-Poly1305 auth tag must be 16 bytes.');
  }

  const state = new Uint32Array(16);
  const working = new Uint32Array(16);
  const keystream = new Uint8Array(64);
  const polyKey = new Uint8Array(32);
  let computedTag: Buffer | null = null;

  try {
    // 1. Derive Poly1305 one-time key from block counter 0.
    chacha20Block(key, 0, nonce, keystream, state, working);
    polyKey.set(keystream.subarray(0, 32));

    // 2. Authenticate BEFORE decrypting (encrypt-then-MAC).
    computedTag = computePoly1305Tag(polyKey, aad, ciphertext);
    if (!timingSafeEqual(computedTag, authTag)) {
      throw new Error('ChaCha20-Poly1305 authentication tag mismatch.');
    }

    // 3. Decrypt ciphertext by XORing with ChaCha20 keystream starting at counter 1.
    const plaintext = Buffer.allocUnsafe(ciphertext.byteLength);
    let offset = 0;
    let counter = 1;
    while (offset < ciphertext.byteLength) {
      chacha20Block(key, counter, nonce, keystream, state, working);
      const blockLen = Math.min(64, ciphertext.byteLength - offset);
      for (let i = 0; i < blockLen; i += 1) {
        plaintext[offset + i] = ciphertext[offset + i] ^ keystream[i];
      }
      offset += blockLen;
      counter = (counter + 1) >>> 0;
    }

    return plaintext;
  } finally {
    state.fill(0);
    working.fill(0);
    keystream.fill(0);
    polyKey.fill(0);
    computedTag?.fill(0);
  }
}
