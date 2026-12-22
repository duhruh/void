import type { VoidDropRecord } from '../../main/config';

const BASE64_CHUNK_SIZE = 32768;

/**
 * Convert a Uint8Array to base64 using chunked conversion so large files
 * never overflow the call stack or cause quadratic string concatenation.
 */
export function bytesToBase64(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let i = 0; i < bytes.byteLength; i += BASE64_CHUNK_SIZE) {
    const slice = bytes.subarray(i, Math.min(i + BASE64_CHUNK_SIZE, bytes.byteLength));
    let binary = '';
    for (let j = 0; j < slice.length; j++) {
      binary += String.fromCharCode(slice[j]);
    }
    chunks.push(binary);
  }
  return btoa(chunks.join(''));
}

/**
 * Decode a base64 string into a Uint8Array.
 */
export function base64ToBytes(base64: string): Uint8Array {
  const binaryString = atob(base64);
  const len = binaryString.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encode a UTF-8 string into base64 without deprecated unescape().
 */
export function utf8ToBase64(text: string): string {
  return bytesToBase64(new TextEncoder().encode(text));
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('Invalid hexadecimal AES key.');
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function normalizeBytes(data: ArrayBuffer | Uint8Array): Uint8Array<ArrayBuffer> {
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Generate a 256-bit random AES-GCM key as 64 lowercase hex characters.
 */
export function generateAesKeyHex(): string {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  return bytesToHex(raw);
}

/**
 * Generate a cryptographically random hex identifier.
 * Default 16 bytes -> 32 lowercase hex characters.
 */
export function generateSecureId(byteLength = 16): string {
  const raw = new Uint8Array(byteLength);
  crypto.getRandomValues(raw);
  return bytesToHex(raw);
}

/**
 * Encrypt bytes with AES-256-GCM using a random 12-byte IV prepended to ciphertext.
 */
export async function encryptAesGcm(
  data: ArrayBuffer | Uint8Array,
  aesKeyHex: string
): Promise<Uint8Array> {
  const rawKey = normalizeBytes(hexToBytes(aesKeyHex));
  const plaintext = normalizeBytes(data);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );

  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    cryptoKey,
    plaintext
  );

  const combined = new Uint8Array(iv.byteLength + encrypted.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(encrypted), iv.byteLength);
  return combined;
}

/**
 * Decrypt AES-256-GCM bytes produced by encryptAesGcm (matches docs/drop.html).
 */
export async function decryptAesGcm(
  combined: ArrayBuffer | Uint8Array,
  aesKeyHex: string
): Promise<ArrayBuffer> {
  const rawKey = normalizeBytes(hexToBytes(aesKeyHex));
  const normalized = normalizeBytes(combined);
  if (normalized.byteLength <= 12) {
    throw new Error('Encrypted payload is truncated or invalid.');
  }
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    rawKey,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );

  const iv = normalized.slice(0, 12);
  const ciphertext = normalized.slice(12);
  return crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    cryptoKey,
    ciphertext
  );
}

/**
 * Compute SHA-256 hex digest of a buffer or Uint8Array.
 */
export async function sha256Hex(data: ArrayBuffer | Uint8Array): Promise<string> {
  const normalized = normalizeBytes(data);
  const digest = await crypto.subtle.digest('SHA-256', normalized);
  return bytesToHex(new Uint8Array(digest));
}

export interface PrepareGpgOptions {
  isFile: boolean;
  text?: string;
  fileBytes?: Uint8Array;
  gpgSign: boolean;
  gpgEncrypt: boolean;
  recipientKeyId?: string;
  gpgApi?: Window['gpg'];
}

/**
 * Run GPG signing/encryption ONCE at drop creation time.
 * - For GPG-encrypted drops, encrypts the payload (and optionally signs the encrypted armor detached).
 * - For GPG-signed-only drops (both text notes AND files), generates a detached armored signature
 *   so the original payload remains cleanly copyable/downloadable and verifiable.
 */
export async function prepareGpgArtifacts(
  options: PrepareGpgOptions
): Promise<{ preparedGpgPayload?: string; signature?: string }> {
  const { isFile, text, fileBytes, gpgSign, gpgEncrypt, recipientKeyId, gpgApi } = options;
  if (!gpgSign && !gpgEncrypt) {
    return {};
  }
  if (!gpgApi) {
    throw new Error('GPG integration is not available.');
  }

  let payloadBase64 = '';
  if (isFile) {
    if (fileBytes) {
      payloadBase64 = bytesToBase64(fileBytes);
    } else if (text) {
      payloadBase64 = text;
    } else {
      throw new Error('File payload is missing for GPG processing.');
    }
  } else {
    payloadBase64 = utf8ToBase64(text || '');
  }

  if (gpgEncrypt) {
    if (!recipientKeyId) {
      throw new Error('Please select a recipient GPG public key.');
    }
    const preparedGpgPayload = await gpgApi.encrypt(payloadBase64, recipientKeyId);
    let signature: string | undefined;
    if (gpgSign) {
      signature = await gpgApi.signDetached(utf8ToBase64(preparedGpgPayload));
    }
    return { preparedGpgPayload, signature };
  }

  // gpgSign only (detached armored signature for both text notes and files)
  const signature = await gpgApi.signDetached(payloadBase64);
  return { signature };
}

/**
 * Build the AES-256-GCM encrypted wire payload and SHA-256 integrity hash for transmission.
 * Always wraps the wire payload in AES-GCM using the drop's URL fragment key so
 * `isAesEncrypted` is unconditionally `true`.
 */
export async function buildEncryptedWirePayload(
  drop: VoidDropRecord,
  rawFileBytes?: Uint8Array,
  readFileByToken?: (fileToken: string) => Promise<string>
): Promise<{ encryptedBytes: Uint8Array; sha256: string }> {
  if (!drop.aesKeyHex) {
    throw new Error('Missing AES key for Void Drop.');
  }

  let wireBytes: Uint8Array;
  if (drop.gpgEncrypt) {
    if (!drop.preparedGpgPayload) {
      throw new Error('Prepared GPG-encrypted payload is missing. Please regenerate this drop.');
    }
    wireBytes = new TextEncoder().encode(drop.preparedGpgPayload);
  } else if (drop.isFile) {
    if (rawFileBytes) {
      wireBytes = rawFileBytes;
    } else if (drop.text) {
      wireBytes = base64ToBytes(drop.text);
    } else if (drop.fileToken) {
      if (!readFileByToken) {
        throw new Error('File token reader is unavailable for this file drop.');
      }
      const b64 = await readFileByToken(drop.fileToken);
      wireBytes = base64ToBytes(b64);
    } else {
      throw new Error('File data is missing for this drop.');
    }
  } else {
    wireBytes = new TextEncoder().encode(drop.text || '');
  }

  const encryptedBytes = await encryptAesGcm(wireBytes, drop.aesKeyHex);
  const sha256 = await sha256Hex(encryptedBytes);
  return { encryptedBytes, sha256 };
}
