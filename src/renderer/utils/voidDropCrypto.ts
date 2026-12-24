import type { VoidDropRecord } from '../../main/config';
import { detectFileMimeType } from './mimeType';
import {
  VOID_DROP_ENVELOPE_VERSION,
  type VoidDropEnvelopeV3Header,
  type VoidDropRecipientEncryptionLayer,
  type VoidDropRecipientEncryptionMode,
  type VoidDropSenderSignatureLayer,
  type VoidDropSignatureAlgorithm,
} from '../../main/voidDropEnvelope';
import type { VoidDropEncryptRecipientRequest, VoidDropEncryptRecipientResult } from '../../main/voidDropStore';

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

export interface PrepareRecipientEncryptionOptions {
  isFile: boolean;
  text?: string;
  fileBytes?: Uint8Array;
  mode: VoidDropRecipientEncryptionMode;
  recipient?: string;
  encryptForRecipientApi?: (
    request: VoidDropEncryptRecipientRequest
  ) => Promise<VoidDropEncryptRecipientResult>;
}

export interface PreparedRecipientEncryptionResult {
  recipientEncryptionMode: VoidDropRecipientEncryptionMode;
  recipientAddress?: string;
  preparedEncryptedPayload?: string;
  preparedGpgPayload?: string;
  isPostQuantum: boolean;
  extension?: '.age' | '.gpg';
}

const VALID_AGE_BODY_RE = /^[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{4,}$/;

/**
 * Lightweight client-side classifier for displaying PQ/standard age badges before IPC encryption.
 * Authoritative validation still runs in the main process via `parseAgeRecipient`.
 */
export function inspectAgeRecipientInput(input: string): {
  valid: boolean;
  isPostQuantum: boolean;
  mode: 'age' | 'age-pq' | null;
} {
  const trimmed = (input || '').trim();
  if (!trimmed || /\s/.test(trimmed)) {
    return { valid: false, isPostQuantum: false, mode: null };
  }
  const singleCase = trimmed === trimmed.toLowerCase() || trimmed === trimmed.toUpperCase();
  if (!singleCase) {
    return { valid: false, isPostQuantum: false, mode: null };
  }
  const normalized = trimmed.toLowerCase();
  if (normalized.startsWith('age1tagpq1') && VALID_AGE_BODY_RE.test(normalized.slice('age1tagpq1'.length))) {
    return { valid: true, isPostQuantum: true, mode: 'age-pq' };
  }
  if (normalized.startsWith('age1pq1') && VALID_AGE_BODY_RE.test(normalized.slice('age1pq1'.length))) {
    return { valid: true, isPostQuantum: true, mode: 'age-pq' };
  }
  if (normalized.startsWith('age1') && VALID_AGE_BODY_RE.test(normalized.slice('age1'.length))) {
    return { valid: true, isPostQuantum: false, mode: 'age' };
  }
  return { valid: false, isPostQuantum: false, mode: null };
}

/**
 * Prepare optional recipient-layer encryption strictly through the main-process IPC bridge
 * (`window.voidDrop.encryptForRecipient`). Zero GPG dependency for `none`, `age`, or `age-pq`,
 * and zero direct `window.gpg` calls for any mode.
 */
export async function prepareRecipientEncryption(
  options: PrepareRecipientEncryptionOptions
): Promise<PreparedRecipientEncryptionResult> {
  const { isFile, text, fileBytes, mode, recipient, encryptForRecipientApi } = options;
  if (mode === 'none') {
    return {
      recipientEncryptionMode: 'none',
      isPostQuantum: false,
    };
  }

  const trimmedRecipient = (recipient || '').trim();
  if (!trimmedRecipient) {
    throw new Error(
      mode === 'openpgp'
        ? 'Please select a recipient OpenPGP public key.'
        : 'Please enter a recipient age public key (age1... or age1pq1...).'
    );
  }

  if (!encryptForRecipientApi) {
    throw new Error('Recipient encryption bridge is not available.');
  }

  let payloadBase64 = '';
  if (isFile) {
    if (fileBytes) {
      payloadBase64 = bytesToBase64(fileBytes);
    } else if (text) {
      payloadBase64 = text;
    } else {
      throw new Error('File payload is missing for recipient encryption.');
    }
  } else {
    payloadBase64 = utf8ToBase64(text || '');
  }

  const result = await encryptForRecipientApi({
    payloadBase64,
    mode,
    recipient: trimmedRecipient,
  });

  if (result.mode === 'openpgp') {
    const armored = result.armoredText ?? new TextDecoder().decode(base64ToBytes(result.ciphertextBase64));
    return {
      recipientEncryptionMode: 'openpgp',
      recipientAddress: trimmedRecipient,
      preparedEncryptedPayload: result.ciphertextBase64,
      preparedGpgPayload: armored,
      isPostQuantum: false,
      extension: '.gpg',
    };
  }

  return {
    recipientEncryptionMode: result.isPostQuantum ? 'age-pq' : 'age',
    recipientAddress: trimmedRecipient,
    preparedEncryptedPayload: result.ciphertextBase64,
    isPostQuantum: Boolean(result.isPostQuantum),
    extension: '.age',
  };
}

export interface BuildEnvelopeV3HeaderInput {
  drop: VoidDropRecord;
  totalEncryptedBytes: number;
  sha256: string;
  plaintextSha256?: string;
  mimeType?: string;
}

/**
 * Construct a canonical Void Drop Envelope v3 header separating integrity,
 * recipient encryption, and sender authenticity layers while preserving
 * backward-compatible flags for legacy readers.
 */
export function buildEnvelopeV3Header(input: BuildEnvelopeV3HeaderInput): VoidDropEnvelopeV3Header {
  const { drop, totalEncryptedBytes, sha256, plaintextSha256 } = input;

  const recipientMode: VoidDropRecipientEncryptionMode =
    drop.recipientEncryptionMode ?? (drop.gpgEncrypt ? 'openpgp' : 'none');

  const isAgePq =
    recipientMode === 'age-pq' ||
    (recipientMode === 'age' &&
      typeof drop.recipientAddress === 'string' &&
      /^age1(tag)?pq1/i.test(drop.recipientAddress.trim()));

  const normalizedMode: VoidDropRecipientEncryptionMode = isAgePq ? 'age-pq' : recipientMode;

  const recipientEncryption: VoidDropRecipientEncryptionLayer = {
    mode: normalizedMode,
    ...(normalizedMode !== 'none' && (drop.recipientAddress || drop.recipientKeyId)
      ? { recipient: drop.recipientAddress || drop.recipientKeyId }
      : {}),
    ...(normalizedMode === 'age' || normalizedMode === 'age-pq'
      ? { isPostQuantum: normalizedMode === 'age-pq', extension: '.age' }
      : normalizedMode === 'openpgp'
        ? { isPostQuantum: false, extension: '.gpg' }
        : { isPostQuantum: false }),
  };

  let senderSignature: VoidDropSenderSignatureLayer;
  if (drop.senderSignature) {
    senderSignature = { ...drop.senderSignature };
  } else if (drop.signatureAlgorithm && drop.signatureAlgorithm !== 'none' && drop.signature) {
    senderSignature = {
      algorithm: drop.signatureAlgorithm,
      signature: drop.signature,
    };
  } else if (drop.gpgSign && drop.signature) {
    senderSignature = {
      algorithm: 'openpgp',
      signature: drop.signature,
    };
  } else {
    senderSignature = { algorithm: 'none' };
  }

  const isOpenPgpEncrypted = normalizedMode === 'openpgp' || Boolean(drop.gpgEncrypt);
  const isOpenPgpSigned =
    senderSignature.algorithm === 'openpgp' || (Boolean(drop.gpgSign) && Boolean(drop.signature));

  const legacySig = senderSignature.signature || drop.signature || '';

  const resolvedMimeType =
    drop.isFile && normalizedMode === 'none'
      ? input.mimeType || drop.mimeType || 'application/octet-stream'
      : undefined;

  return {
    type: 'header',
    envelopeVersion: VOID_DROP_ENVELOPE_VERSION,
    name: drop.name,
    size: drop.size,
    isFile: drop.isFile,
    ...(resolvedMimeType ? { mimeType: resolvedMimeType } : {}),
    totalEncryptedBytes,
    sha256,
    isAesEncrypted: true,
    memorySafety: {
      ramOnlySender: true,
      zeroizedAfterSend: true,
    },
    integrity: {
      algorithm: 'sha256',
      ciphertextDigest: sha256,
      ...(normalizedMode === 'none' && plaintextSha256 ? { plaintextDigest: plaintextSha256 } : {}),
      aead: 'aes-256-gcm',
      ephemeralKex: 'url-fragment-aes256',
    },
    recipientEncryption,
    senderSignature,
    isGpgEncrypted: isOpenPgpEncrypted,
    isGpgSigned: isOpenPgpSigned,
    ...(legacySig ? { signature: legacySig } : {}),
  };
}

export interface ParsedEnvelopeHeader {
  envelopeVersion: 2 | 3;
  isLegacyV2: boolean;
  header: VoidDropEnvelopeV3Header;
}

/**
 * Parse an incoming wire header supporting Envelope v3 and a minimal single-release
 * fallback for legacy v2 headers (flagged with `isLegacyV2: true`).
 */
export function parseEnvelopeHeader(raw: unknown): ParsedEnvelopeHeader {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid Void Drop envelope header.');
  }
  const obj = raw as Record<string, unknown>;
  if (obj.type !== 'header') {
    throw new Error('Invalid Void Drop envelope header type.');
  }
  if (typeof obj.name !== 'string' || typeof obj.isFile !== 'boolean') {
    throw new Error('Void Drop envelope header is missing required name or isFile fields.');
  }

  const size = typeof obj.size === 'number' && Number.isFinite(obj.size) ? obj.size : 0;
  const totalEncryptedBytes =
    typeof obj.totalEncryptedBytes === 'number' && Number.isFinite(obj.totalEncryptedBytes)
      ? obj.totalEncryptedBytes
      : 0;
  const sha256 = typeof obj.sha256 === 'string' ? obj.sha256 : '';

  if (obj.envelopeVersion === 3) {
    const rawIntegrity = (obj.integrity && typeof obj.integrity === 'object'
      ? obj.integrity
      : {}) as Record<string, unknown>;
    const rawRecipient = (obj.recipientEncryption && typeof obj.recipientEncryption === 'object'
      ? obj.recipientEncryption
      : {}) as Record<string, unknown>;
    const rawSig = (obj.senderSignature && typeof obj.senderSignature === 'object'
      ? obj.senderSignature
      : {}) as Record<string, unknown>;

    const mode: VoidDropRecipientEncryptionMode =
      rawRecipient.mode === 'age' ||
      rawRecipient.mode === 'age-pq' ||
      rawRecipient.mode === 'openpgp' ||
      rawRecipient.mode === 'none'
        ? rawRecipient.mode
        : obj.isGpgEncrypted
          ? 'openpgp'
          : 'none';

    const sigAlgo: VoidDropSignatureAlgorithm =
      rawSig.algorithm === 'ed25519-ssh' ||
      rawSig.algorithm === 'ml-dsa' ||
      rawSig.algorithm === 'openpgp' ||
      rawSig.algorithm === 'none'
        ? rawSig.algorithm
        : obj.isGpgSigned
          ? 'openpgp'
          : 'none';

    const header: VoidDropEnvelopeV3Header = {
      type: 'header',
      envelopeVersion: 3,
      name: obj.name,
      size,
      isFile: obj.isFile,
      ...(typeof obj.mimeType === 'string' && obj.mimeType ? { mimeType: obj.mimeType } : {}),
      totalEncryptedBytes,
      sha256,
      isAesEncrypted: true,
      memorySafety: {
        ramOnlySender: true,
        zeroizedAfterSend: true,
      },
      integrity: {
        algorithm: rawIntegrity.algorithm === 'blake3' ? 'blake3' : 'sha256',
        ciphertextDigest:
          typeof rawIntegrity.ciphertextDigest === 'string' ? rawIntegrity.ciphertextDigest : sha256,
        ...(typeof rawIntegrity.plaintextDigest === 'string'
          ? { plaintextDigest: rawIntegrity.plaintextDigest }
          : {}),
        aead: 'aes-256-gcm',
        ...(rawIntegrity.ephemeralKex === 'url-fragment-aes256' ||
        rawIntegrity.ephemeralKex === 'ml-kem-768-x25519'
          ? { ephemeralKex: rawIntegrity.ephemeralKex }
          : { ephemeralKex: 'url-fragment-aes256' }),
      },
      recipientEncryption: {
        mode,
        ...(typeof rawRecipient.recipient === 'string' ? { recipient: rawRecipient.recipient } : {}),
        ...(typeof rawRecipient.isPostQuantum === 'boolean'
          ? { isPostQuantum: rawRecipient.isPostQuantum }
          : { isPostQuantum: mode === 'age-pq' }),
        ...(typeof rawRecipient.extension === 'string'
          ? { extension: rawRecipient.extension }
          : mode === 'age' || mode === 'age-pq'
            ? { extension: '.age' }
            : mode === 'openpgp'
              ? { extension: '.gpg' }
              : {}),
      },
      senderSignature: {
        algorithm: sigAlgo,
        ...(typeof rawSig.signature === 'string'
          ? { signature: rawSig.signature }
          : typeof obj.signature === 'string' && obj.signature
            ? { signature: obj.signature }
            : {}),
        ...(typeof rawSig.sshsigArmor === 'string' ? { sshsigArmor: rawSig.sshsigArmor } : {}),
        ...(typeof rawSig.publicKeyBase64 === 'string' ? { publicKeyBase64: rawSig.publicKeyBase64 } : {}),
        ...(typeof rawSig.publicKeyOpenSsh === 'string' ? { publicKeyOpenSsh: rawSig.publicKeyOpenSsh } : {}),
        ...(typeof rawSig.keyFingerprint === 'string' ? { keyFingerprint: rawSig.keyFingerprint } : {}),
        ...(typeof rawSig.keyLabel === 'string' ? { keyLabel: rawSig.keyLabel } : {}),
        ...(typeof rawSig.hardwareBacked === 'boolean' ? { hardwareBacked: rawSig.hardwareBacked } : {}),
        ...(typeof rawSig.signedAt === 'number' ? { signedAt: rawSig.signedAt } : {}),
      },
      isGpgEncrypted: Boolean(obj.isGpgEncrypted || mode === 'openpgp'),
      isGpgSigned: Boolean(obj.isGpgSigned || sigAlgo === 'openpgp'),
      ...(typeof obj.signature === 'string' && obj.signature ? { signature: obj.signature } : {}),
    };

    return {
      envelopeVersion: 3,
      isLegacyV2: false,
      header,
    };
  }

  // Minimal single-release v2 fallback
  const isGpgEncrypted = Boolean(obj.isGpgEncrypted);
  const isGpgSigned = Boolean(obj.isGpgSigned);
  const legacySignature = typeof obj.signature === 'string' ? obj.signature : '';

  return {
    envelopeVersion: 2,
    isLegacyV2: true,
    header: {
      type: 'header',
      envelopeVersion: 3,
      name: obj.name,
      size,
      isFile: obj.isFile,
      ...(typeof obj.mimeType === 'string' && obj.mimeType ? { mimeType: obj.mimeType } : {}),
      totalEncryptedBytes,
      sha256,
      isAesEncrypted: true,
      memorySafety: {
        ramOnlySender: true,
        zeroizedAfterSend: true,
      },
      integrity: {
        algorithm: 'sha256',
        ciphertextDigest: sha256,
        aead: 'aes-256-gcm',
        ephemeralKex: 'url-fragment-aes256',
      },
      recipientEncryption: {
        mode: isGpgEncrypted ? 'openpgp' : 'none',
        isPostQuantum: false,
        ...(isGpgEncrypted ? { extension: '.gpg' } : {}),
      },
      senderSignature: isGpgSigned
        ? {
            algorithm: 'openpgp',
            ...(legacySignature ? { signature: legacySignature } : {}),
          }
        : { algorithm: 'none' },
      isGpgEncrypted,
      isGpgSigned,
      ...(legacySignature ? { signature: legacySignature } : {}),
    },
  };
}

/**
 * Decode a `preparedEncryptedPayload` which may be either armored UTF-8 text (e.g. OpenPGP)
 * or base64-encoded ciphertext bytes (e.g. binary `.age` or `.gpg` output).
 */
function decodePreparedEncryptedPayload(payload: string): Uint8Array {
  const trimmed = payload.trimStart();
  if (trimmed.startsWith('-----BEGIN ')) {
    return new TextEncoder().encode(payload);
  }
  return base64ToBytes(payload);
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
): Promise<{ encryptedBytes: Uint8Array; sha256: string; plaintextSha256?: string; detectedMimeType?: string }> {
  if (!drop.aesKeyHex) {
    throw new Error('Missing AES key for Void Drop.');
  }

  const recipientMode = drop.recipientEncryptionMode ?? (drop.gpgEncrypt ? 'openpgp' : 'none');
  const isRecipientEncrypted = recipientMode !== 'none' || Boolean(drop.gpgEncrypt);

  let wireBytes: Uint8Array;
  let detectedMimeType: string | undefined;
  if (drop.preparedEncryptedPayload) {
    wireBytes = decodePreparedEncryptedPayload(drop.preparedEncryptedPayload);
  } else if (drop.gpgEncrypt || recipientMode === 'openpgp') {
    if (!drop.preparedGpgPayload) {
      throw new Error('Prepared encrypted payload is missing. Please regenerate this drop.');
    }
    wireBytes = new TextEncoder().encode(drop.preparedGpgPayload);
  } else if (isRecipientEncrypted) {
    throw new Error('Prepared recipient-encrypted payload is missing. Please regenerate this drop.');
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
    detectedMimeType = detectFileMimeType({
      bytes: wireBytes,
      filename: drop.name,
      declaredType: drop.mimeType,
    });
  } else {
    wireBytes = new TextEncoder().encode(drop.text || '');
  }

  const plaintextSha256 = isRecipientEncrypted ? undefined : await sha256Hex(wireBytes);
  const encryptedBytes = await encryptAesGcm(wireBytes, drop.aesKeyHex);
  const sha256 = await sha256Hex(encryptedBytes);
  return { encryptedBytes, sha256, plaintextSha256, detectedMimeType };
}
