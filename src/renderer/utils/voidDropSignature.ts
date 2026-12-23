import type { VoidDropSenderSignatureLayer } from '../../main/voidDropEnvelope';

export type VoidDropSignatureStatus =
  | 'verified'
  | 'invalid'
  | 'unsupported'
  | 'legacy-openpgp'
  | 'unsigned';

export interface VoidDropSignatureVerificationResult {
  status: VoidDropSignatureStatus;
  algorithm: VoidDropSenderSignatureLayer['algorithm'];
  fingerprint?: string;
  keyLabel?: string;
  hardwareBacked?: boolean;
  message: string;
}

const ED25519_SSH_KEY_TYPE = 'ssh-ed25519';
const SSHSIG_BEGIN = '-----BEGIN SSH SIGNATURE-----';
const SSHSIG_END = '-----END SSH SIGNATURE-----';

function getSubtle(): SubtleCrypto | null {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.subtle) {
    return null;
  }
  return cryptoObj.subtle;
}

function base64ToBytes(b64: string): Uint8Array {
  const normalized = b64.replace(/\s+/g, '');
  if (!normalized || !/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    throw new Error('Invalid base64 encoding');
  }
  if (typeof globalThis.atob === 'function') {
    const bin = globalThis.atob(normalized);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(normalized, 'base64'));
}

function bytesToBase64NoPad(bytes: Uint8Array): string {
  let b64: string;
  if (typeof globalThis.btoa === 'function') {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    b64 = globalThis.btoa(bin);
  } else {
    b64 = Buffer.from(bytes).toString('base64');
  }
  return b64.replace(/=+$/, '');
}

function encodeUint32BE(value: number): Uint8Array {
  const out = new Uint8Array(4);
  const view = new DataView(out.buffer);
  view.setUint32(0, value >>> 0, false);
  return out;
}

function encodeSshString(bytes: Uint8Array): Uint8Array {
  const len = encodeUint32BE(bytes.byteLength);
  const out = new Uint8Array(4 + bytes.byteLength);
  out.set(len, 0);
  out.set(bytes, 4);
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    total += p.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

function readUint32BE(buf: Uint8Array, offset: number): { value: number; next: number } {
  if (offset + 4 > buf.byteLength) {
    throw new Error('Truncated SSH uint32');
  }
  const view = new DataView(buf.buffer, buf.byteOffset + offset, 4);
  return { value: view.getUint32(0, false), next: offset + 4 };
}

function readSshString(buf: Uint8Array, offset: number): { value: Uint8Array; next: number } {
  const len = readUint32BE(buf, offset);
  const end = len.next + len.value;
  if (end > buf.byteLength) {
    throw new Error('Truncated SSH string');
  }
  return { value: buf.subarray(len.next, end), next: end };
}

function utf8Bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function bytesToUtf8(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

/**
 * Check whether the current runtime's WebCrypto implementation supports Ed25519 verification.
 */
export async function isWebCryptoEd25519Supported(): Promise<boolean> {
  const subtle = getSubtle();
  if (!subtle) {
    return false;
  }
  try {
    // 32 zero bytes is rejected only if Ed25519 is unsupported or key import fails.
    const testKey = new Uint8Array(32);
    testKey[0] = 0x01;
    await subtle.importKey('raw', toArrayBuffer(testKey), { name: 'Ed25519' }, false, ['verify']);
    return true;
  } catch {
    return false;
  }
}

/**
 * Compute the canonical OpenSSH `SHA256:<base64-no-pad>` fingerprint from a raw 32-byte Ed25519 public key (base64).
 */
export async function computeEd25519FingerprintBase64(publicKeyBase64: string): Promise<string> {
  const subtle = getSubtle();
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable.');
  }
  const rawPubKey = base64ToBytes(publicKeyBase64);
  if (rawPubKey.byteLength !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, received ${rawPubKey.byteLength} bytes.`);
  }
  const wireBlob = concatBytes([encodeSshString(utf8Bytes(ED25519_SSH_KEY_TYPE)), encodeSshString(rawPubKey)]);
  const digest = await subtle.digest('SHA-256', toArrayBuffer(wireBlob));
  return `SHA256:${bytesToBase64NoPad(new Uint8Array(digest))}`;
}

function parseRawEd25519FromOpenSsh(openSshLine?: string): Uint8Array | null {
  if (!openSshLine) {
    return null;
  }
  const parts = openSshLine.trim().split(/\s+/);
  if (parts.length < 2 || parts[0] !== ED25519_SSH_KEY_TYPE) {
    return null;
  }
  try {
    const wire = base64ToBytes(parts[1]);
    const keyType = readSshString(wire, 0);
    if (bytesToUtf8(keyType.value) !== ED25519_SSH_KEY_TYPE) {
      return null;
    }
    const rawKey = readSshString(wire, keyType.next);
    return rawKey.value.byteLength === 32 ? rawKey.value : null;
  } catch {
    return null;
  }
}

async function verifySshSigArmored(
  subtle: SubtleCrypto,
  payloadBytes: Uint8Array,
  sshsigArmor: string,
  expectedRawPubKey?: Uint8Array
): Promise<'verified' | 'invalid' | 'unsupported'> {
  const beginIdx = sshsigArmor.indexOf(SSHSIG_BEGIN);
  const endIdx = sshsigArmor.indexOf(SSHSIG_END);
  if (beginIdx === -1 || endIdx === -1 || endIdx <= beginIdx) {
    return 'invalid';
  }
  const body = sshsigArmor.slice(beginIdx + SSHSIG_BEGIN.length, endIdx).replace(/\s+/g, '');
  let data: Uint8Array;
  try {
    data = base64ToBytes(body);
  } catch {
    return 'invalid';
  }
  const magic = utf8Bytes('SSHSIG');
  if (data.byteLength < 10 || !bytesEqual(data.subarray(0, 6), magic)) {
    return 'invalid';
  }

  try {
    let offset = 6;
    const version = readUint32BE(data, offset);
    offset = version.next;
    if (version.value !== 1) {
      return 'invalid';
    }
    const pubKeyField = readSshString(data, offset);
    offset = pubKeyField.next;
    const namespaceField = readSshString(data, offset);
    offset = namespaceField.next;
    // reserved field
    const reservedField = readSshString(data, offset);
    offset = reservedField.next;
    const hashAlgField = readSshString(data, offset);
    offset = hashAlgField.next;
    const sigBlobField = readSshString(data, offset);

    const parsedKeyType = readSshString(pubKeyField.value, 0);
    const keyType = bytesToUtf8(parsedKeyType.value);
    if (keyType !== ED25519_SSH_KEY_TYPE) {
      return 'unsupported';
    }
    const rawKeyField = readSshString(pubKeyField.value, parsedKeyType.next);
    if (rawKeyField.value.byteLength !== 32) {
      return 'invalid';
    }
    if (expectedRawPubKey && !bytesEqual(rawKeyField.value, expectedRawPubKey)) {
      return 'invalid';
    }

    const hashAlg = bytesToUtf8(hashAlgField.value);
    const digestAlg = hashAlg === 'sha512' ? 'SHA-512' : hashAlg === 'sha256' ? 'SHA-256' : null;
    if (!digestAlg) {
      return 'unsupported';
    }

    const sigAlgField = readSshString(sigBlobField.value, 0);
    if (bytesToUtf8(sigAlgField.value) !== ED25519_SSH_KEY_TYPE) {
      return 'unsupported';
    }
    const rawSigField = readSshString(sigBlobField.value, sigAlgField.next);
    if (rawSigField.value.byteLength !== 64) {
      return 'invalid';
    }

    const payloadDigest = new Uint8Array(await subtle.digest(digestAlg, toArrayBuffer(payloadBytes)));
    const signedMessage = concatBytes([
      magic,
      encodeSshString(namespaceField.value),
      encodeSshString(reservedField.value),
      encodeSshString(hashAlgField.value),
      encodeSshString(payloadDigest),
    ]);

    const key = await subtle.importKey(
      'raw',
      toArrayBuffer(rawKeyField.value),
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    const valid = await subtle.verify(
      'Ed25519',
      key,
      toArrayBuffer(rawSigField.value),
      toArrayBuffer(signedMessage)
    );
    return valid ? 'verified' : 'invalid';
  } catch {
    return 'invalid';
  }
}

/**
 * Verify a Void Drop envelope v3 `senderSignature` natively in the browser via WebCrypto.
 */
export async function verifyEnvelopeSignatureWebCrypto(
  payloadBytes: Uint8Array,
  signatureLayer?: VoidDropSenderSignatureLayer | null
): Promise<VoidDropSignatureVerificationResult> {
  if (!signatureLayer || signatureLayer.algorithm === 'none') {
    return {
      status: 'unsigned',
      algorithm: 'none',
      message: 'This drop was sent without a sender signature.',
    };
  }

  if (signatureLayer.algorithm === 'openpgp') {
    return {
      status: 'legacy-openpgp',
      algorithm: 'openpgp',
      fingerprint: signatureLayer.keyFingerprint,
      keyLabel: signatureLayer.keyLabel,
      hardwareBacked: signatureLayer.hardwareBacked,
      message:
        'Legacy OpenPGP signature. Download the .asc block and verify locally with gpg --verify (Ed25519 signatures verify natively in-browser).',
    };
  }

  if (signatureLayer.algorithm === 'ml-dsa') {
    return {
      status: 'unsupported',
      algorithm: 'ml-dsa',
      fingerprint: signatureLayer.keyFingerprint,
      keyLabel: signatureLayer.keyLabel,
      hardwareBacked: signatureLayer.hardwareBacked,
      message: 'ML-DSA (FIPS 204) signature verification is not yet supported in this browser.',
    };
  }

  const subtle = getSubtle();
  const ed25519Supported = await isWebCryptoEd25519Supported();
  if (!subtle || !ed25519Supported) {
    return {
      status: 'unsupported',
      algorithm: 'ed25519-ssh',
      fingerprint: signatureLayer.keyFingerprint,
      keyLabel: signatureLayer.keyLabel,
      hardwareBacked: signatureLayer.hardwareBacked,
      message:
        'This browser does not support native WebCrypto Ed25519 verification. Verify locally using ssh-keygen -Y verify.',
    };
  }

  let rawPubKey: Uint8Array | null = null;
  if (signatureLayer.publicKeyBase64) {
    try {
      const decoded = base64ToBytes(signatureLayer.publicKeyBase64);
      if (decoded.byteLength === 32) {
        rawPubKey = decoded;
      }
    } catch {
      return {
        status: 'invalid',
        algorithm: 'ed25519-ssh',
        fingerprint: signatureLayer.keyFingerprint,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message: 'Sender public key could not be decoded.',
      };
    }
  } else if (signatureLayer.publicKeyOpenSsh) {
    rawPubKey = parseRawEd25519FromOpenSsh(signatureLayer.publicKeyOpenSsh);
  }

  let computedFingerprint = signatureLayer.keyFingerprint;
  if (rawPubKey) {
    const wireBlob = concatBytes([encodeSshString(utf8Bytes(ED25519_SSH_KEY_TYPE)), encodeSshString(rawPubKey)]);
    const digest = await subtle.digest('SHA-256', toArrayBuffer(wireBlob));
    const derived = `SHA256:${bytesToBase64NoPad(new Uint8Array(digest))}`;
    if (signatureLayer.keyFingerprint && signatureLayer.keyFingerprint !== derived) {
      return {
        status: 'invalid',
        algorithm: 'ed25519-ssh',
        fingerprint: derived,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message: 'Sender key fingerprint does not match the provided Ed25519 public key.',
      };
    }
    computedFingerprint = derived;
  }

  if (signatureLayer.signature) {
    if (!rawPubKey) {
      return {
        status: 'invalid',
        algorithm: 'ed25519-ssh',
        fingerprint: computedFingerprint,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message: 'Missing Ed25519 public key for signature verification.',
      };
    }
    let sigBytes: Uint8Array;
    try {
      sigBytes = base64ToBytes(signatureLayer.signature);
    } catch {
      return {
        status: 'invalid',
        algorithm: 'ed25519-ssh',
        fingerprint: computedFingerprint,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message: 'Sender signature is not valid base64.',
      };
    }
    if (sigBytes.byteLength !== 64) {
      return {
        status: 'invalid',
        algorithm: 'ed25519-ssh',
        fingerprint: computedFingerprint,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message: `Invalid Ed25519 signature length (${sigBytes.byteLength} bytes; expected 64).`,
      };
    }
    try {
      const cryptoKey = await subtle.importKey(
        'raw',
        toArrayBuffer(rawPubKey),
        { name: 'Ed25519' },
        false,
        ['verify']
      );
      const ok = await subtle.verify(
        'Ed25519',
        cryptoKey,
        toArrayBuffer(sigBytes),
        toArrayBuffer(payloadBytes)
      );
      return ok
        ? {
            status: 'verified',
            algorithm: 'ed25519-ssh',
            fingerprint: computedFingerprint,
            keyLabel: signatureLayer.keyLabel,
            hardwareBacked: signatureLayer.hardwareBacked,
            message: 'Ed25519 sender signature verified natively in browser.',
          }
        : {
            status: 'invalid',
            algorithm: 'ed25519-ssh',
            fingerprint: computedFingerprint,
            keyLabel: signatureLayer.keyLabel,
            hardwareBacked: signatureLayer.hardwareBacked,
            message: 'WARNING: Ed25519 signature verification failed. The payload or public key may have been tampered with.',
          };
    } catch {
      return {
        status: 'invalid',
        algorithm: 'ed25519-ssh',
        fingerprint: computedFingerprint,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message: 'WARNING: Ed25519 signature verification failed.',
      };
    }
  }

  if (signatureLayer.sshsigArmor) {
    const status = await verifySshSigArmored(
      subtle,
      payloadBytes,
      signatureLayer.sshsigArmor,
      rawPubKey ?? undefined
    );
    if (status === 'verified') {
      return {
        status: 'verified',
        algorithm: 'ed25519-ssh',
        fingerprint: computedFingerprint,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message: 'OpenSSH SSHSIG signature verified natively in browser.',
      };
    }
    if (status === 'unsupported') {
      return {
        status: 'unsupported',
        algorithm: 'ed25519-ssh',
        fingerprint: computedFingerprint,
        keyLabel: signatureLayer.keyLabel,
        hardwareBacked: signatureLayer.hardwareBacked,
        message:
          'This SSHSIG key type requires local CLI verification via ssh-keygen -Y verify (e.g., FIDO2 sk-ssh-ed25519).',
      };
    }
    return {
      status: 'invalid',
      algorithm: 'ed25519-ssh',
      fingerprint: computedFingerprint,
      keyLabel: signatureLayer.keyLabel,
      hardwareBacked: signatureLayer.hardwareBacked,
      message: 'WARNING: OpenSSH SSHSIG signature verification failed.',
    };
  }

  return {
    status: 'invalid',
    algorithm: 'ed25519-ssh',
    fingerprint: computedFingerprint,
    keyLabel: signatureLayer.keyLabel,
    hardwareBacked: signatureLayer.hardwareBacked,
    message: 'Signature layer is missing both raw signature and SSHSIG armor.',
  };
}
