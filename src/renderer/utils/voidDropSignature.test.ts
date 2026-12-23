import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Ed25519SigningProvider } from '../../main/crypto/ed25519SigningProvider';
import {
  computeEd25519FingerprintBase64,
  isWebCryptoEd25519Supported,
  verifyEnvelopeSignatureWebCrypto,
} from './voidDropSignature';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = path.join(os.tmpdir(), `void-webcrypto-sig-${process.pid}-${randomUUID()}`);
  fs.mkdirSync(dir, { recursive: true });
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  vi.unstubAllGlobals();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
});

describe('voidDropSignature (WebCrypto Ed25519 verifier)', () => {
  it('supports Ed25519 in WebCrypto and verifies Node-signed text and binary payloads', async () => {
    expect(await isWebCryptoEd25519Supported()).toBe(true);

    const provider = new Ed25519SigningProvider({
      userDataDir: makeTempDir(),
      sshDir: makeTempDir(),
    });
    const identity = await provider.ensureLocalIdentity('webcrypto-sender');

    for (const payload of [
      new TextEncoder().encode('Hello browser WebCrypto verifier!'),
      new Uint8Array(crypto.randomBytes(2048)),
    ]) {
      const layer = await provider.signForEnvelope(payload, identity, { userInitiated: true });
      const derivedFp = await computeEd25519FingerprintBase64(layer.publicKeyBase64!);
      expect(derivedFp).toBe(layer.keyFingerprint);

      const res = await verifyEnvelopeSignatureWebCrypto(payload, layer);
      expect(res.status).toBe('verified');
      expect(res.algorithm).toBe('ed25519-ssh');
      expect(res.fingerprint).toBe(layer.keyFingerprint);
      expect(res.keyLabel).toBe('webcrypto-sender');

      // Also verify SSHSIG armor path when raw signature is omitted
      const sshSigOnly = { ...layer, signature: undefined };
      const sshRes = await verifyEnvelopeSignatureWebCrypto(payload, sshSigOnly);
      expect(sshRes.status).toBe('verified');
      expect(sshRes.fingerprint).toBe(layer.keyFingerprint);
    }
  });

  it('rejects tampered payloads, wrong public keys, and mismatched fingerprints', async () => {
    const providerA = new Ed25519SigningProvider({
      userDataDir: makeTempDir(),
      sshDir: makeTempDir(),
    });
    const providerB = new Ed25519SigningProvider({
      userDataDir: makeTempDir(),
      sshDir: makeTempDir(),
    });

    const idA = await providerA.ensureLocalIdentity('alice');
    const idB = await providerB.ensureLocalIdentity('bob');
    const payload = new TextEncoder().encode('sensitive payload');
    const layer = await providerA.signForEnvelope(payload, idA, { userInitiated: true });

    const tampered = new Uint8Array(payload);
    tampered[0] ^= 0x01;
    expect((await verifyEnvelopeSignatureWebCrypto(tampered, layer)).status).toBe('invalid');

    const wrongKeyLayer = {
      ...layer,
      publicKeyBase64: idB.metadata!.publicKeyBase64,
      publicKeyOpenSsh: idB.metadata!.publicKeyOpenSsh,
      keyFingerprint: idB.metadata!.fingerprint,
    };
    expect((await verifyEnvelopeSignatureWebCrypto(payload, wrongKeyLayer)).status).toBe('invalid');

    const mismatchedFpLayer = {
      ...layer,
      keyFingerprint: 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    };
    expect((await verifyEnvelopeSignatureWebCrypto(payload, mismatchedFpLayer)).status).toBe('invalid');
  });

  it('returns explicit statuses for unsigned, legacy-openpgp, and ml-dsa layers', async () => {
    const payload = new TextEncoder().encode('hello');

    expect((await verifyEnvelopeSignatureWebCrypto(payload, null)).status).toBe('unsigned');
    expect((await verifyEnvelopeSignatureWebCrypto(payload, { algorithm: 'none' })).status).toBe('unsigned');
    expect(
      (await verifyEnvelopeSignatureWebCrypto(payload, { algorithm: 'openpgp', signature: 'ASC' })).status
    ).toBe('legacy-openpgp');
    expect(
      (await verifyEnvelopeSignatureWebCrypto(payload, { algorithm: 'ml-dsa', signature: 'PQ' })).status
    ).toBe('unsupported');
  });

  it('returns unsupported when WebCrypto Ed25519 is unavailable', async () => {
    vi.stubGlobal('crypto', {
      subtle: {
        importKey: vi.fn().mockRejectedValue(new Error('NotSupportedError')),
      },
    });

    expect(await isWebCryptoEd25519Supported()).toBe(false);
    const res = await verifyEnvelopeSignatureWebCrypto(new Uint8Array([1, 2, 3]), {
      algorithm: 'ed25519-ssh',
      signature: Buffer.alloc(64).toString('base64'),
      publicKeyBase64: Buffer.alloc(32, 1).toString('base64'),
    });
    expect(res.status).toBe('unsupported');
  });
});
