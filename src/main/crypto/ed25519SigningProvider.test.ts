import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  Ed25519SigningProvider,
  computeEd25519FingerprintFromRaw,
  formatOpenSshEd25519PublicKey,
  formatSshSigArmor,
  parseOpenSshPublicKeyLine,
  parseSshSigArmor,
  type SshKeygenRunner,
} from './ed25519SigningProvider';
import type { SafeStorageLike } from '../voidDropStore';

const tempDirs: string[] = [];

function makeTempDir(prefix = 'void-ed25519-test-'): string {
  const dir = path.join(os.tmpdir(), `${prefix}${process.pid}-${randomUUID()}`);
  fs.mkdirSync(dir, { recursive: true });
  tempDirs.push(dir);
  return dir;
}

function createMockSafeStorage(): SafeStorageLike & {
  encryptString: ReturnType<typeof vi.fn>;
  decryptString: ReturnType<typeof vi.fn>;
} {
  return {
    isEncryptionAvailable: () => true,
    encryptString: vi.fn((plainText: string) =>
      Buffer.from(`ENC:${Buffer.from(plainText, 'utf8').toString('base64')}`, 'utf8')
    ),
    decryptString: vi.fn((encrypted: Buffer) => {
      const str = encrypted.toString('utf8');
      if (!str.startsWith('ENC:')) {
        throw new Error('Invalid mock ciphertext');
      }
      return Buffer.from(str.slice(4), 'base64').toString('utf8');
    }),
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
});

describe('Ed25519SigningProvider', () => {
  it('auto-creates and reloads a local Ed25519 identity encrypted with safeStorage', async () => {
    const userDataDir = makeTempDir();
    const safeStorage = createMockSafeStorage();
    const provider = new Ed25519SigningProvider({
      userDataDir,
      safeStorage,
      sshDir: makeTempDir('void-empty-ssh-'),
      defaultLabel: 'alice@void',
    });

    const created = await provider.ensureLocalIdentity();
    expect(created.provider).toBe('ed25519-ssh');
    expect(created.label).toBe('alice@void');
    expect(created.isHardwareBacked).toBe(false);
    expect(created.id).toMatch(/^void-local:SHA256:[A-Za-z0-9+/]+$/);
    expect(created.publicKey).toMatch(/^ssh-ed25519 [A-Za-z0-9+/=]+ alice@void$/);
    expect(safeStorage.encryptString).toHaveBeenCalledTimes(1);

    const filePath = provider.getIdentityFilePath()!;
    expect(fs.existsSync(filePath)).toBe(true);
    const rawFile = fs.readFileSync(filePath, 'utf8');
    expect(rawFile).toContain('"protected":"safeStorage"');
    expect(rawFile).not.toContain('privateKeyPkcs8DerBase64');

    const reloaded = await provider.ensureLocalIdentity();
    expect(reloaded.id).toBe(created.id);
    expect(reloaded.publicKey).toBe(created.publicKey);
    expect(safeStorage.decryptString).toHaveBeenCalledTimes(1);
  });

  it('signs and verifies text and binary payloads with both raw base64 and SSHSIG armor', async () => {
    const provider = new Ed25519SigningProvider({
      userDataDir: makeTempDir(),
      sshDir: makeTempDir('void-empty-ssh-'),
    });
    const identity = await provider.ensureLocalIdentity('sender@example');

    const textPayload = Buffer.from('Hello Void Drop Ed25519!', 'utf8');
    const binaryPayload = crypto.randomBytes(4096);

    for (const payload of [textPayload, binaryPayload]) {
      const layer = await provider.signForEnvelope(payload, identity, { userInitiated: true });
      expect(layer.algorithm).toBe('ed25519-ssh');
      expect(layer.signature).toBeDefined();
      expect(Buffer.from(layer.signature!, 'base64')).toHaveLength(64);
      expect(layer.publicKeyBase64).toBeDefined();
      expect(Buffer.from(layer.publicKeyBase64!, 'base64')).toHaveLength(32);
      expect(layer.publicKeyOpenSsh).toMatch(/^ssh-ed25519 /);
      expect(layer.keyFingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]+$/);
      expect(layer.sshsigArmor).toContain('-----BEGIN SSH SIGNATURE-----');
      expect(layer.sshsigArmor).toContain('-----END SSH SIGNATURE-----');
      expect(layer.hardwareBacked).toBe(false);
      expect(layer.keyLabel).toBe('sender@example');
      expect(typeof layer.signedAt).toBe('number');

      const expectedFp = computeEd25519FingerprintFromRaw(Buffer.from(layer.publicKeyBase64!, 'base64'));
      expect(layer.keyFingerprint).toBe(expectedFp);

      const parsedSshSig = parseSshSigArmor(layer.sshsigArmor!);
      expect(parsedSshSig).not.toBeNull();
      expect(parsedSshSig!.namespace).toBe('void-drop');
      expect(parsedSshSig!.hashAlgorithm).toBe('sha512');
      expect(parsedSshSig!.keyType).toBe('ssh-ed25519');
      expect(parsedSshSig!.rawSignature).toHaveLength(64);

      // Verify raw base64 signature with both raw base64 pubkey and OpenSSH line
      expect(
        await provider.verifyDetached(
          payload,
          { algorithm: 'ed25519-ssh', signature: layer.signature!, createdAt: layer.signedAt! },
          layer.publicKeyBase64!
        )
      ).toBe(true);
      expect(
        await provider.verifyDetached(
          payload,
          { algorithm: 'ed25519-ssh', signature: layer.signature!, createdAt: layer.signedAt! },
          layer.publicKeyOpenSsh!
        )
      ).toBe(true);

      // Verify SSHSIG armor
      expect(
        await provider.verifyDetached(
          payload,
          { algorithm: 'ed25519-ssh', signature: layer.sshsigArmor!, armored: true, createdAt: layer.signedAt! },
          layer.publicKeyOpenSsh!
        )
      ).toBe(true);

      // Reject tampered payload
      const tampered = Buffer.from(payload);
      tampered[0] ^= 0xff;
      expect(
        await provider.verifyDetached(
          tampered,
          { algorithm: 'ed25519-ssh', signature: layer.signature!, createdAt: layer.signedAt! },
          layer.publicKeyBase64!
        )
      ).toBe(false);
      expect(
        await provider.verifyDetached(
          tampered,
          { algorithm: 'ed25519-ssh', signature: layer.sshsigArmor!, armored: true, createdAt: layer.signedAt! },
          layer.publicKeyOpenSsh!
        )
      ).toBe(false);
    }
  });

  it('rejects signatures verified against the wrong public key', async () => {
    const providerA = new Ed25519SigningProvider({
      userDataDir: makeTempDir('void-ed25519-a-'),
      sshDir: makeTempDir('void-empty-ssh-'),
    });
    const providerB = new Ed25519SigningProvider({
      userDataDir: makeTempDir('void-ed25519-b-'),
      sshDir: makeTempDir('void-empty-ssh-'),
    });

    const idA = await providerA.ensureLocalIdentity('alice');
    const idB = await providerB.ensureLocalIdentity('bob');
    const payload = Buffer.from('authentic message', 'utf8');

    const sigA = await providerA.signForEnvelope(payload, idA, { userInitiated: true });
    expect(
      await providerA.verifyDetached(
        payload,
        { algorithm: 'ed25519-ssh', signature: sigA.signature!, createdAt: Date.now() },
        idB.publicKey!
      )
    ).toBe(false);
    expect(
      await providerA.verifyDetached(
        payload,
        { algorithm: 'ed25519-ssh', signature: sigA.sshsigArmor!, armored: true, createdAt: Date.now() },
        idB.publicKey!
      )
    ).toBe(false);
  });

  it('detects SSH ed25519 and hardware-backed sk-ssh-ed25519 keys and invokes ssh-keygen runner', async () => {
    const sshDir = makeTempDir('void-ssh-detect-');
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
    const rawPub = spkiDer.subarray(spkiDer.length - 32);

    const openSshLine = formatOpenSshEd25519PublicKey(rawPub, 'yubikey-ssh');
    fs.writeFileSync(path.join(sshDir, 'id_ed25519'), 'PRIVATE-KEY-PLACEHOLDER', { mode: 0o600 });
    fs.writeFileSync(path.join(sshDir, 'id_ed25519.pub'), `${openSshLine}\n`, { mode: 0o644 });

    // Create a synthetic sk-ssh-ed25519@openssh.com public key line
    const encodeStr = (b: Buffer) => {
      const len = Buffer.alloc(4);
      len.writeUInt32BE(b.length, 0);
      return Buffer.concat([len, b]);
    };
    const skBlob = Buffer.concat([
      encodeStr(Buffer.from('sk-ssh-ed25519@openssh.com')),
      encodeStr(rawPub),
      encodeStr(Buffer.from('ssh:')),
    ]);
    const skLine = `sk-ssh-ed25519@openssh.com ${skBlob.toString('base64')} fido2-yubikey`;
    fs.writeFileSync(path.join(sshDir, 'id_ed25519_sk'), 'SK-HANDLE-PLACEHOLDER', { mode: 0o600 });
    fs.writeFileSync(path.join(sshDir, 'id_ed25519_sk.pub'), `${skLine}\n`, { mode: 0o644 });

    let capturedPayloadPath = '';
    const sshKeygenRunner: SshKeygenRunner = {
      exec: vi.fn(async (args: string[]) => {
        capturedPayloadPath = args[args.length - 1];
        const payloadBytes = fs.readFileSync(capturedPayloadPath);
        const armor = formatSshSigArmor(rawPub, payloadBytes, privateKey, 'void-drop', 'sha512');
        fs.writeFileSync(`${capturedPayloadPath}.sig`, `${armor}\n`, 'utf8');
        return { stdout: '', stderr: '', exitCode: 0 };
      }),
    };

    const provider = new Ed25519SigningProvider({
      userDataDir: makeTempDir(),
      sshDir,
      sshKeygenRunner,
    });

    const detected = provider.detectSshIdentities();
    expect(detected).toHaveLength(2);
    const hwKey = detected.find((k) => k.isHardwareBacked);
    const swKey = detected.find((k) => !k.isHardwareBacked);
    expect(hwKey?.label).toBe('fido2-yubikey');
    expect(swKey?.label).toBe('yubikey-ssh');

    const payload = Buffer.from('sign via ssh-keygen', 'utf8');
    const layer = await provider.signForEnvelope(payload, swKey, { userInitiated: true });
    expect(sshKeygenRunner.exec).toHaveBeenCalledWith(
      ['-Y', 'sign', '-f', path.join(sshDir, 'id_ed25519'), '-n', 'void-drop', capturedPayloadPath],
      45_000
    );
    expect(fs.existsSync(capturedPayloadPath)).toBe(false);
    expect(layer.algorithm).toBe('ed25519-ssh');
    expect(layer.sshsigArmor).toContain('-----BEGIN SSH SIGNATURE-----');
    expect(layer.keyFingerprint).toBe(parseOpenSshPublicKeyLine(openSshLine)!.fingerprint);

    expect(
      await provider.verifyDetached(
        payload,
        { algorithm: 'ed25519-ssh', signature: layer.sshsigArmor!, armored: true, createdAt: Date.now() },
        openSshLine
      )
    ).toBe(true);
  });

  it('uses an isolated temp file path with randomUUID and throws cleanly on corrupted identity file', async () => {
    const filePath = path.join(os.tmpdir(), `void-ed25519-corrupt-${process.pid}-${randomUUID()}.key.enc`);
    fs.writeFileSync(filePath, '{not valid json', 'utf8');
    tempDirs.push(filePath);

    const provider = new Ed25519SigningProvider({
      identityFilePath: filePath,
      sshDir: makeTempDir('void-empty-ssh-'),
    });

    await expect(provider.ensureLocalIdentity()).rejects.toThrow(/Corrupted Void Ed25519/i);
  });
});
