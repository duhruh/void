import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { randomUUID } from 'crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CryptoProviderError } from '../core/errors';
import { Ed25519SigningProvider } from './ed25519SigningProvider';
import { OpenPgpSigningProvider } from './openpgpSigningProvider';
import { SigningProviderRegistry } from './signingProvider';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = path.join(os.tmpdir(), `void-sig-reg-${process.pid}-${randomUUID()}`);
  fs.mkdirSync(dir, { recursive: true });
  tempDirs.push(dir);
  return dir;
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

describe('SigningProviderRegistry', () => {
  it('routes ed25519-ssh to Ed25519SigningProvider and returns explicit algorithm metadata', async () => {
    const ed25519Provider = new Ed25519SigningProvider({
      userDataDir: makeTempDir(),
      sshDir: makeTempDir(),
    });
    const openPgpProvider = new OpenPgpSigningProvider({
      execFile: vi.fn().mockResolvedValue({ stdout: '', stderr: '', err: null }),
      spawn: vi.fn(),
    });
    const registry = new SigningProviderRegistry({ ed25519Provider, openPgpProvider });

    expect(registry.getProvider('ed25519-ssh')).toBe(ed25519Provider);
    expect(registry.getProvider('openpgp')).toBe(openPgpProvider);

    const statuses = registry.getAlgorithmStatuses();
    expect(statuses.find((s) => s.algorithm === 'ed25519-ssh')).toMatchObject({
      available: true,
      browserVerifiable: true,
      isPostQuantum: false,
    });
    expect(statuses.find((s) => s.algorithm === 'openpgp')).toMatchObject({
      available: true,
      browserVerifiable: false,
    });
    expect(statuses.find((s) => s.algorithm === 'ml-dsa')).toMatchObject({
      available: false,
      browserVerifiable: false,
      isPostQuantum: true,
    });

    const payload = Buffer.from('registry roundtrip', 'utf8');
    const layer = await registry.signForEnvelope('ed25519-ssh', payload);
    expect(layer.algorithm).toBe('ed25519-ssh');
    expect(layer.signature).toBeDefined();
    expect(layer.sshsigArmor).toContain('-----BEGIN SSH SIGNATURE-----');
  });

  it('delegates openpgp signing strictly through OpenPgpSigningProvider', async () => {
    const openPgpProvider = new OpenPgpSigningProvider({
      execFile: vi.fn().mockResolvedValue({ stdout: '', stderr: '', err: null }),
      spawn: vi.fn(async () => ({
        stdout: Buffer.from('-----BEGIN PGP SIGNATURE-----\nMOCK\n-----END PGP SIGNATURE-----'),
        stderr: '',
        exitCode: 0,
      })),
    });
    const spy = vi.spyOn(openPgpProvider, 'signDetached');
    const registry = new SigningProviderRegistry({
      ed25519Provider: new Ed25519SigningProvider({
        userDataDir: makeTempDir(),
        sshDir: makeTempDir(),
      }),
      openPgpProvider,
    });

    const payload = Buffer.from('legacy gpg payload', 'utf8');
    const layer = await registry.signForEnvelope('openpgp', payload, {
      id: 'AABBCCDD11223344',
      label: 'Alice GPG',
      provider: 'openpgp',
    });

    expect(spy).toHaveBeenCalledTimes(1);
    expect(layer.algorithm).toBe('openpgp');
    expect(layer.signature).toContain('-----BEGIN PGP SIGNATURE-----');
    expect(layer.keyFingerprint).toBe('AABBCCDD11223344');
    expect(layer.keyLabel).toBe('Alice GPG');
  });

  it('exposes ml-dsa (FIPS 204) as a typed upgrade slot that rejects with CryptoProviderError', async () => {
    const registry = new SigningProviderRegistry({
      ed25519Provider: new Ed25519SigningProvider({
        userDataDir: makeTempDir(),
        sshDir: makeTempDir(),
      }),
      openPgpProvider: new OpenPgpSigningProvider({
        execFile: vi.fn(),
        spawn: vi.fn(),
      }),
    });

    await expect(
      registry.signForEnvelope('ml-dsa', Buffer.from('future pq'))
    ).rejects.toThrow(CryptoProviderError);
    await expect(
      registry.signDetached(
        'ml-dsa',
        Buffer.from('future pq'),
        { id: 'pq-1', label: 'PQ Key', provider: 'ml-dsa' }
      )
    ).rejects.toThrow(/ML-DSA \(FIPS 204\)/i);
    await expect(
      registry.verifyDetached(
        'ml-dsa',
        Buffer.from('future pq'),
        { algorithm: 'ml-dsa', signature: 'sig', createdAt: Date.now() },
        'pub'
      )
    ).rejects.toThrow(CryptoProviderError);
  });
});
