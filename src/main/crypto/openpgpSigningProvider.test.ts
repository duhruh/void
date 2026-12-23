import * as fs from 'fs';
import { describe, it, expect, vi } from 'vitest';
import { OpenPgpSigningProvider } from './openpgpSigningProvider';
import type { OpenPgpRunner } from './openpgpCryptoProvider';

function createMockRunner(spawnImpl: OpenPgpRunner['spawn']): OpenPgpRunner {
  return {
    execFile: vi.fn().mockResolvedValue({ stdout: '', stderr: '', err: null }),
    spawn: spawnImpl,
  };
}

describe('OpenPgpSigningProvider', () => {
  it('signs detached payloads with optional local-user key id', async () => {
    const sigText = '-----BEGIN PGP SIGNATURE-----\nxyz\n-----END PGP SIGNATURE-----';
    let seenPayload = '';
    const spawnFn = vi.fn(async (_args: string[], input: Buffer) => {
      seenPayload = input.toString('utf8');
      return {
        stdout: Buffer.from(sigText, 'utf8'),
        stderr: '',
        exitCode: 0,
      };
    });
    const provider = new OpenPgpSigningProvider(createMockRunner(spawnFn));

    const sig = await provider.signDetached(
      Buffer.from('payload-bytes'),
      { id: 'ABCD1234', label: 'Alice', provider: 'openpgp' },
      { userInitiated: true }
    );

    expect(sig.algorithm).toBe('openpgp');
    expect(sig.armored).toBe(true);
    expect(sig.keyId).toBe('ABCD1234');
    expect(sig.signature).toBe(sigText);
    expect(seenPayload).toBe('payload-bytes');
    expect(spawnFn).toHaveBeenCalledWith(
      ['--detach-sign', '--armor', '--yes', '--local-user', 'ABCD1234'],
      expect.any(Buffer),
      45_000,
      'GPG detached signing'
    );
    expect(spawnFn.mock.calls[0][1].every((b: number) => b === 0)).toBe(true);
  });

  it('verifies detached signatures by matching VALIDSIG key ID and removes isolated temp dir immediately', async () => {
    let capturedSigPath = '';
    let capturedTmpDir = '';
    let sigExistedDuringCall = false;
    const spawnFn = vi.fn(async (args: string[]) => {
      capturedSigPath = args[args.length - 2];
      capturedTmpDir = capturedSigPath.replace(/[\\/][^\\/]+$/, '');
      sigExistedDuringCall = fs.existsSync(capturedSigPath);
      return {
        stdout: Buffer.from(
          '[GNUPG:] VALIDSIG AABBCCDDEEFF00112233445566778899AABBCCDD 2026-01-01 1700000000 0 4 0 1 8 00 AABBCCDDEEFF00112233445566778899AABBCCDD\n'
        ),
        stderr: 'Good signature',
        exitCode: 0,
      };
    });

    const provider = new OpenPgpSigningProvider(createMockRunner(spawnFn));
    const ok = await provider.verifyDetached(
      Buffer.from('payload'),
      { algorithm: 'openpgp', signature: 'SIGDATA', armored: true, createdAt: Date.now() },
      '0x66778899aabbccdd'
    );

    expect(ok).toBe(true);
    expect(sigExistedDuringCall).toBe(true);
    expect(fs.existsSync(capturedSigPath)).toBe(false);
    expect(fs.existsSync(capturedTmpDir)).toBe(false);
    expect(spawnFn.mock.calls[0][0]).toEqual([
      '--batch',
      '--no-tty',
      '--status-fd',
      '1',
      '--verify',
      capturedSigPath,
      '-',
    ]);
  });

  it('rejects empty signatures, blank pubKey, and VALIDSIG key mismatches', async () => {
    const spawnFn = vi.fn(async () => ({
      stdout: Buffer.from(
        '[GNUPG:] VALIDSIG 1111222233334444555566667777888899990000 2026-01-01 1700000000 0 4 0 1 8 00 1111222233334444555566667777888899990000\n'
      ),
      stderr: '',
      exitCode: 0,
    }));
    const provider = new OpenPgpSigningProvider(createMockRunner(spawnFn));

    expect(
      await provider.verifyDetached(
        Buffer.from('payload'),
        { algorithm: 'openpgp', signature: '', armored: true, createdAt: Date.now() },
        '1111222233334444'
      )
    ).toBe(false);
    expect(
      await provider.verifyDetached(
        Buffer.from('payload'),
        { algorithm: 'openpgp', signature: 'SIG', armored: true, createdAt: Date.now() },
        '   '
      )
    ).toBe(false);
    expect(spawnFn).not.toHaveBeenCalled();

    // Mismatched fingerprint must be rejected
    expect(
      await provider.verifyDetached(
        Buffer.from('payload'),
        { algorithm: 'openpgp', signature: 'SIG', armored: true, createdAt: Date.now() },
        'DEADBEEFCAFEBABE'
      )
    ).toBe(false);
  });

  it('imports armored public key into isolated --homedir before verifying and cleans up', async () => {
    const armoredKey = '-----BEGIN PGP PUBLIC KEY BLOCK-----\nKEYDATA\n-----END PGP PUBLIC KEY BLOCK-----';
    let tmpDirUsed = '';
    const spawnFn = vi.fn(async (args: string[]) => {
      if (args.includes('--import')) {
        tmpDirUsed = args[args.indexOf('--homedir') + 1];
        return { stdout: Buffer.from('[GNUPG:] IMPORT_OK 1 FPR\n'), stderr: '', exitCode: 0 };
      }
      return {
        stdout: Buffer.from('[GNUPG:] VALIDSIG AABBCCDDEEFF00112233445566778899AABBCCDD\n'),
        stderr: '',
        exitCode: 0,
      };
    });

    const provider = new OpenPgpSigningProvider(createMockRunner(spawnFn));
    const ok = await provider.verifyDetached(
      Buffer.from('payload'),
      { algorithm: 'openpgp', signature: 'SIGDATA', armored: true, createdAt: Date.now() },
      armoredKey
    );

    expect(ok).toBe(true);
    expect(spawnFn).toHaveBeenCalledTimes(2);
    expect(spawnFn.mock.calls[0][0]).toEqual([
      '--homedir',
      tmpDirUsed,
      '--batch',
      '--no-tty',
      '--status-fd',
      '1',
      '--import',
    ]);
    expect(spawnFn.mock.calls[1][0]).toContain('--homedir');
    expect(spawnFn.mock.calls[1][0]).toContain(tmpDirUsed);
    expect(fs.existsSync(tmpDirUsed)).toBe(false);
  });

  it('rejects empty or leading-dash signing key ids and zeroizes payload buffer', async () => {
    let capturedBuf: Buffer | null = null;
    const spawnFn = vi.fn(async (_args: string[], input: Buffer) => {
      capturedBuf = input;
      return { stdout: Buffer.from('SIG'), stderr: '', exitCode: 0 };
    });
    const provider = new OpenPgpSigningProvider(createMockRunner(spawnFn));

    await expect(
      provider.signDetached(Buffer.from('data'), { id: '-evil', label: 'Bad', provider: 'openpgp' }, {})
    ).rejects.toThrow(/Invalid OpenPGP signing key/i);
    await expect(
      provider.signDetached(Buffer.from('data'), { id: '  ', label: 'Empty', provider: 'openpgp' }, {})
    ).rejects.toThrow(/Invalid OpenPGP signing key/i);

    await provider.signDetached(Buffer.from('secret'), { id: 'ABCD1234', label: 'Ok', provider: 'openpgp' }, {});
    expect(capturedBuf).not.toBeNull();
    expect(capturedBuf!.every((b) => b === 0)).toBe(true);
  });

  it('returns false on verification failure and still cleans up temp file', async () => {
    let capturedSigPath = '';
    let capturedTmpDir = '';
    const spawnFn = vi.fn(async (args: string[]) => {
      capturedSigPath = args[args.length - 2];
      capturedTmpDir = capturedSigPath.replace(/[\\/][^\\/]+$/, '');
      return { stdout: Buffer.from(''), stderr: 'BAD signature', exitCode: 1 };
    });

    const provider = new OpenPgpSigningProvider(createMockRunner(spawnFn));
    const ok = await provider.verifyDetached(
      Buffer.from('tampered'),
      { algorithm: 'openpgp', signature: 'SIGDATA', armored: true, createdAt: Date.now() },
      'AABBCCDDEEFF0011'
    );

    expect(ok).toBe(false);
    expect(fs.existsSync(capturedSigPath)).toBe(false);
    expect(fs.existsSync(capturedTmpDir)).toBe(false);
  });

  it('supports clearsign and signDetachedBase64 helpers matching IPC contract', async () => {
    const spawnFn = vi.fn()
      .mockResolvedValueOnce({ stdout: Buffer.from('CLEARSIG'), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.from('DETACHED'), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.from(''), stderr: 'cancelled', exitCode: 2 });

    const provider = new OpenPgpSigningProvider(createMockRunner(spawnFn));

    expect(await provider.clearsign('hello')).toBe('CLEARSIG');
    expect(spawnFn.mock.calls[0][0]).toEqual(['--clearsign', '--yes']);
    expect(spawnFn.mock.calls[0][1].every((b: number) => b === 0)).toBe(true);

    expect(await provider.signDetachedBase64(Buffer.from('bin').toString('base64'))).toBe('DETACHED');
    expect(spawnFn.mock.calls[1][0]).toEqual(['--detach-sign', '--armor', '--yes']);
    expect(spawnFn.mock.calls[1][1].every((b: number) => b === 0)).toBe(true);

    await expect(provider.clearsign('boom')).rejects.toThrow(
      'GPG signing failed (exit code 2): cancelled'
    );
  });
});
