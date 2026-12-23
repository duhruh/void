import { EventEmitter } from 'events';
import { describe, it, expect, vi } from 'vitest';

const mockSpawn = vi.hoisted(() => vi.fn());

vi.mock('child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('child_process')>();
  return {
    ...actual,
    spawn: mockSpawn,
    default: { ...actual, spawn: mockSpawn },
  };
});

import {
  createDefaultOpenPgpRunner,
  OpenPgpCryptoProvider,
  parseGpgColonKeys,
  type OpenPgpRunner,
} from './openpgpCryptoProvider';

function createMockRunner(overrides: Partial<OpenPgpRunner> = {}): OpenPgpRunner {
  return {
    execFile: vi.fn().mockResolvedValue({ stdout: '', stderr: '', err: null }),
    spawn: vi.fn().mockResolvedValue({
      stdout: Buffer.from(''),
      stderr: '',
      exitCode: 0,
    }),
    ...overrides,
  };
}

describe('OpenPgpCryptoProvider', () => {
  it('exposes openpgp metadata with supportsPQ=false', () => {
    const provider = new OpenPgpCryptoProvider(createMockRunner());
    expect(provider.kind).toBe('openpgp');
    expect(provider.supportsPQ).toBe(false);
  });

  it('parses colon-delimited GPG key records without duplicates', () => {
    const output = [
      'tru::1:1700000000:0:3:1:5',
      'pub:u:4096:1:AAAABBBBCCCCDDDD:1700000000:::u:::scESC::::::23::0:',
      'uid:u::::1700000000::HASH1::Alice <alice@example.com>::::::::::0:',
      'uid:u::::1700000000::HASH2::Alice Alt <alt@example.com>::::::::::0:',
      'pub:u:255:22:1111222233334444:1700000000:::u:::scESC::::::23::0:',
      'uid:u::::1700000000::HASH3::Bob <bob@example.com>::::::::::0:',
    ].join('\n');

    expect(parseGpgColonKeys(output, 'pub')).toEqual([
      { keyId: 'AAAABBBBCCCCDDDD', uid: 'Alice <alice@example.com>' },
      { keyId: '1111222233334444', uid: 'Bob <bob@example.com>' },
    ]);
  });

  it('checks GPG availability and key counts via checkGpg and healthCheck', async () => {
    const runner = createMockRunner({
      execFile: vi.fn(async (args: string[]) => {
        if (args[0] === '--version') {
          return { stdout: 'gpg (GnuPG) 2.4.5\nlibgcrypt 1.10.3\n', stderr: '', err: null };
        }
        if (args[0] === '--list-keys') {
          return { stdout: 'pub:u:4096:1:KEY1:\npub:u:4096:1:KEY2:\n', stderr: '', err: null };
        }
        if (args[0] === '--list-secret-keys') {
          return { stdout: 'sec:u:4096:1:KEY1:\n', stderr: '', err: null };
        }
        return { stdout: '', stderr: '', err: null };
      }),
    });

    const provider = new OpenPgpCryptoProvider(runner);
    const check = await provider.checkGpg();
    expect(check).toEqual({
      available: true,
      version: 'gpg (GnuPG) 2.4.5',
      publicKeyCount: 2,
      secretKeyCount: 1,
    });

    const health = await provider.healthCheck();
    expect(health.provider).toBe('openpgp');
    expect(health.available).toBe(true);
    expect(health.supportsPQ).toBe(false);
    expect(health.checks.some((c) => c.id === 'gpg-available' && c.severity === 'pass')).toBe(true);
  });

  it('returns unavailable report when gpg binary is missing', async () => {
    const runner = createMockRunner({
      execFile: vi.fn().mockResolvedValue({ stdout: '', stderr: '', err: new Error('ENOENT') }),
    });
    const provider = new OpenPgpCryptoProvider(runner);

    expect(await provider.checkGpg()).toEqual({
      available: false,
      publicKeyCount: 0,
      secretKeyCount: 0,
      error: 'ENOENT',
    });

    const health = await provider.healthCheck();
    expect(health.available).toBe(false);
    expect(health.checks[0].severity).toBe('risk');
  });

  it('lists secret identities and public keys cleanly', async () => {
    const runner = createMockRunner({
      execFile: vi.fn(async (args: string[]) => {
        if (args[0] === '--list-secret-keys') {
          return {
            stdout: 'sec:u:4096:1:SEC1:\nuid:u::::::H::Alice <a@example.com>:\n',
            stderr: '',
            err: null,
          };
        }
        return {
          stdout: 'pub:u:4096:1:PUB1:\nuid:u::::::H::Bob <b@example.com>:\n',
          stderr: '',
          err: null,
        };
      }),
    });
    const provider = new OpenPgpCryptoProvider(runner);

    expect(await provider.listIdentities()).toEqual([
      {
        id: 'SEC1',
        label: 'Alice <a@example.com>',
        provider: 'openpgp',
        isPostQuantum: false,
      },
    ]);
    expect(await provider.listPublicKeys()).toEqual([
      { keyId: 'PUB1', uid: 'Bob <b@example.com>' },
    ]);
  });

  it('encrypts and decrypts via gpg CLI args without new libraries', async () => {
    const armored = '-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----';
    const spawnFn = vi.fn(async (args: string[]) => {
      if (args.includes('--encrypt')) {
        return { stdout: Buffer.from(armored, 'utf8'), stderr: '', exitCode: 0 };
      }
      return { stdout: Buffer.from('hello secret', 'utf8'), stderr: '', exitCode: 0 };
    });
    const provider = new OpenPgpCryptoProvider(createMockRunner({ spawn: spawnFn }));

    const ct = await provider.encrypt(Buffer.from('hello secret'), [
      { id: 'KEY1', kind: 'openpgp' },
      { id: 'KEY2', kind: 'openpgp' },
    ]);
    expect(Buffer.from(ct).toString('utf8')).toBe(armored);
    expect(spawnFn).toHaveBeenCalledWith(
      [
        '--encrypt',
        '--armor',
        '--recipient',
        'KEY1',
        '--recipient',
        'KEY2',
        '--trust-model',
        'always',
        '--batch',
        '--no-tty',
        '--yes',
      ],
      expect.any(Buffer),
      45_000,
      'GPG encryption'
    );

    const pt = await provider.decrypt(
      ct,
      { id: 'KEY1', label: 'Me', provider: 'openpgp' },
      { userInitiated: true }
    );
    expect(Buffer.from(pt).toString('utf8')).toBe('hello secret');
    expect(spawnFn).toHaveBeenCalledWith(
      ['--decrypt', '--batch', '--no-tty'],
      expect.any(Buffer),
      45_000,
      'GPG decryption'
    );
  });

  it('supports encryptBase64 helper and surfaces errors cleanly', async () => {
    const spawnFn = vi.fn()
      .mockResolvedValueOnce({ stdout: Buffer.from('ARMORED'), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.from(''), stderr: 'No public key', exitCode: 2 });

    const provider = new OpenPgpCryptoProvider(createMockRunner({ spawn: spawnFn }));
    const payloadB64 = Buffer.from('drop-data').toString('base64');

    expect(await provider.encryptBase64(payloadB64, 'KEY1')).toBe('ARMORED');
    // Transient input buffer is zeroized in finally after spawn completes
    expect(spawnFn.mock.calls[0][1].every((b: number) => b === 0)).toBe(true);

    await expect(provider.encryptBase64(payloadB64, 'MISSING')).rejects.toThrow(
      'GPG encryption failed (exit code 2): No public key'
    );
    await expect(provider.encrypt(Buffer.from('x'), [])).rejects.toThrow(
      /At least one OpenPGP recipient/i
    );
    await expect(
      provider.encrypt(Buffer.from('x'), [{ id: '--output=/tmp/bad', kind: 'openpgp' }])
    ).rejects.toThrow(/Invalid OpenPGP recipient/i);
    await expect(provider.encrypt(Buffer.from('x'), [{ id: '   ', kind: 'openpgp' }])).rejects.toThrow(
      /Invalid OpenPGP recipient/i
    );
    await expect(provider.encryptBase64(payloadB64, '-bad')).rejects.toThrow(
      /Invalid OpenPGP recipient/i
    );
  });

  it('swallows stdin EPIPE and decodes split multi-byte UTF-8 stderr in default runner', async () => {
    const utf8Err = Buffer.from('échec 🔐 gpg', 'utf8');
    mockSpawn.mockImplementationOnce(() => {
      const child = new EventEmitter() as any;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      const stdin = new EventEmitter() as any;
      stdin.write = vi.fn(() => {
        stdin.emit('error', Object.assign(new Error('write EPIPE'), { code: 'EPIPE' }));
      });
      stdin.end = vi.fn();
      child.stdin = stdin;

      queueMicrotask(() => {
        child.stderr.emit('data', utf8Err.subarray(0, 1));
        child.stderr.emit('data', utf8Err.subarray(1));
        child.emit('close', 2);
      });
      return child;
    });

    const runner = createDefaultOpenPgpRunner('gpg');
    const res = await runner.spawn(['--verify'], Buffer.from('data'));
    expect(res.exitCode).toBe(2);
    expect(res.stderr).toBe('échec 🔐 gpg');
  });
});
