import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CryptoProviderError } from '../core/errors';
import {
  AgeCryptoProvider,
  defaultSpawn,
  formatAgeRecipientsFile,
  parseAgeRecipient,
  parseAgeRecipientsFile,
  readRecipientsFile,
  supportsAgePQVersion,
  writeRecipientsFile,
  zeroizeBuffer,
  type AgeCommandRunner,
  type AgeSpawnOptions,
} from './ageCryptoProvider';
import { YUBIKEY_PQ_CAVEAT, type AgePluginInfo, type AgePromptRequest } from './agePlugins';

const CLASSICAL_RECIPIENT = 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
const PQ_RECIPIENT = 'age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
const YUBIKEY_RECIPIENT = 'age1yubikey1qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const TPM_RECIPIENT = 'age1tpm1qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const TAG_RECIPIENT = 'age1tag1qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const TAG_PQ_RECIPIENT = 'age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function createMockRunner(
  overrides: Partial<{
    binary: string;
    version: string;
    helpText: string;
    missing: boolean;
    onSpawn: (binary: string, args: string[], options: AgeSpawnOptions) => ReturnType<AgeCommandRunner['spawn']>;
  }> = {}
): AgeCommandRunner {
  const expectedBinary = overrides.binary ?? 'age';
  const version = overrides.version ?? 'v1.3.0';
  const helpText = overrides.helpText ?? 'Usage: age --encrypt ...';

  return {
    exec: vi.fn(async (binary, args) => {
      if (overrides.missing || binary !== expectedBinary) {
        const err = new Error('ENOENT') as NodeJS.ErrnoException;
        err.code = 'ENOENT';
        return { exitCode: 1, stdout: '', stderr: '', error: err };
      }
      if (args[0] === '--version') {
        return { exitCode: 0, stdout: `${version}\n`, stderr: '' };
      }
      return { exitCode: 0, stdout: `${helpText}\n`, stderr: '' };
    }),
    spawn: vi.fn(async (binary, args, options) => {
      if (overrides.onSpawn) {
        return overrides.onSpawn(binary, args, options);
      }
      if (args[0] === '--encrypt') {
        const header = Buffer.from('AGE-ENC:');
        const out = new Uint8Array(header.byteLength + options.stdin.byteLength);
        out.set(header, 0);
        out.set(options.stdin, header.byteLength);
        return { exitCode: 0, stdout: out, stderr: '' };
      }
      const prefix = Buffer.from('AGE-ENC:');
      const slice = options.stdin.slice(prefix.byteLength);
      return { exitCode: 0, stdout: slice, stderr: '' };
    }),
  };
}

function makePlugins(availableNames: string[] = []): AgePluginInfo[] {
  const defs: Array<{ name: AgePluginInfo['name']; binary: string; prefix: string }> = [
    { name: 'yubikey', binary: 'age-plugin-yubikey', prefix: 'age1yubikey1' },
    { name: 'fido2-hmac', binary: 'age-plugin-fido2-hmac', prefix: 'age1fido2hmac1' },
    { name: 'tpm', binary: 'age-plugin-tpm', prefix: 'age1tpm1' },
    { name: 'se', binary: 'age-plugin-se', prefix: 'age1se1' },
  ];
  return defs.map((d) => ({
    name: d.name,
    binary: d.binary,
    available: availableNames.includes(d.name),
    recipientPrefix: d.prefix,
    setupGuide: `Install ${d.binary}`,
    platformSupported: true,
    ...(d.name === 'yubikey' ? { pqCaveat: YUBIKEY_PQ_CAVEAT } : {}),
  }));
}

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-age-crypto-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('ageCryptoProvider helpers', () => {
  it('parses classical, hybrid PQ, and hardware plugin recipients while ignoring comments', () => {
    expect(parseAgeRecipient('')).toBeNull();
    expect(parseAgeRecipient('   # comment line')).toBeNull();
    expect(parseAgeRecipient('not-a-valid-recipient')).toBeNull();
    expect(parseAgeRecipient('age1')).toBeNull();
    expect(parseAgeRecipient('age1bad space')).toBeNull();

    expect(parseAgeRecipient(`${CLASSICAL_RECIPIENT} # laptop`)).toEqual({
      id: CLASSICAL_RECIPIENT,
      label: 'laptop',
      kind: 'age',
      algorithm: 'x25519',
      isPostQuantum: false,
      isHardwareBacked: false,
    });

    expect(parseAgeRecipient(`${PQ_RECIPIENT} # offline recovery`)).toEqual({
      id: PQ_RECIPIENT,
      label: 'offline recovery',
      kind: 'age-pq',
      algorithm: 'mlkem768-x25519',
      isPostQuantum: true,
      isHardwareBacked: false,
    });

    expect(parseAgeRecipient(YUBIKEY_RECIPIENT)).toEqual({
      id: YUBIKEY_RECIPIENT,
      kind: 'age-plugin',
      algorithm: 'yubikey',
      isPostQuantum: false,
      isHardwareBacked: true,
    });

    expect(parseAgeRecipient(TPM_RECIPIENT)).toEqual({
      id: TPM_RECIPIENT,
      kind: 'age-plugin',
      algorithm: 'tpm',
      isPostQuantum: false,
      isHardwareBacked: true,
    });

    const parsedFile = parseAgeRecipientsFile(
      [
        '# Vault recipients',
        '',
        CLASSICAL_RECIPIENT,
        `${PQ_RECIPIENT} # pq`,
        CLASSICAL_RECIPIENT, // duplicate
        'invalid-line',
        YUBIKEY_RECIPIENT,
      ].join('\n')
    );
    expect(parsedFile).toHaveLength(3);
    expect(parsedFile.map((r) => r.kind)).toEqual(['age', 'age-pq', 'age-plugin']);
  });

  it('enforces strict bech32 charset, BIP-173 casing, and classifies age1tag1/age1tagpq1 recipients', () => {
    // Non-bech32 body chars (1, b, i, o) must be rejected
    expect(parseAgeRecipient('age1qqqq1bio')).toBeNull();
    // Mixed case must be rejected
    expect(parseAgeRecipient('Age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p')).toBeNull();
    // All-uppercase valid bech32 is accepted and normalized to lowercase
    expect(parseAgeRecipient(CLASSICAL_RECIPIENT.toUpperCase())).toEqual({
      id: CLASSICAL_RECIPIENT,
      kind: 'age',
      algorithm: 'x25519',
      isPostQuantum: false,
      isHardwareBacked: false,
    });

    // Tagged P-256 and tagged hybrid PQ recipients
    expect(parseAgeRecipient(TAG_RECIPIENT)).toEqual({
      id: TAG_RECIPIENT,
      kind: 'age-plugin',
      algorithm: 'p256-tag',
      isPostQuantum: false,
      isHardwareBacked: true,
    });
    expect(parseAgeRecipient(TAG_PQ_RECIPIENT)).toEqual({
      id: TAG_PQ_RECIPIENT,
      kind: 'age-pq',
      algorithm: 'mlkem768-p256-tag',
      isPostQuantum: true,
      isHardwareBacked: true,
    });
  });

  it('detects PQ capability accurately from binary version, prereleases, and non-negated help text', () => {
    expect(supportsAgePQVersion('age', '1.2.1')).toBe(false);
    expect(supportsAgePQVersion('age', 'v1.3.0')).toBe(true);
    expect(supportsAgePQVersion('age', '1.3.1')).toBe(true);
    expect(supportsAgePQVersion('age', '1.3.0-alpha.0')).toBe(false);
    expect(supportsAgePQVersion('age', '1.3.0-alpha.0', 'supports post-quantum')).toBe(false);
    expect(supportsAgePQVersion('age', '1.3.0-alpha.0', 'supports age1pq1 recipients')).toBe(true);

    expect(supportsAgePQVersion('rage', '0.10.0')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.12.0')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.13.0')).toBe(true);
    expect(supportsAgePQVersion('rage', '0.13.0-beta.1')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.13.0-beta.1', 'experimental age1pq1 support')).toBe(true);
    expect(supportsAgePQVersion('rage', '0.11.0', 'supports ML-KEM-768 hybrid recipients')).toBe(true);

    // Negated help text phrases must NOT trigger PQ capability
    expect(supportsAgePQVersion('rage', '0.11.0', 'built without post-quantum support')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.11.0', 'no post-quantum features compiled in')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.11.0', 'non-post-quantum build')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.11.0', 'does not support post-quantum')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.11.0', 'age1pq1 not supported')).toBe(false);
  });

  it('prevents .age-recipients newline/comment injection and serializes normalized IDs', async () => {
    const dir = await makeTempDir();
    const recipientsPath = path.join(dir, '.age-recipients');

    // Reject newline / CR / NUL in label
    expect(() =>
      formatAgeRecipientsFile([{ id: CLASSICAL_RECIPIENT, label: 'ok\n# injected', kind: 'age' }])
    ).toThrow(CryptoProviderError);
    expect(() =>
      formatAgeRecipientsFile([{ id: CLASSICAL_RECIPIENT, label: 'ok\r# injected', kind: 'age' }])
    ).toThrow(CryptoProviderError);
    expect(() =>
      formatAgeRecipientsFile([{ id: CLASSICAL_RECIPIENT, label: 'ok\0bad', kind: 'age' }])
    ).toThrow(CryptoProviderError);

    // Reject #, whitespace, CR, LF, NUL in raw id
    await expect(
      writeRecipientsFile(recipientsPath, [
        { id: `${CLASSICAL_RECIPIENT} # injected`, kind: 'age' },
      ])
    ).rejects.toThrow(CryptoProviderError);
    await expect(
      writeRecipientsFile(recipientsPath, [
        { id: `${CLASSICAL_RECIPIENT}\n${PQ_RECIPIENT}`, kind: 'age' },
      ])
    ).rejects.toThrow(CryptoProviderError);

    // Serializes normalized lowercase ID even if uppercase input is passed
    expect(
      formatAgeRecipientsFile([{ id: CLASSICAL_RECIPIENT.toUpperCase(), label: 'laptop', kind: 'age' }])
    ).toBe(`${CLASSICAL_RECIPIENT} # laptop\n`);
  });

  it('writes and reads .age-recipients atomically and rejects empty or invalid lists', async () => {
    const dir = await makeTempDir();
    const recipientsPath = path.join(dir, '.age-recipients');

    await expect(writeRecipientsFile(recipientsPath, [])).rejects.toThrow(CryptoProviderError);
    await expect(
      writeRecipientsFile(recipientsPath, [{ id: 'bad-key', kind: 'unknown' }])
    ).rejects.toThrow(CryptoProviderError);

    await writeRecipientsFile(recipientsPath, [
      { id: PQ_RECIPIENT, label: 'recovery', kind: 'age-pq', isPostQuantum: true },
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);

    const readBack = await readRecipientsFile(recipientsPath);
    expect(readBack).toHaveLength(2);
    expect(readBack[0]).toMatchObject({ id: PQ_RECIPIENT, label: 'recovery', isPostQuantum: true });
    expect(readBack[1]).toMatchObject({ id: CLASSICAL_RECIPIENT, kind: 'age' });
  });

  it('zeroizes buffers in place', () => {
    const buf = new Uint8Array([1, 2, 3, 4, 5]);
    zeroizeBuffer(buf);
    expect(Array.from(buf)).toEqual([0, 0, 0, 0, 0]);
  });
});

describe('AgeCryptoProvider', () => {
  it('encrypts and decrypts classical and hybrid PQ recipients purely via stdin/stdout and zeroizes transient input', async () => {
    let seenEncryptInput: Uint8Array | undefined;
    const runner = createMockRunner({
      version: 'v1.3.0',
      onSpawn: async (_binary, args, options) => {
        if (args[0] === '--encrypt') {
          seenEncryptInput = options.stdin;
          expect(args).toEqual(['--encrypt', '-r', CLASSICAL_RECIPIENT, '-r', PQ_RECIPIENT]);
          const out = new Uint8Array(Buffer.concat([Buffer.from('CT:'), Buffer.from(options.stdin)]));
          return { exitCode: 0, stdout: out, stderr: '' };
        }
        expect(args).toEqual(['--decrypt', '-i', '/keys/identity.txt']);
        const pt = options.stdin.slice(3);
        return { exitCode: 0, stdout: pt, stderr: '' };
      },
    });

    const provider = new AgeCryptoProvider({
      runner,
      pluginDetector: async () => makePlugins(['yubikey']),
    });

    const plaintext = new Uint8Array(Buffer.from('super-secret-value'));
    const recipients = [
      parseAgeRecipient(CLASSICAL_RECIPIENT)!,
      parseAgeRecipient(PQ_RECIPIENT)!,
    ];

    const ciphertext = await provider.encrypt(plaintext, recipients);
    expect(provider.supportsPQ).toBe(true);
    // Transient plaintext buffer passed to spawn must be zeroized in finally.
    expect(Array.from(seenEncryptInput!)).toEqual(new Array(plaintext.byteLength).fill(0));
    // Caller's buffer must NOT be mutated.
    expect(Buffer.from(plaintext).toString('utf8')).toBe('super-secret-value');

    const decrypted = await provider.decrypt(ciphertext, {
      id: '/keys/identity.txt',
      label: 'Primary',
      provider: 'age',
    });
    expect(Buffer.from(decrypted).toString('utf8')).toBe('super-secret-value');
  });

  it('rejects PQ recipients when binary lacks PQ support and handles missing binaries', async () => {
    const oldAge = new AgeCryptoProvider({
      runner: createMockRunner({ binary: 'age', version: 'v1.2.1' }),
      pluginDetector: async () => makePlugins(),
    });
    await expect(
      oldAge.encrypt(new Uint8Array([1, 2, 3]), [parseAgeRecipient(PQ_RECIPIENT)!])
    ).rejects.toThrow(/age1pq1/);

    const missing = new AgeCryptoProvider({
      runner: createMockRunner({ missing: true }),
      pluginDetector: async () => makePlugins(),
    });
    await expect(
      missing.encrypt(new Uint8Array([1, 2, 3]), [parseAgeRecipient(CLASSICAL_RECIPIENT)!])
    ).rejects.toThrow(/age or rage/i);
    await expect(
      missing.decrypt(new Uint8Array([1, 2, 3]), { id: 'id.txt', label: 'id', provider: 'age' })
    ).rejects.toThrow(/age or rage/i);
  });

  it('does not cache missing binary state so subsequent detectBinary finds newly installed age', async () => {
    let installed = false;
    const enoent = Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    const runner: AgeCommandRunner = {
      exec: vi.fn(async (binary: string, args: string[]) => {
        if (!installed) {
          return { exitCode: 1, stdout: '', stderr: '', error: enoent };
        }
        if (binary === 'age' && args[0] === '--version') {
          return { exitCode: 0, stdout: 'v1.4.0\n', stderr: '' };
        }
        return { exitCode: 1, stdout: '', stderr: '', error: enoent };
      }),
      spawn: vi.fn(),
    };

    const provider = new AgeCryptoProvider({
      runner,
      pluginDetector: async () => makePlugins(),
    });

    expect(await provider.detectBinary()).toEqual({
      available: false,
      supportsPQ: false,
    });

    installed = true;
    expect(await provider.detectBinary()).toEqual({
      available: true,
      binary: 'age',
      version: '1.4.0',
      supportsPQ: true,
    });
  });

  it('falls back to rage binary when age is unavailable and requires v0.13+ for PQ', async () => {
    const rageOld = new AgeCryptoProvider({
      runner: createMockRunner({ binary: 'rage', version: '0.12.0' }),
      pluginDetector: async () => makePlugins(),
    });
    expect(await rageOld.detectBinary()).toEqual({
      available: true,
      binary: 'rage',
      version: '0.12.0',
      supportsPQ: false,
    });

    const provider = new AgeCryptoProvider({
      runner: createMockRunner({ binary: 'rage', version: '0.13.0' }),
      pluginDetector: async () => makePlugins(),
    });
    const info = await provider.detectBinary();
    expect(info).toEqual({
      available: true,
      binary: 'rage',
      version: '0.13.0',
      supportsPQ: true,
    });
  });

  it('uses encryptWithRecipientsFile (-R) and auto-switches to -R for large PQ recipient lists', async () => {
    const dir = await makeTempDir();
    const recipientsPath = path.join(dir, '.age-recipients');
    await writeRecipientsFile(recipientsPath, [
      { id: PQ_RECIPIENT, kind: 'age-pq', isPostQuantum: true },
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);

    const seenArgs: string[][] = [];
    const provider = new AgeCryptoProvider({
      runner: createMockRunner({
        version: 'v1.3.0',
        onSpawn: async (_bin, args, options) => {
          seenArgs.push([...args]);
          expect(args[0]).toBe('--encrypt');
          expect(args[1]).toBe('-R');
          return { exitCode: 0, stdout: Buffer.from(`CT:${options.stdin.byteLength}`), stderr: '' };
        },
      }),
      pluginDetector: async () => makePlugins(),
    });

    const ct = await provider.encryptWithRecipientsFile(Buffer.from('hello'), recipientsPath);
    expect(ct.byteLength).toBeGreaterThan(0);
    expect(seenArgs[0]).toEqual(['--encrypt', '-R', recipientsPath]);

    // Reject flag-like recipients file paths
    await expect(
      provider.encryptWithRecipientsFile(Buffer.from('hello'), '-bad')
    ).rejects.toThrow(CryptoProviderError);

    // 10 synthetic ~2000-char age1pq1 recipients exceed the 16 KB inline argv threshold -> auto -R
    const bigPq = `age1pq1${'q'.repeat(2000)}`;
    const manyRecipients = Array.from({ length: 10 }, (_, idx) => ({
      id: `${bigPq}${String(idx).padStart(4, 'p').replace(/1/g, 'q')}`,
      kind: 'age-pq' as const,
      isPostQuantum: true,
    }));
    await provider.encrypt(Buffer.from('bulk-secret'), manyRecipients);
    expect(seenArgs[1][0]).toBe('--encrypt');
    expect(seenArgs[1][1]).toBe('-R');
  });

  it('rejects unsafe identity args in decrypt() to prevent flag injection and argv key leaks', async () => {
    const dir = await makeTempDir();
    const pluginStubFile = path.join(dir, 'AGE-PLUGIN-YUBIKEY-stub.txt');
    await fs.writeFile(pluginStubFile, 'AGE-PLUGIN-YUBIKEY-1DUMMY\n', 'utf8');

    const provider = new AgeCryptoProvider({
      runner: createMockRunner(),
      pluginDetector: async () => makePlugins(['yubikey']),
    });

    const badIds = [
      '',
      '   ',
      '-',
      '--encrypt',
      '-i',
      'plugin:yubikey',
      'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQ',
      'AGE-PLUGIN-YUBIKEY-1INLINEONLY',
      'id\nwith-newline.txt',
      'id\rwith-cr.txt',
      'id\0with-nul.txt',
    ];

    for (const badId of badIds) {
      await expect(
        provider.decrypt(new Uint8Array([1, 2, 3]), { id: badId, label: 'bad', provider: 'age' }),
        `Expected decrypt reject for ${JSON.stringify(badId)}`
      ).rejects.toThrow(CryptoProviderError);
    }

    // Existing regular file on disk starting with AGE-PLUGIN- is allowed and dispatches to C2SP host
    const ct = await provider.encrypt(Buffer.from('ok'), [parseAgeRecipient(CLASSICAL_RECIPIENT)!]);
    const c2spMock = vi.fn(async () => new Uint8Array(Buffer.from('ok-c2sp', 'utf8')));
    const c2spProvider = new AgeCryptoProvider({
      runner: createMockRunner(),
      c2spDecryptor: c2spMock,
      pluginDetector: async () => makePlugins(['yubikey']),
    });
    const pt = await c2spProvider.decrypt(ct, {
      id: pluginStubFile,
      label: 'YubiKey stub',
      provider: 'age',
    });
    expect(c2spMock).toHaveBeenCalledWith(
      expect.objectContaining({ identityFilePath: pluginStubFile })
    );
    expect(Buffer.from(pt).toString('utf8')).toBe('ok-c2sp');
  });

  it('routes informational prompts serially, fails fast on interactive secret/confirm prompts, and zeroizes buffers', async () => {
    const dir = await makeTempDir();
    const stubPath = path.join(dir, 'yubikey-stub.txt');
    await fs.writeFile(stubPath, 'AGE-PLUGIN-YUBIKEY-1STUB\n', 'utf8');

    const capturedPrompts: AgePromptRequest[] = [];
    const partialStdout = new Uint8Array([9, 8, 7, 6]);

    // confirm rejected by promptHandler
    const provider = new AgeCryptoProvider({
      runner: createMockRunner({
        onSpawn: async (_bin, _args, options) => {
          options.onStderrLine?.('age-plugin-yubikey: Touch your YubiKey...');
          options.onStderrLine?.('age-plugin-yubikey: Continue decryption? (y/n)');
          return { exitCode: 0, stdout: partialStdout, stderr: '' };
        },
      }),
      useC2spForPlugins: false,
      promptHandler: async (req) => {
        capturedPrompts.push(req);
        if (req.kind === 'confirm') {
          return { accepted: false };
        }
        return { accepted: true };
      },
      pluginDetector: async () => makePlugins(['yubikey']),
    });

    await expect(
      provider.decrypt(new Uint8Array([1, 2, 3]), {
        id: stubPath,
        label: 'YubiKey',
        provider: 'age',
        plugin: 'yubikey',
      })
    ).rejects.toThrow(/cancelled|rejected/i);

    expect(capturedPrompts.map((p) => p.kind)).toEqual(['touch', 'confirm']);
    expect(Array.from(partialStdout)).toEqual([0, 0, 0, 0]);

    // request-secret must fail fast without discarding response.secret
    const secretStdout = new Uint8Array([1, 2, 3, 4]);
    const secretHandler = vi.fn(async () => ({ secret: '123456' }));
    let secretAborted = false;
    const secretProvider = new AgeCryptoProvider({
      runner: createMockRunner({
        onSpawn: async (_bin, _args, options) => {
          options.onStderrLine?.('age-plugin-yubikey: Enter PIN:');
          secretAborted = Boolean(options.signal?.aborted);
          return { exitCode: 0, stdout: secretStdout, stderr: '' };
        },
      }),
      useC2spForPlugins: false,
      promptHandler: secretHandler,
      pluginDetector: async () => makePlugins(['yubikey']),
    });
    await expect(
      secretProvider.decrypt(new Uint8Array([1, 2]), { id: stubPath, label: 'yk', provider: 'age' })
    ).rejects.toThrow(/Void Gatekeeper|C2SP|AGE_PASSPHRASE_FD/i);
    expect(secretAborted).toBe(true);
    expect(secretHandler).not.toHaveBeenCalled();
    expect(Array.from(secretStdout)).toEqual([0, 0, 0, 0]);

    // confirm accepted (cannot be answered over headless stderr) must also fail fast
    const confirmAcceptedStdout = new Uint8Array([5, 6, 7]);
    const confirmAcceptProvider = new AgeCryptoProvider({
      runner: createMockRunner({
        onSpawn: async (_bin, _args, options) => {
          options.onStderrLine?.('age-plugin-yubikey: Continue? (y/n)');
          return { exitCode: 0, stdout: confirmAcceptedStdout, stderr: '' };
        },
      }),
      useC2spForPlugins: false,
      promptHandler: async () => ({ accepted: true }),
      pluginDetector: async () => makePlugins(['yubikey']),
    });
    await expect(
      confirmAcceptProvider.decrypt(new Uint8Array([1, 2]), { id: stubPath, label: 'yk', provider: 'age' })
    ).rejects.toThrow(/Void Gatekeeper|C2SP|headless stderr/i);
    expect(Array.from(confirmAcceptedStdout)).toEqual([0, 0, 0]);

    // Serialized promptHandler ordering
    const order: string[] = [];
    const serialProvider = new AgeCryptoProvider({
      runner: createMockRunner({
        onSpawn: async (_bin, _args, options) => {
          options.onStderrLine?.('age-plugin-yubikey: Touch your YubiKey...');
          options.onStderrLine?.('age-plugin-yubikey: Using slot 1');
          return { exitCode: 0, stdout: new Uint8Array([42]), stderr: '' };
        },
      }),
      useC2spForPlugins: false,
      promptHandler: async (req) => {
        order.push(`start:${req.kind}`);
        if (req.kind === 'touch') {
          await new Promise((r) => setTimeout(r, 20));
        }
        order.push(`end:${req.kind}`);
        return { accepted: true };
      },
      pluginDetector: async () => makePlugins(['yubikey']),
    });
    await serialProvider.decrypt(new Uint8Array([1, 2]), { id: stubPath, label: 'yk', provider: 'age' });
    expect(order).toEqual(['start:touch', 'end:touch', 'start:msg', 'end:msg']);

    const timeoutStdout = new Uint8Array([5, 4, 3]);
    const timeoutProvider = new AgeCryptoProvider({
      runner: createMockRunner({
        onSpawn: async () => ({
          exitCode: 1,
          stdout: timeoutStdout,
          stderr: 'waiting for touch',
          timedOut: true,
        }),
      }),
      pluginDetector: async () => makePlugins(['yubikey']),
    });
    await expect(
      timeoutProvider.decrypt(new Uint8Array([1, 2]), { id: 'id.txt', label: 'id', provider: 'age' })
    ).rejects.toThrow(/timed out/i);
    expect(Array.from(timeoutStdout)).toEqual([0, 0, 0]);

    const controller = new AbortController();
    controller.abort();
    await expect(
      timeoutProvider.decrypt(
        new Uint8Array([1, 2]),
        { id: 'id.txt', label: 'id', provider: 'age' },
        { signal: controller.signal }
      )
    ).rejects.toThrow(/aborted/i);
  });

  it('lists only real file-backed identities and exposes detected plugins separately', async () => {
    const dir = await makeTempDir();
    const idPath = path.join(dir, 'identity.txt');
    const missingPath = path.join(dir, 'missing.txt');
    const stubPath = path.join(dir, 'age-plugin-yubikey-stub.txt');
    await fs.writeFile(idPath, 'AGE-SECRET-KEY-EXAMPLE\n', 'utf8');
    await fs.writeFile(stubPath, 'AGE-PLUGIN-YUBIKEY-1EXAMPLE\n', 'utf8');

    const provider = new AgeCryptoProvider({
      runner: createMockRunner(),
      identityPaths: [idPath, missingPath, '-flag'],
      pluginIdentities: [stubPath, 'AGE-PLUGIN-YUBIKEY-1INLINEONLY'],
      pluginDetector: async () => makePlugins(['yubikey', 'tpm']),
    });

    const identities = await provider.listIdentities();
    expect(identities.map((i) => i.id)).toEqual([idPath, stubPath]);
    expect(identities[1]).toMatchObject({ plugin: 'yubikey', isHardwareBacked: true });

    const plugins = await provider.listAvailablePlugins();
    expect(plugins.map((p) => p.name)).toEqual(['yubikey', 'tpm']);
  });

  it('reports binary, PQ capability, recipient redundancy, missing plugins, and severity-calibrated YubiKey PQ caveat', async () => {
    const dir = await makeTempDir();
    const recipientsPath = path.join(dir, '.age-recipients');

    // TPM recipient only (no YubiKey / age1tagpq1 recipient), YubiKey binary installed -> info severity
    await writeRecipientsFile(recipientsPath, [{ id: TPM_RECIPIENT, kind: 'age-plugin' }]);

    const singleProvider = new AgeCryptoProvider({
      runner: createMockRunner({ version: 'v1.3.0' }),
      recipientsFilePath: recipientsPath,
      pluginDetector: async () => makePlugins(['yubikey']),
    });

    const singleReport = await singleProvider.healthCheck();
    expect(singleReport.available).toBe(true);
    expect(singleReport.supportsPQ).toBe(true);

    const byId = new Map(singleReport.checks.map((c) => [c.id, c]));
    expect(byId.get('binary-availability')?.severity).toBe('pass');
    expect(byId.get('pq-capability')?.severity).toBe('pass');
    expect(byId.get('recipient-redundancy')?.severity).toBe('warn');
    expect(byId.get('recipients-pq')?.severity).toBe('warn');
    expect(byId.get('yubikey-pq-caveat')?.severity).toBe('info');
    expect(byId.get('yubikey-pq-caveat')?.message).toBe(YUBIKEY_PQ_CAVEAT);
    expect(byId.get('missing-plugin-tpm')?.severity).toBe('risk');
    expect(byId.get('missing-plugin-tpm')?.remediation).toContain('age-plugin-tpm');

    // With age1tagpq1 recipient configured -> caveat escalates to warn, recipients-pq passes
    await writeRecipientsFile(recipientsPath, [
      { id: TAG_PQ_RECIPIENT, kind: 'age-pq' },
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);
    const tagPqReport = await singleProvider.healthCheck();
    const tagPqById = new Map(tagPqReport.checks.map((c) => [c.id, c]));
    expect(tagPqById.get('yubikey-pq-caveat')?.severity).toBe('warn');
    expect(tagPqById.get('recipient-redundancy')?.severity).toBe('pass');
    expect(tagPqById.get('recipients-pq')?.severity).toBe('pass');

    // Multi-recipient including hybrid PQ (no YubiKey recipient) -> info severity
    await writeRecipientsFile(recipientsPath, [
      { id: PQ_RECIPIENT, kind: 'age-pq' },
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);
    const healthyReport = await singleProvider.healthCheck();
    const healthyById = new Map(healthyReport.checks.map((c) => [c.id, c]));
    expect(healthyById.get('recipient-redundancy')?.severity).toBe('pass');
    expect(healthyById.get('recipients-pq')?.severity).toBe('pass');
    expect(healthyById.get('yubikey-pq-caveat')?.severity).toBe('info');
  });

  it('bounds stdout/stderr and decodes split UTF-8 stderr cleanly in defaultSpawn()', async () => {
    // Exceeding maxStdoutBytes kills process and returns empty stdout
    const stdoutCapResult = await defaultSpawn(
      process.execPath,
      ['-e', "process.stdout.write(Buffer.alloc(4096, 0x41))"],
      { stdin: new Uint8Array(0), maxStdoutBytes: 512, killGraceMs: 100 }
    );
    expect(stdoutCapResult.outputLimitExceeded).toBe('stdout');
    expect(stdoutCapResult.stdout.byteLength).toBe(0);

    // Exceeding maxStderrBytes kills process and returns empty stdout
    const stderrCapResult = await defaultSpawn(
      process.execPath,
      ['-e', "process.stderr.write('x'.repeat(4096))"],
      { stdin: new Uint8Array(0), maxStderrBytes: 256, killGraceMs: 100 }
    );
    expect(stderrCapResult.outputLimitExceeded).toBe('stderr');
    expect(stderrCapResult.stdout.byteLength).toBe(0);

    // Multi-byte UTF-8 character split across two stderr chunks decodes cleanly
    const seenLines: string[] = [];
    const utf8Result = await defaultSpawn(
      process.execPath,
      [
        '-e',
        "const b = Buffer.from('touch \u2705\\n', 'utf8'); process.stderr.write(b.subarray(0, 7)); setTimeout(() => process.stderr.write(b.subarray(7)), 20);",
      ],
      {
        stdin: new Uint8Array(0),
        onStderrLine: (line) => seenLines.push(line),
      }
    );
    expect(utf8Result.exitCode).toBe(0);
    expect(seenLines).toEqual(['touch \u2705']);

    // Timeout triggers termination
    const timeoutResult = await defaultSpawn(
      process.execPath,
      ['-e', 'setTimeout(() => {}, 10000)'],
      { stdin: new Uint8Array(0), timeoutMs: 80, killGraceMs: 100 }
    );
    expect(timeoutResult.timedOut).toBe(true);
  });
});
