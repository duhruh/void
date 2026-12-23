import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CryptoProviderError } from '../core/errors';
import {
  AgeCryptoProvider,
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
const YUBIKEY_RECIPIENT = 'age1yubikey1q0examplekeymaterial123456';
const TPM_RECIPIENT = 'age1tpm1q0examplekeymaterial123456';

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

  it('detects PQ capability accurately from binary version and help text', () => {
    expect(supportsAgePQVersion('age', '1.2.1')).toBe(false);
    expect(supportsAgePQVersion('age', 'v1.3.0')).toBe(true);
    expect(supportsAgePQVersion('age', '1.3.1')).toBe(true);
    expect(supportsAgePQVersion('rage', '0.10.0')).toBe(false);
    expect(supportsAgePQVersion('rage', '0.12.0')).toBe(true);
    expect(supportsAgePQVersion('rage', '0.11.0', 'supports ML-KEM-768 hybrid recipients')).toBe(true);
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

  it('falls back to rage binary when age is unavailable', async () => {
    const provider = new AgeCryptoProvider({
      runner: createMockRunner({ binary: 'rage', version: '0.12.0' }),
      pluginDetector: async () => makePlugins(),
    });
    const info = await provider.detectBinary();
    expect(info).toEqual({
      available: true,
      binary: 'rage',
      version: '0.12.0',
      supportsPQ: true,
    });
  });

  it('routes plugin prompts to Gatekeeper handler and zeroizes partial stdout on reject/timeout/abort', async () => {
    const capturedPrompts: AgePromptRequest[] = [];
    const partialStdout = new Uint8Array([9, 8, 7, 6]);

    const provider = new AgeCryptoProvider({
      runner: createMockRunner({
        onSpawn: async (_bin, _args, options) => {
          options.onStderrLine?.('age-plugin-yubikey: Touch your YubiKey...');
          options.onStderrLine?.('age-plugin-yubikey: Continue decryption? (y/n)');
          return { exitCode: 0, stdout: partialStdout, stderr: '' };
        },
      }),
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
        id: 'AGE-PLUGIN-YUBIKEY-1ABC',
        label: 'YubiKey',
        provider: 'age',
        plugin: 'yubikey',
      })
    ).rejects.toThrow(/cancelled|rejected/i);

    expect(capturedPrompts.map((p) => p.kind)).toEqual(['touch', 'confirm']);
    expect(Array.from(partialStdout)).toEqual([0, 0, 0, 0]);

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

  it('lists configured identities and detected hardware plugins', async () => {
    const dir = await makeTempDir();
    const idPath = path.join(dir, 'identity.txt');
    const missingPath = path.join(dir, 'missing.txt');
    await fs.writeFile(idPath, 'AGE-SECRET-KEY-EXAMPLE\n', 'utf8');

    const provider = new AgeCryptoProvider({
      runner: createMockRunner(),
      identityPaths: [idPath, missingPath],
      pluginIdentities: ['AGE-PLUGIN-YUBIKEY-1EXAMPLE'],
      pluginDetector: async () => makePlugins(['yubikey', 'tpm']),
    });

    const identities = await provider.listIdentities();
    expect(identities.map((i) => i.id)).toEqual([
      idPath,
      'AGE-PLUGIN-YUBIKEY-1EXAMPLE',
      'plugin:yubikey',
      'plugin:tpm',
    ]);
    expect(identities[1]).toMatchObject({ plugin: 'yubikey', isHardwareBacked: true });
  });

  it('reports binary, PQ capability, recipient redundancy, missing plugins, and YubiKey PQ caveat in healthCheck()', async () => {
    const dir = await makeTempDir();
    const recipientsPath = path.join(dir, '.age-recipients');

    // Single classical recipient + TPM recipient without tpm binary, YubiKey installed.
    await writeRecipientsFile(recipientsPath, [
      { id: TPM_RECIPIENT, kind: 'age-plugin' },
    ]);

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
    expect(byId.get('yubikey-pq-caveat')?.severity).toBe('warn');
    expect(byId.get('yubikey-pq-caveat')?.message).toBe(YUBIKEY_PQ_CAVEAT);
    expect(byId.get('missing-plugin-tpm')?.severity).toBe('risk');
    expect(byId.get('missing-plugin-tpm')?.remediation).toContain('age-plugin-tpm');

    // Multi-recipient including hybrid PQ
    await writeRecipientsFile(recipientsPath, [
      { id: PQ_RECIPIENT, kind: 'age-pq' },
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);
    const healthyReport = await singleProvider.healthCheck();
    const healthyById = new Map(healthyReport.checks.map((c) => [c.id, c]));
    expect(healthyById.get('recipient-redundancy')?.severity).toBe('pass');
    expect(healthyById.get('recipients-pq')?.severity).toBe('pass');
  });
});
