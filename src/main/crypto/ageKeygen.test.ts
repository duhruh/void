import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  detectAgeKeygenBinary,
  formatOfflineRecoveryKit,
  formatPrimaryKeyFile,
  generateAgePqKeypair,
  inspectIdentityFile,
  writeKeyFileAtomic,
  type AgeKeygenRunner,
} from './ageKeygen';

const SAMPLE_PQ_RECIPIENT =
  'age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
const SAMPLE_PQ_SECRET =
  'AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ';
const SAMPLE_CLASSICAL_RECIPIENT =
  'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
const SAMPLE_CLASSICAL_SECRET =
  'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ';

describe('ageKeygen', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  async function makeTempDir(): Promise<string> {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-age-keygen-test-'));
    tempDirs.push(dir);
    return dir;
  }

  describe('detectAgeKeygenBinary', () => {
    it('detects age-keygen first and falls back to rage-keygen', async () => {
      const runnerA: AgeKeygenRunner = vi.fn().mockResolvedValueOnce({
        exitCode: 0,
        stdout: 'v1.3.1\n',
        stderr: '',
      });
      expect(await detectAgeKeygenBinary({ runner: runnerA })).toEqual({
        available: true,
        binary: 'age-keygen',
      });

      const enoent = Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      const runnerB: AgeKeygenRunner = vi
        .fn()
        .mockResolvedValueOnce({ exitCode: 127, stdout: '', stderr: '', error: enoent })
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'rage-keygen 0.13.0\n', stderr: '' });
      expect(await detectAgeKeygenBinary({ runner: runnerB })).toEqual({
        available: true,
        binary: 'rage-keygen',
      });
    });

    it('returns unavailable when neither binary is found', async () => {
      const enoent = Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      const runner: AgeKeygenRunner = vi.fn().mockResolvedValue({
        exitCode: 127,
        stdout: '',
        stderr: '',
        error: enoent,
      });
      expect(await detectAgeKeygenBinary({ runner })).toEqual({ available: false });
    });
  });

  describe('generateAgePqKeypair', () => {
    it('runs age-keygen -pq and parses recipient and secret key', async () => {
      const runner: AgeKeygenRunner = vi
        .fn()
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'v1.3.1\n', stderr: '' })
        .mockResolvedValueOnce({
          exitCode: 0,
          stdout: `# created: 2026-12-23T00:00:00Z\n# public key: ${SAMPLE_PQ_RECIPIENT}\n${SAMPLE_PQ_SECRET}\n`,
          stderr: '',
        });

      const result = await generateAgePqKeypair({ runner });
      expect(runner).toHaveBeenNthCalledWith(2, 'age-keygen', ['-pq'], expect.any(Object));
      expect(result.recipient).toBe(SAMPLE_PQ_RECIPIENT);
      expect(result.secretKey).toBe(SAMPLE_PQ_SECRET);
      expect(result.createdAt).toBeTruthy();
    });

    it('rejects old age-keygen binaries that do not support -pq', async () => {
      const runner: AgeKeygenRunner = vi
        .fn()
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'v1.2.1\n', stderr: '' })
        .mockResolvedValueOnce({
          exitCode: 2,
          stdout: '',
          stderr: 'flag provided but not defined: -pq',
        });

      await expect(generateAgePqKeypair({ runner })).rejects.toThrow(/upgrade age to v1\.3\+/i);
    });

    it('rejects missing age-keygen with actionable message', async () => {
      const enoent = Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      const runner: AgeKeygenRunner = vi.fn().mockResolvedValue({
        exitCode: 127,
        stdout: '',
        stderr: '',
        error: enoent,
      });

      await expect(generateAgePqKeypair({ runner })).rejects.toThrow(/age-keygen was not found/i);
    });
  });

  describe('formatting and atomic write', () => {
    it('formats primary key and self-documenting offline recovery kit', () => {
      const primary = formatPrimaryKeyFile({
        recipient: SAMPLE_PQ_RECIPIENT,
        secretKey: SAMPLE_PQ_SECRET,
        vaultAlias: 'personal-pq\ninjected',
        createdAt: '2026-12-23T10:00:00Z',
      });
      expect(primary).toContain('# Void Primary Age PQ Identity Key (personal-pq injected)');
      expect(primary).toContain(`# public key: ${SAMPLE_PQ_RECIPIENT}`);
      expect(primary).toContain(SAMPLE_PQ_SECRET);

      const kit = formatOfflineRecoveryKit({
        recipient: SAMPLE_PQ_RECIPIENT,
        secretKey: SAMPLE_PQ_SECRET,
        vaultAlias: 'personal-pq',
        createdAt: '2026-12-23T10:00:00Z',
      });
      expect(kit).toContain('VOID OFFLINE RECOVERY KEY KIT (personal-pq)');
      expect(kit).toContain('STORE THIS FILE OFFLINE');
      expect(kit).toContain(`# public key: ${SAMPLE_PQ_RECIPIENT}`);
      expect(kit).toContain(SAMPLE_PQ_SECRET);
      expect(kit).toContain('age --decrypt -i <this-file>');
    });

    it('writes key file atomically with restrictive mode on POSIX', async () => {
      const dir = await makeTempDir();
      const target = path.join(dir, 'keys', 'primary.agekey');
      await writeKeyFileAtomic(
        target,
        formatPrimaryKeyFile({
          recipient: SAMPLE_PQ_RECIPIENT,
          secretKey: SAMPLE_PQ_SECRET,
        })
      );

      const saved = await fs.readFile(target, 'utf8');
      expect(saved).toContain(SAMPLE_PQ_SECRET);
      const entries = await fs.readdir(path.dirname(target));
      expect(entries).toEqual(['primary.agekey']);

      if (process.platform !== 'win32') {
        const stat = await fs.stat(target);
        expect(stat.mode & 0o777).toBe(0o600);
      }
    });
  });

  describe('inspectIdentityFile', () => {
    it('derives public recipients via age-keygen -y and never exposes secret keys or full paths', async () => {
      const dir = await makeTempDir();
      const filePath = path.join(dir, 'primary.agekey');
      await fs.writeFile(filePath, `${SAMPLE_PQ_SECRET}\n`, 'utf8');

      const runner: AgeKeygenRunner = vi
        .fn()
        .mockResolvedValueOnce({ exitCode: 0, stdout: 'v1.3.1\n', stderr: '' })
        .mockResolvedValueOnce({
          exitCode: 0,
          stdout: `${SAMPLE_PQ_RECIPIENT}\n`,
          stderr: '',
        });

      const result = await inspectIdentityFile(filePath, { runner });
      expect(result).toEqual({
        ok: true,
        fileName: 'primary.agekey',
        derivedRecipients: [SAMPLE_PQ_RECIPIENT],
        isPostQuantum: true,
        requiresInteractivePlugin: false,
      });
      expect(JSON.stringify(result)).not.toContain(SAMPLE_PQ_SECRET);
      expect(JSON.stringify(result)).not.toContain(dir);
    });

    it('falls back to # public key comment when age-keygen is unavailable', async () => {
      const dir = await makeTempDir();
      const filePath = path.join(dir, 'classical.txt');
      await fs.writeFile(
        filePath,
        `# public key: ${SAMPLE_CLASSICAL_RECIPIENT}\n${SAMPLE_CLASSICAL_SECRET}\n`,
        'utf8'
      );

      const enoent = Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      const runner: AgeKeygenRunner = vi.fn().mockResolvedValue({
        exitCode: 127,
        stdout: '',
        stderr: '',
        error: enoent,
      });

      const result = await inspectIdentityFile(filePath, { runner });
      expect(result).toEqual({
        ok: true,
        fileName: 'classical.txt',
        derivedRecipients: [SAMPLE_CLASSICAL_RECIPIENT],
        isPostQuantum: false,
        requiresInteractivePlugin: false,
      });
    });

    it('detects interactive hardware plugin stubs like YubiKey', async () => {
      const dir = await makeTempDir();
      const filePath = path.join(dir, 'yubikey-stub.txt');
      await fs.writeFile(
        filePath,
        [
          '# Serial: 12345678, Slot: 1',
          '# Recipient: age1yubikey1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
          `# public key: age1yubikey1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq`,
          'AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
        ].join('\n'),
        'utf8'
      );

      const result = await inspectIdentityFile(filePath);
      expect(result.ok).toBe(true);
      expect(result.pluginName).toBe('yubikey');
      expect(result.requiresInteractivePlugin).toBe(true);
      expect(result.derivedRecipients).toEqual([
        'age1yubikey1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq',
      ]);
    });

    it('rejects empty or invalid identity files cleanly', async () => {
      const dir = await makeTempDir();
      const filePath = path.join(dir, 'not-a-key.txt');
      await fs.writeFile(filePath, 'just some random text\n', 'utf8');

      const result = await inspectIdentityFile(filePath);
      expect(result.ok).toBe(false);
      expect(result.error).toMatch(/no valid age secret key/i);
    });
  });
});
