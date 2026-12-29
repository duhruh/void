import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { describe, it, expect, vi } from 'vitest';
import {
  assessSourceMigrationTouch,
  createEphemeralGpgBackupEnv,
  setMigrationDecTouchPolicy,
} from './migrationTouchManager';

describe('migrationTouchManager', () => {
  describe('assessSourceMigrationTouch', () => {
    it('returns direct strategy when no card is detected or dec is off', () => {
      const noCard = assessSourceMigrationTouch(null, 200);
      expect(noCard.recommendedStrategy).toBe('direct');
      expect(noCard.hardwareCardDetected).toBe(false);
      expect(noCard.estimatedTapsDirect).toBe(0);

      const offCard = assessSourceMigrationTouch(
        { dec: 'off', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
        200
      );
      expect(offCard.recommendedStrategy).toBe('direct');
      expect(offCard.hardwareCardDetected).toBe(true);
      expect(offCard.decPolicy).toBe('off');
      expect(offCard.estimatedTapsDirect).toBe(0);
    });

    it('returns cached-burst strategy when dec is cached or cached-fixed', () => {
      const cached = assessSourceMigrationTouch(
        { dec: 'cached', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
        150
      );
      expect(cached.recommendedStrategy).toBe('cached-burst');
      expect(cached.estimatedTapsAccelerated).toBe(5);
      expect(cached.isHardwareFixed).toBe(false);

      const cachedFixed = assessSourceMigrationTouch(
        { dec: 'cached-fixed', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
        1
      );
      expect(cachedFixed.recommendedStrategy).toBe('cached-burst');
      expect(cachedFixed.estimatedTapsAccelerated).toBe(1);
      expect(cachedFixed.isHardwareFixed).toBe(true);
    });

    it('returns auto-cache strategy when dec is on', () => {
      const withYkman = assessSourceMigrationTouch(
        { dec: 'on', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
        300
      );
      expect(withYkman.recommendedStrategy).toBe('auto-cache');
      expect(withYkman.canAutoCache).toBe(true);
      expect(withYkman.isHardwareFixed).toBe(false);
      expect(withYkman.estimatedTapsDirect).toBe(300);
      expect(withYkman.estimatedTapsAccelerated).toBe(10);

      const withoutYkman = assessSourceMigrationTouch(
        { dec: 'on', sig: 'on', aut: 'on', detected: true, ykmanAvailable: false },
        300
      );
      expect(withoutYkman.recommendedStrategy).toBe('auto-cache');
      expect(withoutYkman.estimatedTapsAccelerated).toBe(0);
      expect(withoutYkman.summary).toMatch(/scdaemon/i);
    });

    it('returns backup-key strategy when dec is hardware-locked fixed', () => {
      const fixed = assessSourceMigrationTouch(
        { dec: 'fixed', sig: 'fixed', aut: 'fixed', detected: true, ykmanAvailable: true },
        312
      );
      expect(fixed.recommendedStrategy).toBe('backup-key');
      expect(fixed.isHardwareFixed).toBe(true);
      expect(fixed.canAutoCache).toBe(false);
      expect(fixed.estimatedTapsDirect).toBe(312);
      expect(fixed.estimatedTapsAccelerated).toBe(0);
    });
  });

  describe('setMigrationDecTouchPolicy', () => {
    it('releases scdaemon, runs ykman set-touch, and re-primes scdaemon when adminPin is provided', async () => {
      const calls: Array<{ file: string; args: string[] }> = [];
      const execCommand = vi.fn(async (file: string, args: string[]) => {
        calls.push({ file, args });
        return { stdout: 'ok', stderr: '' };
      });

      const res = await setMigrationDecTouchPolicy('cached', { adminPin: '87654321' }, { execCommand });
      expect(res).toEqual({ ok: true, appliedPolicy: 'cached', method: 'ykman' });
      expect(calls).toEqual([
        { file: 'gpg-connect-agent', args: ['SCD KILLSCD', '/bye'] },
        {
          file: 'ykman',
          args: ['openpgp', 'keys', 'set-touch', 'dec', 'cached', '--admin-pin', '87654321', '--force'],
        },
        { file: 'gpg-connect-agent', args: ['SCD SERIALNO', '/bye'] },
      ]);
    });

    it('redacts adminPin from ykman errors and still re-primes scdaemon', async () => {
      const secretPin = '99887766';
      const execCommand = vi.fn(async (file: string, args: string[]) => {
        if (file === 'ykman') {
          throw Object.assign(new Error(`bad pin ${secretPin}`), {
            stderr: `Failed with --admin-pin ${secretPin}: wrong PIN`,
          });
        }
        return { stdout: '', stderr: '' };
      });

      const res = await setMigrationDecTouchPolicy('cached', { adminPin: secretPin }, { execCommand });
      expect(res.ok).toBe(false);
      expect(res.method).toBe('ykman');
      expect(res.error).not.toContain(secretPin);
      expect(res.error).toContain('[REDACTED]');
      expect(execCommand).toHaveBeenCalledWith('gpg-connect-agent', ['SCD SERIALNO', '/bye'], expect.any(Number));
    });

    it('rejects malformed adminPin before invoking any CLI', async () => {
      const execCommand = vi.fn();
      const short = await setMigrationDecTouchPolicy('cached', { adminPin: '123' }, { execCommand });
      expect(short.ok).toBe(false);
      const newline = await setMigrationDecTouchPolicy('on', { adminPin: '123456\n78' }, { execCommand });
      expect(newline.ok).toBe(false);
      expect(execCommand).not.toHaveBeenCalled();
    });

    it('falls back to scdaemon UIF-2 when ykman returns ENOENT for off/on', async () => {
      const execCommand = vi.fn(async (file: string) => {
        if (file === 'ykman') {
          throw Object.assign(new Error('spawn ykman ENOENT'), { code: 'ENOENT' });
        }
        return { stdout: 'OK', stderr: '' };
      });

      const offRes = await setMigrationDecTouchPolicy('off', { adminPin: '12345678' }, { execCommand });
      expect(offRes).toEqual({ ok: true, appliedPolicy: 'off', method: 'scdaemon' });
      expect(execCommand).toHaveBeenCalledWith(
        'gpg-connect-agent',
        ['SCD SETATTR UIF-2 %00%20', '/bye'],
        expect.any(Number)
      );

      const onRes = await setMigrationDecTouchPolicy('on', {}, { execCommand });
      expect(onRes).toEqual({ ok: true, appliedPolicy: 'on', method: 'scdaemon' });
      expect(execCommand).toHaveBeenCalledWith(
        'gpg-connect-agent',
        ['SCD SETATTR UIF-2 %01%20', '/bye'],
        expect.any(Number)
      );
    });

    it('rejects cached target without adminPin/ykman', async () => {
      const execCommand = vi.fn();
      const res = await setMigrationDecTouchPolicy('cached', {}, { execCommand });
      expect(res.ok).toBe(false);
      expect(res.method).toBe('scdaemon');
      expect(execCommand).not.toHaveBeenCalled();
    });
  });

  describe('createEphemeralGpgBackupEnv', () => {
    it('creates isolated GNUPGHOME, writes gpg-agent.conf, imports key, verifies sec/ssb, and cleans up', async () => {
      const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'void-test-eph-'));
      const execCommand = vi.fn(async (file: string, args: string[]) => {
        if (file === 'gpg' && args.includes('--list-secret-keys')) {
          return { stdout: 'sec:u:255:22:ABCDEF:1700000000:::\n', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      });

      try {
        const env = await createEphemeralGpgBackupEnv(
          '/path/to/backup.gpg',
          { pinentryProgram: '/usr/bin/pinentry-void' },
          { execCommand, tmpDir: tempRoot }
        );

        expect(env.gnupgHome.startsWith(tempRoot)).toBe(true);
        const conf = await fs.readFile(path.join(env.gnupgHome, 'gpg-agent.conf'), 'utf-8');
        expect(conf).toContain('default-cache-ttl 600');
        expect(conf).toContain('max-cache-ttl 600');
        expect(conf).toContain('pinentry-program /usr/bin/pinentry-void');

        expect(execCommand).toHaveBeenCalledWith(
          'gpg',
          ['--homedir', env.gnupgHome, '--batch', '--import', '/path/to/backup.gpg'],
          expect.any(Number)
        );

        await env.cleanup();
        expect(execCommand).toHaveBeenCalledWith(
          'gpgconf',
          ['--homedir', env.gnupgHome, '--kill', 'all'],
          expect.any(Number)
        );
        await expect(fs.access(env.gnupgHome)).rejects.toThrow();
      } finally {
        await fs.rm(tempRoot, { recursive: true, force: true });
      }
    });

    it('cleans up immediately and throws when imported file has no secret keys', async () => {
      const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'void-test-eph-fail-'));
      const execCommand = vi.fn(async (file: string, args: string[]) => {
        if (file === 'gpg' && args.includes('--list-secret-keys')) {
          return { stdout: '', stderr: '' };
        }
        return { stdout: '', stderr: '' };
      });

      try {
        await expect(
          createEphemeralGpgBackupEnv('/path/to/pub-only.asc', {}, { execCommand, tmpDir: tempRoot })
        ).rejects.toThrow(/secret key material/i);

        const remaining = await fs.readdir(tempRoot);
        expect(remaining).toHaveLength(0);
      } finally {
        await fs.rm(tempRoot, { recursive: true, force: true });
      }
    });
  });
});
