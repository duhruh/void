import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  hardenGpgAgentTtl,
  patchGpgAgentTtlConf,
  setYubiKeyTouchPolicy,
} from './securityActions';

describe('securityActions', () => {
  describe('patchGpgAgentTtlConf', () => {
    it('adds hardened TTL directives when file is empty', () => {
      const res = patchGpgAgentTtlConf('');
      expect(res.changed).toBe(true);
      expect(res.defaultCacheTtl).toBe(60);
      expect(res.maxCacheTtl).toBe(300);
      expect(res.content).toContain('# Hardened by Void');
      expect(res.content).toContain('default-cache-ttl 60');
      expect(res.content).toContain('max-cache-ttl 300');
    });

    it('strips UTF-8 BOM, preserves CRLF and pinentry-program', () => {
      const existing =
        '\uFEFF# Managed by Void\r\npinentry-program C:\\Void\\pinentry-void.exe\r\ndefault-cache-ttl 600\r\n';
      const res = patchGpgAgentTtlConf(existing);
      expect(res.changed).toBe(true);
      expect(res.content.startsWith('\uFEFF')).toBe(false);
      expect(res.content).toContain('pinentry-program C:\\Void\\pinentry-void.exe');
      expect(res.content).toContain('default-cache-ttl 60');
      expect(res.content).toContain('max-cache-ttl 300');
      expect(res.content).toContain('\r\n');
    });

    it('never loosens already-stricter user settings', () => {
      const existing = 'default-cache-ttl 30\nmax-cache-ttl 120\n';
      const res = patchGpgAgentTtlConf(existing);
      expect(res.changed).toBe(false);
      expect(res.defaultCacheTtl).toBe(30);
      expect(res.maxCacheTtl).toBe(120);
      expect(res.content).toBe(existing);
    });

    it('clamps default-cache-ttl when max-cache-ttl is stricter than target default', () => {
      const existing = 'default-cache-ttl 900\nmax-cache-ttl 45\n';
      const res = patchGpgAgentTtlConf(existing);
      expect(res.changed).toBe(true);
      expect(res.defaultCacheTtl).toBe(45);
      expect(res.maxCacheTtl).toBe(45);
      expect(res.content).toContain('default-cache-ttl 45');
      expect(res.content).toContain('max-cache-ttl 45');
    });

    it('deduplicates active duplicate directives', () => {
      const existing = 'default-cache-ttl 600\ndefault-cache-ttl 900\nmax-cache-ttl 7200\n';
      const res = patchGpgAgentTtlConf(existing);
      expect(res.changed).toBe(true);
      const matches = res.content.match(/^default-cache-ttl\s+/gm) || [];
      expect(matches).toHaveLength(1);
      expect(res.content).toContain('default-cache-ttl 60');
      expect(res.content).toContain('max-cache-ttl 300');
    });
  });

  describe('hardenGpgAgentTtl', () => {
    let tmpDir: string;

    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-gpg-ttl-'));
    });

    afterEach(() => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('writes hardened config, validates with gpg-agent, and reloads gpg-agent', async () => {
      const confPath = path.join(tmpDir, 'gpg-agent.conf');
      fs.writeFileSync(confPath, 'pinentry-program /usr/bin/pinentry-void\n', 'utf-8');

      const execCommand = vi.fn().mockResolvedValue({ stdout: '', stderr: '' });
      const res = await hardenGpgAgentTtl({
        homedirOverride: tmpDir,
        execCommand,
      });

      expect(res.ok).toBe(true);
      expect(res.changed).toBe(true);
      expect(res.reloaded).toBe(true);
      expect(res.defaultCacheTtl).toBe(60);
      expect(res.maxCacheTtl).toBe(300);
      const updated = fs.readFileSync(confPath, 'utf-8');
      expect(updated).toContain('pinentry-program /usr/bin/pinentry-void');
      expect(updated).toContain('default-cache-ttl 60');
      expect(updated).toContain('max-cache-ttl 300');
      expect(execCommand).toHaveBeenCalledWith('gpg-agent', ['--gpgconf-test']);
      expect(execCommand).toHaveBeenCalledWith('gpgconf', ['--reload', 'gpg-agent']);
    });

    it('rolls back immediately if gpg-agent --gpgconf-test fails', async () => {
      const confPath = path.join(tmpDir, 'gpg-agent.conf');
      const original = 'default-cache-ttl 600\n';
      fs.writeFileSync(confPath, original, 'utf-8');

      const execCommand = vi.fn().mockRejectedValue({ stderr: 'invalid option line' });
      const res = await hardenGpgAgentTtl({
        homedirOverride: tmpDir,
        execCommand,
      });

      expect(res.ok).toBe(false);
      expect(res.changed).toBe(false);
      expect(res.error).toContain('invalid option line');
      expect(fs.readFileSync(confPath, 'utf-8')).toBe(original);
    });

    it('returns clean error when gpgconf is unavailable', async () => {
      const execCommand = vi.fn().mockRejectedValue(new Error('ENOENT'));
      const res = await hardenGpgAgentTtl({ execCommand });
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(/gpgconf/i);
    });
  });

  describe('setYubiKeyTouchPolicy', () => {
    it('rejects invalid slot, invalid policy, and malformed admin PIN', async () => {
      const execCommand = vi.fn();
      expect(
        (await setYubiKeyTouchPolicy({ slot: 'bad' as any, policy: 'on', adminPin: '12345678' }, { execCommand })).ok
      ).toBe(false);
      expect(
        (await setYubiKeyTouchPolicy({ slot: 'dec', policy: 'off' as any, adminPin: '12345678' }, { execCommand })).ok
      ).toBe(false);
      expect(
        (await setYubiKeyTouchPolicy({ slot: 'dec', policy: 'on', adminPin: '123' }, { execCommand })).ok
      ).toBe(false);
      expect(
        (await setYubiKeyTouchPolicy({ slot: 'dec', policy: 'on', adminPin: '123456\n78' }, { execCommand })).ok
      ).toBe(false);
      expect(execCommand).not.toHaveBeenCalled();
    });

    it('executes ykman openpgp keys set-touch with safe argument array', async () => {
      const execCommand = vi.fn().mockResolvedValue({ stdout: 'ok', stderr: '' });
      const res = await setYubiKeyTouchPolicy(
        { policy: 'fixed', adminPin: '87654321', slot: 'dec' },
        { execCommand }
      );
      expect(res.ok).toBe(true);
      expect(res.slot).toBe('dec');
      expect(res.policy).toBe('fixed');
      expect(execCommand).toHaveBeenCalledWith('ykman', [
        'openpgp',
        'keys',
        'set-touch',
        'dec',
        'fixed',
        '--admin-pin',
        '87654321',
        '--force',
      ]);
    });

    it('scrubs admin PIN from returned error message', async () => {
      const secretPin = '99887766';
      const execCommand = vi.fn().mockRejectedValue({
        stderr: `Error: command failed with pin ${secretPin}`,
      });
      const res = await setYubiKeyTouchPolicy(
        { policy: 'on', adminPin: secretPin },
        { execCommand }
      );
      expect(res.ok).toBe(false);
      expect(res.error).not.toContain(secretPin);
      expect(res.error).toContain('[REDACTED]');
    });
  });
});
