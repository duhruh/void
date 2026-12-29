import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, it, expect, vi } from 'vitest';
import {
  addGitHubDeployKeyViaGh,
  buildGitSshCommand,
  checkGhCliStatus,
  deriveAliasFromRemoteUrl,
  ensureVaultSshKey,
  parseGitHubRemote,
  sanitizeSshKeyId,
  validateRemoteUrl,
} from './sshKeyManager';

describe('sshKeyManager', () => {
  it('sanitizes key IDs and rejects empty ones', () => {
    expect(sanitizeSshKeyId('My Personal Vault!')).toBe('my-personal-vault');
    expect(() => sanitizeSshKeyId('   ')).toThrow();
  });

  it('builds a safe GIT_SSH_COMMAND with forward slashes and IdentitiesOnly', () => {
    const cmd = buildGitSshCommand('C:\\Users\\Test\\AppData\\void\\ssh\\personal_ed25519');
    expect(cmd).toBe(
      'ssh -i "C:/Users/Test/AppData/void/ssh/personal_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new'
    );
    expect(() => buildGitSshCommand('bad;rm -rf /')).toThrow(/unsafe/i);
    expect(() => buildGitSshCommand('bad\nkey')).toThrow(/unsafe/i);
  });

  it('parses GitHub SSH and HTTPS remote URLs and returns null for other hosts', () => {
    expect(parseGitHubRemote('git@github.com:duhruh/my-vault.git')).toEqual({
      owner: 'duhruh',
      repo: 'my-vault',
      sshUrl: 'git@github.com:duhruh/my-vault.git',
      deployKeysUrl: 'https://github.com/duhruh/my-vault/settings/keys/new',
    });
    expect(parseGitHubRemote('https://github.com/duhruh/my-vault')).toEqual({
      owner: 'duhruh',
      repo: 'my-vault',
      sshUrl: 'git@github.com:duhruh/my-vault.git',
      deployKeysUrl: 'https://github.com/duhruh/my-vault/settings/keys/new',
    });
    expect(parseGitHubRemote('ssh://git@github.com:22/duhruh/my-vault.git')).toEqual({
      owner: 'duhruh',
      repo: 'my-vault',
      sshUrl: 'git@github.com:duhruh/my-vault.git',
      deployKeysUrl: 'https://github.com/duhruh/my-vault/settings/keys/new',
    });
    expect(parseGitHubRemote('git@gitlab.com:duhruh/my-vault.git')).toBeNull();
  });

  it('derives clean aliases and rejects embedded HTTP credentials', () => {
    expect(deriveAliasFromRemoteUrl('git@github.com:duhruh/My_Vault.git')).toBe('my_vault');
    expect(deriveAliasFromRemoteUrl('https://github.com/duhruh/work-secrets/')).toBe('work-secrets');
    expect(() => validateRemoteUrl('https://user:token@github.com/u/r.git')).toThrow(/credentials/i);
    expect(() => validateRemoteUrl('git@github.com:u/r.git\n--evil')).toThrow(/control/i);
    expect(() => validateRemoteUrl('--upload-pack=evil')).toThrow(/start with/i);
    expect(validateRemoteUrl('git@github.com:u/r.git')).toBe('git@github.com:u/r.git');
  });

  it('generates and reuses an isolated per-vault Ed25519 SSH keypair', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-ssh-test-'));
    try {
      const first = await ensureVaultSshKey({
        userDataDir: tmpDir,
        keyId: 'personal',
        label: 'void-test',
      });
      expect(first.created).toBe(true);
      expect(first.algorithm).toBe('ed25519');
      expect(first.publicKey).toMatch(/^ssh-ed25519 /);
      expect(first.fingerprint).toMatch(/^SHA256:/);
      expect(fs.existsSync(first.keyPath)).toBe(true);
      expect(fs.existsSync(first.publicKeyPath)).toBe(true);

      const second = await ensureVaultSshKey({
        userDataDir: tmpDir,
        keyId: 'personal',
      });
      expect(second.created).toBe(false);
      expect(second.publicKey).toBe(first.publicKey);
      expect(second.fingerprint).toBe(first.fingerprint);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('checks gh CLI status and adds repo-scoped deploy keys with --allow-write', async () => {
    const runCommand = vi
      .fn()
      .mockResolvedValueOnce({ stdout: 'gh version 2.92.0\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({
        stdout: 'github.com\n  ✓ Logged in to github.com account duhruh (keyring)\n',
        stderr: '',
        exitCode: 0,
      });

    const status = await checkGhCliStatus({ runCommand });
    expect(status).toEqual({ available: true, authenticated: true, username: 'duhruh' });

    const deployRun = vi.fn().mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 });
    const res = await addGitHubDeployKeyViaGh(
      {
        remoteUrl: 'git@github.com:duhruh/vault.git',
        publicKeyPath: '/tmp/personal_ed25519.pub',
        title: 'Void Personal Vault',
      },
      {
        runCommand: deployRun,
        existsSync: () => true,
      }
    );
    expect(res.ok).toBe(true);
    expect(deployRun).toHaveBeenCalledWith(
      'gh',
      [
        'repo',
        'deploy-key',
        'add',
        '/tmp/personal_ed25519.pub',
        '-R',
        'duhruh/vault',
        '--title',
        'Void Personal Vault',
        '--allow-write',
      ],
      expect.any(Object)
    );
  });

  it('handles already-in-use deploy key errors gracefully', async () => {
    const res = await addGitHubDeployKeyViaGh(
      {
        remoteUrl: 'https://github.com/duhruh/vault.git',
        publicKeyPath: '/tmp/personal_ed25519.pub',
      },
      {
        runCommand: vi.fn().mockResolvedValueOnce({
          stdout: '',
          stderr: 'HTTP 422: key is already in use',
          exitCode: 1,
        }),
        existsSync: () => true,
      }
    );
    expect(res.ok).toBe(false);
    expect(res.alreadyExists).toBe(true);
    expect(res.deployKeysUrl).toBe('https://github.com/duhruh/vault/settings/keys/new');
  });
});
