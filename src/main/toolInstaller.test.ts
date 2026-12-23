import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  ensureManagedBinOnPath,
  getToolCatalog,
  getToolDownloadUrl,
  getVoidManagedBinDir,
  installTool,
  isInstallableToolId,
  refreshProcessPath,
  refreshWindowsProcessPath,
  selectGithubReleaseAsset,
  type GitHubReleaseAsset,
} from './toolInstaller';

function makeAssets(names: string[]): GitHubReleaseAsset[] {
  return names.map((name) => ({
    name,
    browser_download_url: `https://github.com/example/repo/releases/download/v1.0.0/${name}`,
  }));
}

describe('toolInstaller', () => {
  const origPath = process.env.PATH;

  afterEach(() => {
    process.env.PATH = origPath;
    vi.restoreAllMocks();
  });

  it('validates allowlisted tool IDs', () => {
    expect(isInstallableToolId('age')).toBe(true);
    expect(isInstallableToolId('age-plugin-yubikey')).toBe(true);
    expect(isInstallableToolId('ykman')).toBe(true);
    expect(isInstallableToolId('jj')).toBe(true);
    expect(isInstallableToolId('gnupg')).toBe(true);
    expect(isInstallableToolId('rm -rf /')).toBe(false);
    expect(isInstallableToolId('')).toBe(false);
    expect(isInstallableToolId(null)).toBe(false);
  });

  it('returns platform-aware download URLs and catalog entries', () => {
    expect(getToolDownloadUrl('gnupg', 'win32')).toBe('https://www.gpg4win.org/download.html');
    expect(getToolDownloadUrl('gnupg', 'darwin')).toBe('https://gpgtools.org/');
    expect(getToolDownloadUrl('gnupg', 'linux')).toBe('https://gnupg.org/download/');
    expect(getToolDownloadUrl('ykman', 'win32')).toBe(
      'https://www.yubico.com/support/download/yubikey-manager/'
    );
    const catalog = getToolCatalog('win32');
    expect(catalog.find((t) => t.id === 'gnupg')?.downloadUrl).toBe(
      'https://www.gpg4win.org/download.html'
    );
  });

  describe('selectGithubReleaseAsset', () => {
    it('matches real FiloSottile/age assets and excludes .proof and source archives', () => {
      const assets = makeAssets([
        'age-v1.4.0-darwin-amd64.tar.gz',
        'age-v1.4.0-darwin-amd64.tar.gz.proof',
        'age-v1.4.0-darwin-arm64.tar.gz',
        'age-v1.4.0-darwin-arm64.tar.gz.proof',
        'age-v1.4.0-linux-amd64.tar.gz',
        'age-v1.4.0-linux-arm64.tar.gz',
        'age-v1.4.0-source.tar.gz',
        'age-v1.4.0-windows-amd64.zip',
        'age-v1.4.0-windows-amd64.zip.proof',
        'age-v1.4.0-windows-arm64.zip',
      ]);

      expect(selectGithubReleaseAsset(assets, 'win32', 'x64')?.name).toBe(
        'age-v1.4.0-windows-amd64.zip'
      );
      expect(selectGithubReleaseAsset(assets, 'win32', 'arm64')?.name).toBe(
        'age-v1.4.0-windows-arm64.zip'
      );
      expect(selectGithubReleaseAsset(assets, 'darwin', 'arm64')?.name).toBe(
        'age-v1.4.0-darwin-arm64.tar.gz'
      );
      expect(selectGithubReleaseAsset(assets, 'linux', 'x64')?.name).toBe(
        'age-v1.4.0-linux-amd64.tar.gz'
      );
    });

    it('matches real str4d/age-plugin-yubikey assets and excludes .deb packages', () => {
      const assets = makeAssets([
        'age-plugin-yubikey-v0.6.0-arm64-darwin.tar.gz',
        'age-plugin-yubikey-v0.6.0-arm64-linux.tar.gz',
        'age-plugin-yubikey-v0.6.0-arm64-windows.zip',
        'age-plugin-yubikey-v0.6.0-x86_64-darwin.tar.gz',
        'age-plugin-yubikey-v0.6.0-x86_64-linux.tar.gz',
        'age-plugin-yubikey-v0.6.0-x86_64-windows.zip',
        'age-plugin-yubikey_0.6.0-1_amd64.deb',
      ]);

      expect(selectGithubReleaseAsset(assets, 'win32', 'x64')?.name).toBe(
        'age-plugin-yubikey-v0.6.0-x86_64-windows.zip'
      );
      expect(selectGithubReleaseAsset(assets, 'linux', 'arm64')?.name).toBe(
        'age-plugin-yubikey-v0.6.0-arm64-linux.tar.gz'
      );
      expect(selectGithubReleaseAsset(assets, 'darwin', 'x64')?.name).toBe(
        'age-plugin-yubikey-v0.6.0-x86_64-darwin.tar.gz'
      );
    });

    it('matches real olastor/age-plugin-fido2-hmac assets', () => {
      const assets = makeAssets([
        'age-plugin-fido2-hmac-v0.6.0-linux-amd64.tar.gz',
        'age-plugin-fido2-hmac-v0.6.0-windows-amd64.zip',
      ]);

      expect(selectGithubReleaseAsset(assets, 'win32', 'x64')?.name).toBe(
        'age-plugin-fido2-hmac-v0.6.0-windows-amd64.zip'
      );
      expect(selectGithubReleaseAsset(assets, 'linux', 'x64')?.name).toBe(
        'age-plugin-fido2-hmac-v0.6.0-linux-amd64.tar.gz'
      );
      expect(selectGithubReleaseAsset(assets, 'darwin', 'arm64')).toBeNull();
    });

    it('matches real Foxboron/age-plugin-tpm assets and returns null on windows', () => {
      const assets = makeAssets([
        'age-plugin-tpm-v1.1.0-linux-amd64.tar.gz',
        'age-plugin-tpm-v1.1.0-linux-arm.tar.gz',
        'age-plugin-tpm-v1.1.0-linux-arm64.tar.gz',
      ]);

      expect(selectGithubReleaseAsset(assets, 'linux', 'x64')?.name).toBe(
        'age-plugin-tpm-v1.1.0-linux-amd64.tar.gz'
      );
      expect(selectGithubReleaseAsset(assets, 'win32', 'x64')).toBeNull();
    });

    it('matches real remko/age-plugin-se universal macOS zip and excludes .apk', () => {
      const assets = makeAssets([
        'age-plugin-se-0.3.0-r0-aarch64.apk',
        'age-plugin-se-0.3.0-r0-x86_64.apk',
        'age-plugin-se-v0.3.0-aarch64-linux.tgz',
        'age-plugin-se-v0.3.0-amd64-windows.zip',
        'age-plugin-se-v0.3.0-macos.zip',
        'age-plugin-se-v0.3.0-x86_64-linux.tgz',
      ]);

      expect(selectGithubReleaseAsset(assets, 'darwin', 'arm64')?.name).toBe(
        'age-plugin-se-v0.3.0-macos.zip'
      );
      expect(selectGithubReleaseAsset(assets, 'darwin', 'x64')?.name).toBe(
        'age-plugin-se-v0.3.0-macos.zip'
      );
    });

    it('matches real jj-vcs/jj assets and excludes docs html tarball', () => {
      const assets = makeAssets([
        'jj-v0.48.0-aarch64-apple-darwin.tar.gz',
        'jj-v0.48.0-aarch64-pc-windows-msvc.zip',
        'jj-v0.48.0-aarch64-unknown-linux-musl.tar.gz',
        'jj-v0.48.0-docs-html.tar.gz',
        'jj-v0.48.0-x86_64-apple-darwin.tar.gz',
        'jj-v0.48.0-x86_64-pc-windows-msvc.zip',
        'jj-v0.48.0-x86_64-unknown-linux-musl.tar.gz',
      ]);

      expect(selectGithubReleaseAsset(assets, 'win32', 'x64')?.name).toBe(
        'jj-v0.48.0-x86_64-pc-windows-msvc.zip'
      );
      expect(selectGithubReleaseAsset(assets, 'darwin', 'arm64')?.name).toBe(
        'jj-v0.48.0-aarch64-apple-darwin.tar.gz'
      );
      expect(selectGithubReleaseAsset(assets, 'linux', 'x64')?.name).toBe(
        'jj-v0.48.0-x86_64-unknown-linux-musl.tar.gz'
      );
    });
  });

  it('prepends managed bin directory to PATH without duplicates', () => {
    const binDir = getVoidManagedBinDir('win32');
    process.env.PATH = `C:\\Windows\\System32;${binDir.toUpperCase()};C:\\Windows\\System32`;
    const result = ensureManagedBinOnPath('win32');
    expect(result).toBe(binDir);
    const parts = (process.env.PATH || '').split(';');
    expect(parts[0]).toBe(binDir);
    expect(parts).toHaveLength(2);
  });

  describe('installTool', () => {
    let tmpBinDir: string;

    beforeEach(() => {
      tmpBinDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-tool-test-'));
    });

    afterEach(() => {
      fs.rmSync(tmpBinDir, { recursive: true, force: true });
    });

    it('rejects unknown tool IDs without invoking exec or fetch', async () => {
      const execCommand = vi.fn();
      const fetchMock = vi.fn();
      const res = await installTool('not-a-tool' as any, {
        execCommand,
        fetch: fetchMock as any,
      });
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(/Unknown or unsupported/i);
      expect(execCommand).not.toHaveBeenCalled();
      expect(fetchMock).not.toHaveBeenCalled();
    });

    it('installs age from GitHub Release into managed binDir including extraBinaries', async () => {
      const mockFetch = vi
        .fn()
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            tag_name: 'v1.4.0',
            assets: [
              {
                name: 'age-v1.4.0-windows-amd64.zip',
                browser_download_url:
                  'https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-windows-amd64.zip',
              },
            ],
          }),
        })
        .mockResolvedValueOnce({
          ok: true,
          arrayBuffer: async () => new Uint8Array([80, 75, 3, 4]).buffer,
        });

      const execCommand = vi.fn().mockImplementation(async (_file: string, args: string[]) => {
        // Simulate archive extraction creating age/age.exe and age/age-keygen.exe
        const cmd = args.join(' ');
        const match = cmd.match(/-DestinationPath '([^']+)'/);
        if (match) {
          const nested = path.join(match[1], 'age');
          fs.mkdirSync(nested, { recursive: true });
          fs.writeFileSync(path.join(nested, 'age.exe'), 'fake-age');
          fs.writeFileSync(path.join(nested, 'age-keygen.exe'), 'fake-keygen');
        }
        return { stdout: '', stderr: '' };
      });

      const res = await installTool('age', {
        platform: 'win32',
        arch: 'x64',
        binDir: tmpBinDir,
        fetch: mockFetch as any,
        execCommand,
      });

      expect(res.ok).toBe(true);
      expect(res.method).toBe('github-release');
      expect(res.version).toBe('v1.4.0');
      expect(fs.existsSync(path.join(tmpBinDir, 'age.exe'))).toBe(true);
      expect(fs.existsSync(path.join(tmpBinDir, 'age-keygen.exe'))).toBe(true);
    });

    it('returns fallbackUrl when no prebuilt GitHub asset matches platform', async () => {
      const mockFetch = vi.fn().mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          tag_name: 'v1.1.0',
          assets: [
            {
              name: 'age-plugin-tpm-v1.1.0-linux-amd64.tar.gz',
              browser_download_url:
                'https://github.com/Foxboron/age-plugin-tpm/releases/download/v1.1.0/age-plugin-tpm-v1.1.0-linux-amd64.tar.gz',
            },
          ],
        }),
      });

      const res = await installTool('age-plugin-tpm', {
        platform: 'win32',
        arch: 'x64',
        binDir: tmpBinDir,
        fetch: mockFetch as any,
        execCommand: vi.fn(),
      });

      expect(res.ok).toBe(false);
      expect(res.fallbackUrl).toBe('https://github.com/Foxboron/age-plugin-tpm/releases/latest');
      expect(res.error).toMatch(/No prebuilt binary/i);
    });

    it('installs ykman via winget on Windows and returns fallbackUrl on failure', async () => {
      const okExec = vi.fn().mockResolvedValue({ stdout: '', stderr: '' });
      const okRes = await installTool('ykman', {
        platform: 'win32',
        execCommand: okExec,
      });
      expect(okRes.ok).toBe(true);
      expect(okRes.method).toBe('winget');
      expect(okExec).toHaveBeenCalledWith(
        'winget',
        [
          'install',
          '--exact',
          '--id',
          'Yubico.YubiKeyManagerCLI',
          '--accept-package-agreements',
          '--accept-source-agreements',
          '--silent',
        ],
        expect.any(Number)
      );

      const failExec = vi.fn().mockRejectedValue(new Error('winget not found'));
      const failRes = await installTool('ykman', {
        platform: 'win32',
        execCommand: failExec,
      });
      expect(failRes.ok).toBe(false);
      expect(failRes.fallbackUrl).toBe('https://www.yubico.com/support/download/yubikey-manager/');
    });

    it('uses Homebrew on macOS for GitHub-hosted tools when brew is available', async () => {
      const execCommand = vi.fn().mockImplementation(async (file: string, args: string[]) => {
        if (file === 'brew' && args[0] === '--version') return { stdout: 'Homebrew 4.0', stderr: '' };
        if (file === 'brew' && args[0] === 'list') throw new Error('not installed');
        if (file === 'brew' && args[0] === 'install') return { stdout: 'ok', stderr: '' };
        throw new Error(`unexpected call: ${file} ${args.join(' ')}`);
      });

      const res = await installTool('age-plugin-se', {
        platform: 'darwin',
        arch: 'arm64',
        execCommand,
        fetch: vi.fn() as any,
      });
      expect(res.ok).toBe(true);
      expect(res.method).toBe('brew');
      expect(execCommand).toHaveBeenCalledWith('brew', ['install', 'age-plugin-se'], expect.any(Number));
    });

    it('rejects unsupported platform tools immediately', async () => {
      const res = await installTool('age-plugin-se', {
        platform: 'win32',
        arch: 'x64',
        execCommand: vi.fn(),
        fetch: vi.fn() as any,
      });
      expect(res.ok).toBe(false);
      expect(res.error).toMatch(/not supported on win32/i);
      expect(res.fallbackUrl).toBe('https://github.com/remko/age-plugin-se/releases/latest');
    });
  });

  describe('refreshWindowsProcessPath & refreshProcessPath', () => {
    const origLocalAppData = process.env.LOCALAPPDATA;
    const origProgramFiles = process.env.ProgramFiles;
    const origProgramFilesX86 = process.env['ProgramFiles(x86)'];

    afterEach(() => {
      if (origLocalAppData === undefined) delete process.env.LOCALAPPDATA;
      else process.env.LOCALAPPDATA = origLocalAppData;
      if (origProgramFiles === undefined) delete process.env.ProgramFiles;
      else process.env.ProgramFiles = origProgramFiles;
      if (origProgramFilesX86 === undefined) delete process.env['ProgramFiles(x86)'];
      else process.env['ProgramFiles(x86)'] = origProgramFilesX86;
    });

    it('merges Machine + User registry PATH entries, expands %VAR%, keeps managedBin first, and deduplicates case-insensitively', async () => {
      process.env.LOCALAPPDATA = 'C:\\Users\\Test\\AppData\\Local';
      process.env.ProgramFiles = 'C:\\Program Files';
      process.env['ProgramFiles(x86)'] = 'C:\\Program Files (x86)';
      process.env.PATH = 'C:\\Windows\\System32;c:\\program files\\yubico\\yubikey manager cli\\';

      const managedBin = getVoidManagedBinDir('win32');
      const execCommand = vi.fn().mockResolvedValue({
        stdout:
          'C:\\Program Files\\Yubico\\YubiKey Manager CLI\\;%LOCALAPPDATA%\\Microsoft\\WinGet\\Links;%UNKNOWN_VAR%\\bin\r\n',
        stderr: '',
      });

      await refreshWindowsProcessPath(execCommand, 'win32', {
        existsSync: () => false,
      });

      expect(execCommand).toHaveBeenCalledWith(
        'powershell',
        [
          '-NoLogo',
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')",
        ],
        expect.any(Number)
      );

      const parts = (process.env.PATH || '').split(';');
      expect(parts[0]).toBe(managedBin);
      expect(parts[1]).toBe('C:\\Program Files\\Yubico\\YubiKey Manager CLI\\');
      expect(parts[2]).toBe('C:\\Users\\Test\\AppData\\Local\\Microsoft\\WinGet\\Links');
      expect(parts[3]).toBe('%UNKNOWN_VAR%\\bin');
      expect(parts[4]).toBe('C:\\Windows\\System32');
      expect(parts).toHaveLength(5);
    });

    it('falls back to managedBin and existing well-known directories when PowerShell fails', async () => {
      process.env.LOCALAPPDATA = 'C:\\Users\\Test\\AppData\\Local';
      process.env.ProgramFiles = 'C:\\Program Files';
      process.env.PATH = 'C:\\Windows\\System32';

      const managedBin = getVoidManagedBinDir('win32');
      const wingetLinks = path.join('C:\\Users\\Test\\AppData\\Local', 'Microsoft', 'WinGet', 'Links');
      const ykmanDir = path.join('C:\\Program Files', 'Yubico', 'YubiKey Manager CLI');
      const execCommand = vi.fn().mockRejectedValue(new Error('powershell blocked'));

      await refreshWindowsProcessPath(execCommand, 'win32', {
        existsSync: (p) => p === wingetLinks || p === ykmanDir,
      });

      const parts = (process.env.PATH || '').split(';');
      expect(parts[0]).toBe(managedBin);
      expect(parts).toContain('C:\\Windows\\System32');
      expect(parts).toContain(wingetLinks);
      expect(parts).toContain(ykmanDir);
    });

    it('refreshes PATH on win32, darwin, and linux via refreshProcessPath', async () => {
      process.env.LOCALAPPDATA = 'C:\\Users\\Test\\AppData\\Local';
      process.env.PATH = 'C:\\Windows\\System32';
      const winExec = vi.fn().mockResolvedValue({
        stdout: 'C:\\Program Files\\Yubico\\YubiKey Manager CLI\\',
        stderr: '',
      });
      await refreshProcessPath({
        platform: 'win32',
        execCommand: winExec,
        existsSync: () => false,
      });
      expect(winExec).toHaveBeenCalledTimes(1);
      expect(process.env.PATH).toContain('C:\\Program Files\\Yubico\\YubiKey Manager CLI\\');

      process.env.PATH = '/usr/bin:/bin';
      await refreshProcessPath({
        platform: 'darwin',
        existsSync: (p) => p === '/opt/homebrew/bin' || p === '/usr/local/bin',
      });
      expect(process.env.PATH).toBe(
        [
          getVoidManagedBinDir('darwin'),
          '/opt/homebrew/bin',
          '/usr/local/bin',
          '/usr/bin',
          '/bin',
        ].join(':')
      );

      process.env.PATH = '/usr/bin:/bin';
      const cargoBin = path.join(os.homedir(), '.cargo', 'bin');
      await refreshProcessPath({
        platform: 'linux',
        existsSync: (p) => p === cargoBin,
      });
      expect(process.env.PATH).toBe(
        [getVoidManagedBinDir('linux'), '/usr/bin', '/bin', cargoBin].join(':')
      );
    });

    it('coalesces concurrent default refreshProcessPath calls in-flight', async () => {
      const p1 = refreshProcessPath();
      const p2 = refreshProcessPath();
      expect(p1).toBe(p2);
      await Promise.all([p1, p2]);
    });
  });
});
