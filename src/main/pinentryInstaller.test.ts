import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, expect, it, vi } from 'vitest';
import { AppConfig } from './config';
import {
  cleanupLegacyPinentryRuntimeFile,
  getBundledGatekeeperIpcPath,
  getConfiguredPinentry,
  patchGpgAgentConf,
  percentDecodeGpgConf,
  reconcilePinentry,
  restoreGpgAgentConf,
} from './pinentryInstaller';

function makeBaseConfig(overrides?: Partial<AppConfig>): AppConfig {
  return {
    version: '1.0.0',
    application: {
      start_at_login: true,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 30,
      global_hotkey: 'CommandOrControl+Shift+P',
      show_dashboard_on_startup: true,
      shortcut_copy_password: 'Control+C',
      shortcut_copy_username: 'Alt+U',
      shortcut_copy_totp: 'Alt+O',
      shortcut_edit_secret: 'Alt+E',
      global_pwgen_hotkey: 'CommandOrControl+Shift+G',
      pwgen_arguments: '20',
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: true,
      default_store: 'root',
    },
    theme: {
      mode: 'system',
      profile: 'custom',
      allow_dynamic_system_accent: true,
      custom_profile_seed: {
        light: { seed_color: '#6750A4', tokens: {} },
        dark: { seed_color: '#D0BCFF', tokens: {} },
      },
    },
    ...overrides,
  };
}

describe('pinentryInstaller helpers', () => {
  it('percent-decodes gpgconf homedir paths', () => {
    expect(percentDecodeGpgConf('C%3a\\Users\\David\\AppData\\Roaming\\gnupg')).toBe(
      'C:\\Users\\David\\AppData\\Roaming\\gnupg'
    );
    expect(percentDecodeGpgConf('/home/alice/.gnupg')).toBe('/home/alice/.gnupg');
  });

  it('patches an existing gpg-agent.conf, strips BOM, preserves other lines, and captures previous pinentry', () => {
    const existing =
      '\uFEFFdefault-cache-ttl 600\n' +
      'pinentry-program C:\\Program Files\\Gpg4win\\bin\\pinentry.exe\n' +
      'enable-ssh-support\n';
    const nextPath = 'C:\\Users\\David\\AppData\\Local\\Void\\pinentry\\pinentry-void.exe';
    const res = patchGpgAgentConf(existing, nextPath, 'win32');

    expect(res.changed).toBe(true);
    expect(res.previousPinentry).toBe('C:\\Program Files\\Gpg4win\\bin\\pinentry.exe');
    expect(res.content.startsWith('\uFEFF')).toBe(false);
    expect(res.content).toContain('default-cache-ttl 600');
    expect(res.content).toContain('enable-ssh-support');
    expect(res.content).toContain(`pinentry-program ${nextPath}`);
    expect(res.content).not.toContain(`"${nextPath}"`);
  });

  it('is idempotent when pinentry-program already points to Void pinentry', () => {
    const target = 'C:\\Users\\David\\AppData\\Local\\Void\\pinentry\\pinentry-void.exe';
    const existing = `default-cache-ttl 600\npinentry-program ${target}\n`;
    const res = patchGpgAgentConf(existing, target.toLowerCase(), 'win32');
    expect(res.changed).toBe(false);
    expect(res.previousPinentry).toBeUndefined();
  });

  it('appends comment and pinentry-program when missing', () => {
    const res = patchGpgAgentConf('default-cache-ttl 300\n', '/home/u/.local/bin/pinentry-void', 'linux');
    expect(res.changed).toBe(true);
    expect(res.content).toContain('default-cache-ttl 300');
    expect(res.content).toContain('# Managed by Void');
    expect(res.content).toContain('pinentry-program /home/u/.local/bin/pinentry-void');
    expect(getConfiguredPinentry(res.content)).toBe('/home/u/.local/bin/pinentry-void');
  });

  it('restores previous pinentry or removes Void entry cleanly', () => {
    const withPrev = restoreGpgAgentConf(
      'default-cache-ttl 600\n# Managed by Void\npinentry-program C:\\Void\\pinentry-void.exe\n',
      'C:\\Program Files\\Gpg4win\\bin\\pinentry.exe'
    );
    expect(withPrev.changed).toBe(true);
    expect(withPrev.content).toContain('pinentry-program C:\\Program Files\\Gpg4win\\bin\\pinentry.exe');

    const withoutPrev = restoreGpgAgentConf(
      'default-cache-ttl 600\n# Managed by Void\npinentry-program /home/u/.local/bin/pinentry-void\n',
      ''
    );
    expect(withoutPrev.changed).toBe(true);
    expect(withoutPrev.content).not.toContain('pinentry-void');
    expect(withoutPrev.content).not.toContain('Managed by Void');
    expect(withoutPrev.content).toContain('default-cache-ttl 600');
  });

  it('upgrades a legacy config with no pinentry section and rolls back on gpg-agent test failure', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'void-pinentry-test-'));
    try {
      const resourcesDir = path.join(tmpRoot, 'resources');
      const binDir = path.join(resourcesDir, 'bin');
      fs.mkdirSync(binDir, { recursive: true });
      const exeName = process.platform === 'win32' ? 'pinentry-void.exe' : 'pinentry-void';
      fs.writeFileSync(path.join(binDir, exeName), 'stub-binary');

      const gnupgDir = path.join(tmpRoot, 'gnupg');
      fs.mkdirSync(gnupgDir, { recursive: true });
      const confPath = path.join(gnupgDir, 'gpg-agent.conf');
      const origConf = 'default-cache-ttl 600\npinentry-program C:\\Old\\pinentry.exe\n';
      fs.writeFileSync(confPath, origConf, 'utf-8');

      // Override LOCALAPPDATA / APPDATA / XDG_CONFIG_HOME so we never touch the user's real profile
      const prevLocal = process.env.LOCALAPPDATA;
      const prevAppData = process.env.APPDATA;
      const prevXdg = process.env.XDG_CONFIG_HOME;
      const fakeLocal = path.join(tmpRoot, 'localappdata');
      const fakeAppData = path.join(tmpRoot, 'appdata');
      const fakeXdg = path.join(tmpRoot, 'xdg');
      if (process.platform === 'win32') {
        process.env.LOCALAPPDATA = fakeLocal;
        process.env.APPDATA = fakeAppData;
      } else {
        process.env.XDG_CONFIG_HOME = fakeXdg;
      }

      const failingExec = vi.fn(async (file: string, args: string[]) => {
        if (file === 'gpg-agent' && args.includes('--gpgconf-test')) {
          throw new Error('bad syntax');
        }
        return { stdout: '', stderr: '' };
      });

      const cfg = makeBaseConfig(); // simulates legacy 1.1.6 config without pinentry key
      const result = await reconcilePinentry(cfg, {
        appVersion: '1.2.0',
        isPackaged: true,
        resourcesPath: resourcesDir,
        appPath: tmpRoot,
        homedirOverride: gnupgDir,
        execCommand: failingExec,
      });

      if (process.platform === 'win32') {
        process.env.LOCALAPPDATA = prevLocal;
        process.env.APPDATA = prevAppData;
      } else {
        process.env.XDG_CONFIG_HOME = prevXdg;
      }

      // Config should have been rolled back verbatim
      expect(fs.readFileSync(confPath, 'utf-8')).toBe(origConf);
      expect(result.reloadedAgent).toBe(false);
      expect(result.status.error).toContain('bad syntax');
      expect(cfg.pinentry?.previous_pinentry).toBe('C:\\Old\\pinentry.exe');
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('resolves bundled void-gatekeeper-ipc path and cleans up legacy pinentry-runtime.json', () => {
    const exeName = process.platform === 'win32' ? 'void-gatekeeper-ipc.exe' : 'void-gatekeeper-ipc';
    expect(getBundledGatekeeperIpcPath(true, '/app/resources')).toBe(
      path.join('/app/resources', 'bin', exeName)
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-legacy-rt-'));
    try {
      const legacyPath = path.join(tmpDir, 'pinentry-runtime.json');
      expect(cleanupLegacyPinentryRuntimeFile(legacyPath)).toBe(false);
      fs.writeFileSync(legacyPath, '{"port":1234,"token":"legacy"}', 'utf-8');
      expect(cleanupLegacyPinentryRuntimeFile(legacyPath)).toBe(true);
      expect(fs.existsSync(legacyPath)).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
