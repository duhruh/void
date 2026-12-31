import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import {
  getConfigPath,
  loadConfig,
  saveConfig,
  hasLegacyDropSecrets,
  sanitizeVoidDropsForDisk,
  migrateLegacyGopassConfig,
  sanitizeVaultConfigs,
  reconcileDefaultGopassVault,
  AppConfig,
  VoidDropRecord,
  VaultConfig,
} from './config';

vi.mock('fs', () => {
  return {
    existsSync: vi.fn(),
    readFileSync: vi.fn(),
    writeFileSync: vi.fn(),
    renameSync: vi.fn(),
    mkdirSync: vi.fn(),
  };
});

vi.mock('os', () => {
  return {
    homedir: vi.fn(() => '/mock/home'),
  };
});

describe('Config Manager', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe('getConfigPath', () => {
    const originalPlatform = process.platform;
    const originalEnv = { ...process.env };

    afterEach(() => {
      Object.defineProperty(process, 'platform', { value: originalPlatform });
      process.env = originalEnv;
    });

    it('should generate macOS path', () => {
      Object.defineProperty(process, 'platform', { value: 'darwin' });
      const configPath = getConfigPath();
      expect(configPath).toBe(path.join('/mock/home', 'Library', 'Application Support', 'Void', 'config.json'));
    });

    it('should generate Windows path using APPDATA env', () => {
      Object.defineProperty(process, 'platform', { value: 'win32' });
      process.env.APPDATA = 'C:\\mock\\AppData';
      const configPath = getConfigPath();
      expect(configPath).toBe(path.join('C:\\mock\\AppData', 'Void', 'config.json'));
    });

    it('should generate Linux path using XDG_CONFIG_HOME', () => {
      Object.defineProperty(process, 'platform', { value: 'linux' });
      process.env.XDG_CONFIG_HOME = '/mock/xdg/config';
      const configPath = getConfigPath();
      expect(configPath).toBe(path.join('/mock/xdg/config', 'Void', 'config.json'));
    });
  });

  describe('loadConfig', () => {
    it('should return default config if file does not exist', () => {
      vi.mocked(fs.existsSync).mockReturnValue(false);
      const config = loadConfig('/some/path');
      expect(config.version).toBe('1.0.0');
      expect(config.application.clipboard_purge_delay_seconds).toBe(30);
      expect(config.gopass_core.executable_path).toBe('gopass');
      expect(config.developer?.signaling_database_url).toBe('https://signal.void.duhruh.dev/');
      expect(config.void_drop_security).toEqual({
        strict_ram_only: false,
        purge_on_lock_or_suspend: false,
      });
    });

    it('should auto-migrate legacy default signaling URLs while preserving custom URLs', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);

      for (const legacyUrl of [
        'https://void-52b64-default-rtdb.firebaseio.com/',
        'https://void-52b64-default-rtdb.firebaseio.com',
      ]) {
        vi.mocked(fs.readFileSync).mockReturnValue(
          JSON.stringify({
            developer: {
              signaling_database_url: legacyUrl,
            },
          })
        );
        const migrated = loadConfig('/some/path');
        expect(migrated.developer?.signaling_database_url).toBe('https://signal.void.duhruh.dev/');
      }

      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({
          developer: {
            signaling_database_url: 'https://custom-rtdb.example.com/',
          },
        })
      );
      const custom = loadConfig('/some/path');
      expect(custom.developer?.signaling_database_url).toBe('https://custom-rtdb.example.com/');
    });

    it('should merge loaded config with default config', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);
      const mockFileContent = JSON.stringify({
        application: {
          clipboard_purge_delay_seconds: 90
        },
        gopass_core: {
          executable_path: '/usr/bin/gopass'
        }
      });
      vi.mocked(fs.readFileSync).mockReturnValue(mockFileContent);

      const config = loadConfig('/some/path');
      expect(config.application.clipboard_purge_delay_seconds).toBe(90); // overridden
      expect(config.application.start_at_login).toBe(true); // default preserved
      expect(config.gopass_core.executable_path).toBe('/usr/bin/gopass'); // overridden
    });

    it('should reset any persisted developer.preview_holiday to auto while preserving other developer flags', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);
      const mockFileContent = JSON.stringify({
        developer: {
          enabled: true,
          simulate_updates: true,
          preview_holiday: 'new-years',
        },
      });
      vi.mocked(fs.readFileSync).mockReturnValue(mockFileContent);

      const config = loadConfig('/some/path');
      expect(config.developer?.enabled).toBe(true);
      expect(config.developer?.simulate_updates).toBe(true);
      expect(config.developer?.preview_holiday).toBe('auto');
    });

    it('should detect legacy void_drops secrets, scrub them, and atomically rewrite config on disk', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);
      const legacyDrop: VoidDropRecord = {
        sessionId: 'legacy-1',
        name: 'Legacy Note',
        isFile: false,
        size: 11,
        created: 1000,
        expiresAt: 2000,
        url: 'https://duhruh.me/void/drop.html#host.legacy-1.deadbeef',
        status: 'pending',
        filePath: '/tmp/secret.txt',
        fileToken: 'opaque-token',
        text: 'plaintext-secret',
        aesKeyHex: 'aa'.repeat(32),
        signature: 'PGP-SIG',
        preparedGpgPayload: 'PGP-ENCRYPTED',
        gpgSign: true,
        gpgEncrypt: true,
        recipientKeyId: 'KEY1',
        maxAccess: 1,
        accessCount: 0,
        remoteCleaned: false,
      };
      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({ void_drops: [legacyDrop] })
      );

      expect(hasLegacyDropSecrets([legacyDrop])).toBe(true);
      expect(hasLegacyDropSecrets(sanitizeVoidDropsForDisk([legacyDrop]))).toBe(false);

      const config = loadConfig('/mock/dir/config.json');
      expect(config.void_drops).toHaveLength(1);
      const loadedDrop = config.void_drops![0];
      expect(loadedDrop.sessionId).toBe('legacy-1');
      expect(loadedDrop.name).toBe('Legacy Note');
      expect(loadedDrop.text).toBeUndefined();
      expect(loadedDrop.aesKeyHex).toBeUndefined();
      expect(loadedDrop.url).toBeUndefined();
      expect(loadedDrop.preparedGpgPayload).toBeUndefined();
      expect(loadedDrop.signature).toBeUndefined();
      expect(loadedDrop.filePath).toBeUndefined();

      // Must atomically rewrite scrubbed config.json immediately
      expect(fs.writeFileSync).toHaveBeenCalledWith(
        '/mock/dir/config.json.tmp',
        expect.any(String),
        'utf-8'
      );
      expect(fs.renameSync).toHaveBeenCalledWith(
        '/mock/dir/config.json.tmp',
        '/mock/dir/config.json'
      );
      const rewritten = JSON.parse(vi.mocked(fs.writeFileSync).mock.calls[0][1] as string);
      const rewrittenDrop = rewritten.void_drops[0];
      for (const secretField of ['text', 'aesKeyHex', 'url', 'preparedGpgPayload', 'signature', 'filePath', 'fileToken']) {
        expect(rewrittenDrop).not.toHaveProperty(secretField);
      }
    });

    it('should merge void_drop_security flags with defaults', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);
      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({
          void_drop_security: {
            strict_ram_only: true,
          },
        })
      );

      const config = loadConfig('/mock/dir/config.json');
      expect(config.void_drop_security).toEqual({
        strict_ram_only: true,
        purge_on_lock_or_suspend: false,
      });
    });

    it('should not rewrite config.json when void_drops already contain only metadata', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);
      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({
          void_drops: [
            {
              sessionId: 'clean-1',
              name: 'Clean Metadata',
              isFile: false,
              size: 10,
              created: 1000,
              expiresAt: 2000,
              status: 'consumed',
              consumedAt: 1500,
              remoteCleaned: true,
            },
          ],
        })
      );

      loadConfig('/mock/dir/config.json');
      expect(fs.writeFileSync).not.toHaveBeenCalled();
      expect(fs.renameSync).not.toHaveBeenCalled();
    });

    it('should non-destructively synthesize vaults[] from legacy gopass_core while preserving gopass_core', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);
      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({
          gopass_core: {
            executable_path: '/opt/bin/gopass',
            auto_sync_on_write: false,
            default_store: 'personal',
          },
        })
      );

      const config = loadConfig('/mock/dir/config.json');
      // gopass_core preserved untouched for rollback safety
      expect(config.gopass_core).toEqual({
        executable_path: '/opt/bin/gopass',
        auto_sync_on_write: false,
        default_store: 'personal',
      });
      // Default gopass VaultConfig synthesized
      expect(config.vaults).toEqual([
        {
          id: 'default',
          alias: 'personal',
          kind: 'gopass',
          path: '',
          isDefault: true,
          autoSyncOnWrite: false,
          legacyExecutablePath: '/opt/bin/gopass',
          legacyStoreAlias: 'personal',
        },
      ]);
      // Does not rewrite config.json purely for in-memory migration
      expect(fs.writeFileSync).not.toHaveBeenCalled();
    });

    it('should preserve existing populated vaults[] untouched and migrate empty vaults: []', () => {
      const existingVaults: VaultConfig[] = [
        {
          id: 'pq-team',
          alias: 'Team PQ',
          kind: 'age-git',
          path: '/vaults/team-pq',
          isDefault: true,
          vcs: 'jj',
        },
      ];

      expect(
        migrateLegacyGopassConfig({
          gopass_core: {
            executable_path: 'gopass',
            auto_sync_on_write: true,
            default_store: 'root',
          },
          vaults: existingVaults,
        })
      ).toBe(existingVaults);

      expect(
        migrateLegacyGopassConfig({
          gopass_core: {
            executable_path: 'gopass',
            auto_sync_on_write: true,
            default_store: '',
          },
          vaults: [],
        })
      ).toEqual([
        {
          id: 'default',
          alias: 'root',
          kind: 'gopass',
          path: '',
          isDefault: true,
          autoSyncOnWrite: true,
          legacyExecutablePath: 'gopass',
          legacyStoreAlias: 'root',
        },
      ]);
    });

    it('should sanitize VaultConfig entries on loadConfig and strip unknown/secret fields', () => {
      const dirty = [
        null,
        'invalid',
        [],
        { id: '', alias: 'Missing ID', kind: 'gopass', path: '' },
        { id: 'bad-kind', alias: 'Bad Kind', kind: 'unknown', path: '' },
        {
          id: 'team-age',
          alias: 'Team Age',
          kind: 'age-git',
          path: '/vaults/team',
          isDefault: false,
          readOnly: true,
          vcs: 'jj',
          autoSyncOnWrite: false,
          needsRotation: true,
          identityPaths: [
            '/home/alice/.config/age/key.txt',
            'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
            'bad\nline',
            'bad\0null',
            '   ',
          ],
          pluginIdentities: [
            'AGE-PLUGIN-YUBIKEY-1ABCDEF',
            'age-secret-key-1lowercase',
            'bad\rreturn',
          ],
          privateKey: 'AGE-SECRET-KEY-SECRET',
          passphrase: 'hunter2',
          unknownField: 42,
        },
      ];

      expect(sanitizeVaultConfigs('not-an-array')).toEqual([]);

      vi.mocked(fs.existsSync).mockReturnValue(true);
      vi.mocked(fs.readFileSync).mockReturnValue(JSON.stringify({ vaults: dirty }));

      const config = loadConfig('/mock/dir/config.json');
      expect(config.vaults).toEqual([
        {
          id: 'team-age',
          alias: 'Team Age',
          kind: 'age-git',
          path: '/vaults/team',
          isDefault: false,
          readOnly: true,
          vcs: 'jj',
          autoSyncOnWrite: false,
          needsRotation: true,
          identityPaths: ['/home/alice/.config/age/key.txt'],
          pluginIdentities: ['AGE-PLUGIN-YUBIKEY-1ABCDEF'],
        },
      ]);
      expect(config.vaults![0]).not.toHaveProperty('privateKey');
      expect(config.vaults![0]).not.toHaveProperty('passphrase');
      expect(config.vaults![0]).not.toHaveProperty('unknownField');
    });

    it('should reconcile default gopass vault entry with gopass_core while preserving readOnly and isDefault', () => {
      const vaults: VaultConfig[] = [
        {
          id: 'default',
          alias: 'old-store',
          kind: 'gopass',
          path: '',
          isDefault: false,
          readOnly: true,
          needsRotation: true,
          legacyStoreAlias: 'old-store',
          legacyExecutablePath: '/old/gopass',
          autoSyncOnWrite: true,
        },
        {
          id: 'team',
          alias: 'Team',
          kind: 'age-git',
          path: '/vaults/team',
          isDefault: true,
          vcs: 'git',
        },
      ];

      const reconciled = reconcileDefaultGopassVault(vaults, {
        executable_path: '/new/gopass',
        auto_sync_on_write: false,
        default_store: 'new-store',
      });

      expect(reconciled[0]).toEqual({
        id: 'default',
        alias: 'new-store',
        kind: 'gopass',
        path: '',
        isDefault: false,
        readOnly: true,
        needsRotation: true,
        legacyStoreAlias: 'new-store',
        legacyExecutablePath: '/new/gopass',
        autoSyncOnWrite: false,
      });
      expect(reconciled[1]).toBe(vaults[1]);

      // Preserves custom alias when it no longer matches legacyStoreAlias
      const withCustomAlias: VaultConfig[] = [
        {
          ...vaults[0],
          alias: 'My Custom Alias',
        },
      ];
      const reconciledCustom = reconcileDefaultGopassVault(withCustomAlias, {
        executable_path: '/new/gopass',
        auto_sync_on_write: true,
        default_store: 'another-store',
      });
      expect(reconciledCustom[0].alias).toBe('My Custom Alias');
      expect(reconciledCustom[0].legacyStoreAlias).toBe('another-store');
      expect(reconciledCustom[0].readOnly).toBe(true);
    });
  });

  describe('saveConfig', () => {
    it('should create directory and save atomically', () => {
      vi.mocked(fs.existsSync).mockReturnValue(false); // directory doesn't exist

      const testConfig: AppConfig = {
        version: '1.0.0',
        application: {
          start_at_login: false,
          hide_on_blur: false,
          clipboard_purge_delay_seconds: 30,
          global_hotkey: 'Ctrl+Shift+P'
        },
        gopass_core: {
          executable_path: 'gopass',
          auto_sync_on_write: false,
          default_store: 'my-store'
        },
        theme: {
          mode: 'light',
          profile: 'default',
          allow_dynamic_system_accent: false,
          custom_profile_seed: {
            light: { seed_color: '#000000', tokens: {} },
            dark: { seed_color: '#ffffff', tokens: {} }
          }
        }
      };

      saveConfig(testConfig, '/mock/dir/config.json');

      expect(fs.mkdirSync).toHaveBeenCalledWith('/mock/dir', { recursive: true });
      expect(fs.writeFileSync).toHaveBeenCalledWith('/mock/dir/config.json.tmp', expect.any(String), 'utf-8');
      expect(fs.renameSync).toHaveBeenCalledWith('/mock/dir/config.json.tmp', '/mock/dir/config.json');
    });

    it('should persist developer.preview_holiday as auto without mutating in-memory config', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);

      const testConfig: AppConfig = {
        version: '1.0.0',
        application: {
          start_at_login: false,
          hide_on_blur: false,
          clipboard_purge_delay_seconds: 30,
          global_hotkey: 'Ctrl+Shift+P',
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
          auto_sync_on_write: false,
          default_store: 'my-store',
        },
        theme: {
          mode: 'light',
          profile: 'default',
          allow_dynamic_system_accent: false,
          custom_profile_seed: {
            light: { seed_color: '#000000', tokens: {} },
            dark: { seed_color: '#ffffff', tokens: {} },
          },
        },
        developer: {
          enabled: true,
          simulate_updates: true,
          preview_holiday: 'new-years',
        },
      };

      saveConfig(testConfig, '/mock/dir/config.json');

      expect(testConfig.developer?.preview_holiday).toBe('new-years');
      const writtenJson = vi.mocked(fs.writeFileSync).mock.calls[0][1] as string;
      const persisted = JSON.parse(writtenJson);
      expect(persisted.developer.enabled).toBe(true);
      expect(persisted.developer.simulate_updates).toBe(true);
      expect(persisted.developer.preview_holiday).toBe('auto');
    });

    it('should strip all Void Drop secret fields when saving to disk without mutating caller input', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);

      const dropWithSecrets: VoidDropRecord = {
        sessionId: 'sess-disk-check',
        name: 'Top Secret',
        isFile: true,
        size: 64,
        created: 1000,
        expiresAt: 5000,
        url: 'https://duhruh.me/void/drop.html#host.sess-disk-check.secretkey',
        status: 'pending',
        filePath: 'C:\\secret\\file.pdf',
        fileToken: 'opaque-disk-token',
        text: 'plaintext-or-base64',
        aesKeyHex: 'ff'.repeat(32),
        signature: 'PGP-SIG',
        preparedGpgPayload: 'PGP-BODY',
        gpgSign: true,
        gpgEncrypt: true,
        recipientKeyId: 'KEY2',
        maxAccess: 2,
        accessCount: 1,
        remoteCleaned: false,
      };

      const testConfig: AppConfig = {
        version: '1.0.0',
        application: {
          start_at_login: false,
          hide_on_blur: false,
          clipboard_purge_delay_seconds: 30,
          global_hotkey: 'Ctrl+Shift+P',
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
          auto_sync_on_write: false,
          default_store: 'my-store',
        },
        theme: {
          mode: 'light',
          profile: 'default',
          allow_dynamic_system_accent: false,
          custom_profile_seed: {
            light: { seed_color: '#000000', tokens: {} },
            dark: { seed_color: '#ffffff', tokens: {} },
          },
        },
        void_drops: [dropWithSecrets],
      };

      saveConfig(testConfig, '/mock/dir/config.json');

      // Caller input must remain untouched
      expect(dropWithSecrets.text).toBe('plaintext-or-base64');
      expect(dropWithSecrets.aesKeyHex).toBe('ff'.repeat(32));

      const writtenJson = vi.mocked(fs.writeFileSync).mock.calls[0][1] as string;
      const persisted = JSON.parse(writtenJson);
      expect(persisted.void_drops).toHaveLength(1);
      const savedDrop = persisted.void_drops[0];
      expect(savedDrop.sessionId).toBe('sess-disk-check');
      expect(savedDrop.name).toBe('Top Secret');
      expect(savedDrop.maxAccess).toBe(2);
      expect(savedDrop.accessCount).toBe(1);
      for (const secretField of ['text', 'aesKeyHex', 'url', 'preparedGpgPayload', 'signature', 'filePath', 'fileToken']) {
        expect(savedDrop).not.toHaveProperty(secretField);
      }
      expect(writtenJson).not.toContain('plaintext-or-base64');
      expect(writtenJson).not.toContain('ff'.repeat(32));
      expect(writtenJson).not.toContain('PGP-BODY');
      expect(writtenJson).not.toContain('PGP-SIG');
      expect(writtenJson).not.toContain('secretkey');
    });

    it('should sanitize VaultConfig entries and strip secrets when saving to disk', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);

      const dirtyVault = {
        id: 'work',
        alias: 'Work',
        kind: 'void-native' as const,
        path: '/vaults/work',
        identityPaths: ['/keys/work.age', 'AGE-SECRET-KEY-1SHOULDNOTPERSIST'],
        pluginIdentities: ['AGE-PLUGIN-YUBIKEY-1OK', 'AGE-SECRET-KEY-1NOPE'],
        privateKey: 'AGE-SECRET-KEY-1RAW',
        passphrase: 'secret-passphrase',
      } as VaultConfig;

      const testConfig: AppConfig = {
        version: '1.0.0',
        application: {
          start_at_login: false,
          hide_on_blur: false,
          clipboard_purge_delay_seconds: 30,
          global_hotkey: 'Ctrl+Shift+P',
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
          auto_sync_on_write: false,
          default_store: 'my-store',
        },
        vaults: [dirtyVault],
        theme: {
          mode: 'light',
          profile: 'default',
          allow_dynamic_system_accent: false,
          custom_profile_seed: {
            light: { seed_color: '#000000', tokens: {} },
            dark: { seed_color: '#ffffff', tokens: {} },
          },
        },
      };

      saveConfig(testConfig, '/mock/dir/config.json');
      const writtenJson = vi.mocked(fs.writeFileSync).mock.calls[0][1] as string;
      const persisted = JSON.parse(writtenJson);
      expect(persisted.vaults).toEqual([
        {
          id: 'work',
          alias: 'Work',
          kind: 'void-native',
          path: '/vaults/work',
          identityPaths: ['/keys/work.age'],
          pluginIdentities: ['AGE-PLUGIN-YUBIKEY-1OK'],
        },
      ]);
      expect(writtenJson).not.toContain('AGE-SECRET-KEY-');
      expect(writtenJson).not.toContain('secret-passphrase');
    });

    it('should default ai config to disabled and strip secret/unknown fields', () => {
      vi.mocked(fs.existsSync).mockReturnValue(true);
      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({
          ai: {
            enabled: true,
            tier1Provider: 'embedded-micro',
            tier2Provider: 'cloud-metadata',
            apiKey: 'sk-should-never-persist',
            secret: 'top-secret',
            embeddedMicro: {
              enabled: true,
              modelId: 'minilm-l6-v2',
              verifiedSha256: 'a'.repeat(64),
              extraField: 'drop-me',
            },
            localRuntime: {
              kind: 'ollama',
              baseUrl: 'http://127.0.0.1:11434',
              apiToken: 'drop-me',
            },
            cloudMetadata: {
              enabled: true,
              provider: 'openai',
              apiKey: 'sk-cloud-drop',
              confirmedCapabilities: ['draft_policy', 'invalid_cap', 'draft_policy'],
            },
          },
        })
      );

      const config = loadConfig('/mock/dir/config.json');
      expect(config.ai).toEqual({
        enabled: true,
        tier1Provider: 'embedded-micro',
        tier2Provider: 'cloud-metadata',
        embeddedMicro: {
          enabled: true,
          modelId: 'minilm-l6-v2',
          verifiedSha256: 'a'.repeat(64),
        },
        localRuntime: {
          kind: 'ollama',
          baseUrl: 'http://127.0.0.1:11434',
        },
        cloudMetadata: {
          enabled: true,
          provider: 'openai',
          confirmedCapabilities: ['draft_policy'],
        },
      });
      expect(JSON.stringify(config.ai)).not.toContain('sk-should-never-persist');
      expect(JSON.stringify(config.ai)).not.toContain('sk-cloud-drop');
      expect(JSON.stringify(config.ai)).not.toContain('top-secret');
      expect(JSON.stringify(config.ai)).not.toContain('drop-me');

      vi.mocked(fs.existsSync).mockReturnValue(false);
      const defaults = loadConfig('/mock/dir/config.json');
      expect(defaults.ai).toEqual({
        enabled: false,
        tier1Provider: 'disabled',
        tier2Provider: 'disabled',
        embeddedMicro: { enabled: false },
        localRuntime: { kind: 'auto' },
        cloudMetadata: { enabled: false, confirmedCapabilities: [] },
      });
    });
  });

  describe('default_home_view', () => {
    it('defaults to briefing and preserves valid vault override on load and save', () => {
      vi.mocked(fs.existsSync).mockReturnValue(false);
      expect(loadConfig('/mock/dir/config.json').application.default_home_view).toBe('briefing');

      vi.mocked(fs.existsSync).mockReturnValue(true);
      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({ application: { default_home_view: 'vault' } })
      );
      const loadedVault = loadConfig('/mock/dir/config.json');
      expect(loadedVault.application.default_home_view).toBe('vault');

      vi.mocked(fs.readFileSync).mockReturnValue(
        JSON.stringify({ application: { default_home_view: 'invalid-value' } })
      );
      expect(loadConfig('/mock/dir/config.json').application.default_home_view).toBe('briefing');

      saveConfig(loadedVault, '/mock/dir/config.json');
      const written = JSON.parse(vi.mocked(fs.writeFileSync).mock.calls.at(-1)![1] as string);
      expect(written.application.default_home_view).toBe('vault');
    });
  });
});
