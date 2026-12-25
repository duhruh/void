import { describe, it, expect, vi } from 'vitest';
import type { AppConfig } from './config';
import type { PinentryStatus } from './pinentryInstaller';
import {
  parseYkmanOpenPgpInfo,
  parseGpgCardUif,
  probeYubiKeyTouchPolicies,
  parseGpgAgentConf,
  countStoreRecipients,
  parseGpgAlgorithms,
  evaluateSecurityPosture,
  runSecurityPostureAudit,
} from './securityPosture';

const mockConfig = {
  version: '1.3.0',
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
  pinentry: {
    enabled: true,
    launch_when_closed: true,
    installed_version: '1.3.0',
    binary_path: '/usr/local/bin/pinentry-void',
  },
  theme: { mode: 'system' },
} as AppConfig;

const activePinentry: PinentryStatus = {
  enabled: true,
  launchWhenClosed: true,
  gpgAvailable: true,
  active: true,
  binaryExists: true,
  binaryPath: '/usr/local/bin/pinentry-void',
  installedVersion: '1.3.0',
  configuredPinentry: '/usr/local/bin/pinentry-void',
  previousPinentry: '',
  homedir: '/home/user/.gnupg',
};

describe('securityPosture parsers', () => {
  it('parses ykman openpgp info output for modern format', () => {
    const stdout = [
      'OpenPGP version:            3.4',
      'Application version:        5.4.3',
      'PIN tries remaining:        3',
      'Touch policies:',
      '  Signature key             On',
      '  Encryption key            Fixed',
      '  Authentication key        Cached-Fixed',
    ].join('\n');

    expect(parseYkmanOpenPgpInfo(stdout)).toEqual({
      sig: 'on',
      dec: 'fixed',
      aut: 'cached-fixed',
      decSlotEmpty: false,
    });
  });

  it('parses ykman openpgp info output with touch=off and older labels', () => {
    const stdout = [
      'Touch policy:',
      '  Sig: Off',
      '  Dec: Off',
      '  Aut: Cached',
    ].join('\n');

    expect(parseYkmanOpenPgpInfo(stdout)).toEqual({
      sig: 'off',
      dec: 'off',
      aut: 'cached',
      decSlotEmpty: false,
    });
  });

  it('parses ykman v6 per-slot openpgp info output including empty slots', () => {
    const populated = [
      'OpenPGP version: 3.4',
      'Signature key',
      '  Key slot: Signature',
      '  Touch policy: On',
      'Decryption key',
      '  Key slot: Decryption',
      '  Touch policy: Off',
      'Authentication key',
      '  Key slot: Authentication',
      '  Touch policy: Cached Fixed',
    ].join('\n');

    expect(parseYkmanOpenPgpInfo(populated)).toEqual({
      sig: 'on',
      dec: 'off',
      aut: 'cached-fixed',
      decSlotEmpty: false,
    });

    const empty = [
      'Signature key',
      '  No key stored in slot.',
      'Decryption key',
      '  No key stored in slot.',
      'Authentication key',
      '  No key stored in slot.',
    ].join('\n');

    expect(parseYkmanOpenPgpInfo(empty)).toEqual({
      sig: 'unknown',
      dec: 'unknown',
      aut: 'unknown',
      decSlotEmpty: true,
    });
  });

  it('parses gpg-agent.conf ignoring comments and applying defaults', () => {
    expect(parseGpgAgentConf('# empty\n\n# default-cache-ttl 10\n')).toEqual({
      defaultCacheTtl: 600,
      maxCacheTtl: 7200,
      defaultCacheTtlExplicit: false,
      maxCacheTtlExplicit: false,
    });

    const parsed = parseGpgAgentConf(
      '\uFEFF# hardened settings\ndefault-cache-ttl 60\nmax-cache-ttl 300 # 5 min\n'
    );
    expect(parsed).toEqual({
      defaultCacheTtl: 60,
      maxCacheTtl: 300,
      defaultCacheTtlExplicit: true,
      maxCacheTtlExplicit: true,
    });
  });

  it('counts and deduplicates recipients from .gpg-id while ignoring comments and blanks', () => {
    const content = [
      '# root store recipients',
      '0xAABBCCDD11223344',
      '',
      '  0xaabbccdd11223344  ',
      '0x9988776655443322',
      '# backup key',
    ].join('\n');

    const count = countStoreRecipients('/mock/store', {
      existsSync: () => true,
      readFile: () => content,
    });
    expect(count).toBe(2);

    expect(
      countStoreRecipients('/mock/missing', {
        existsSync: () => false,
        readFile: () => '',
      })
    ).toBeNull();
  });

  it('parses gpg --list-secret-keys --with-colons algorithms', () => {
    const colonOutput = [
      'sec:u:4096:1:AAAABBBBCCCCDDDD:1700000000:::u:::scESC::::::',
      'ssb:u:255:18:1111222233334444:1700000000::::::e:::::cv25519:',
      'sec:u:255:22:5555666677778888:1700000000:::u:::scESC:::::ed25519:',
    ].join('\n');

    const info = parseGpgAlgorithms(colonOutput);
    expect(info.available).toBe(true);
    expect(info.keyCount).toBe(2);
    expect(info.algorithms).toEqual(['RSA-4096', 'X25519', 'Ed25519']);
    expect(info.hasClassicalOnly).toBe(true);
    expect(info.hasPostQuantum).toBe(false);
  });

  it('detects hybrid post-quantum algorithm labels when present', () => {
    const colonOutput = 'sec:u:255:22:5555666677778888:1700000000:::u:::scESC:::::mlkem768-x25519:';
    const info = parseGpgAlgorithms(colonOutput);
    expect(info.hasPostQuantum).toBe(true);
    expect(info.hasClassicalOnly).toBe(false);
  });
});

describe('evaluateSecurityPosture', () => {
  it('returns pass when YubiKey touch=on/fixed, TTLs hardened, multi-recipient, and pinentry active', () => {
    const report = evaluateSecurityPosture({
      yubikey: { dec: 'fixed', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
      gpgAgent: {
        defaultCacheTtl: 60,
        maxCacheTtl: 300,
        defaultCacheTtlExplicit: true,
        maxCacheTtlExplicit: true,
      },
      recipientCount: 2,
      algorithms: {
        available: true,
        algorithms: ['Ed25519', 'X25519'],
        hasClassicalOnly: true,
        hasPostQuantum: false,
        keyCount: 1,
      },
      pinentryStatus: activePinentry,
      checkedAt: '2026-12-22T00:00:00.000Z',
    });

    expect(report.overallStatus).toBe('pass');
    expect(report.pinentryActive).toBe(true);
    expect(report.checks.find((c) => c.id === 'yubikey-touch')?.severity).toBe('pass');
    expect(report.checks.find((c) => c.id === 'gpg-agent-ttl')?.severity).toBe('pass');
    expect(report.checks.find((c) => c.id === 'vault-recipients')?.severity).toBe('pass');
    expect(report.checks.find((c) => c.id === 'crypto-algorithms')?.statusLabel).toBe(
      'Classical · Upgrade Recommended'
    );
    expect(report.checks.find((c) => c.id === 'pinentry-void')?.severity).toBe('pass');
  });

  it('flags touch=off with cached PIN as high-severity risk with remediation command', () => {
    const report = evaluateSecurityPosture({
      yubikey: { dec: 'off', sig: 'off', aut: 'off', detected: true, ykmanAvailable: true },
      gpgAgent: {
        defaultCacheTtl: 600,
        maxCacheTtl: 7200,
        defaultCacheTtlExplicit: false,
        maxCacheTtlExplicit: false,
      },
      recipientCount: 2,
      algorithms: {
        available: true,
        algorithms: ['RSA-4096'],
        hasClassicalOnly: true,
        hasPostQuantum: false,
        keyCount: 1,
      },
      pinentryStatus: activePinentry,
    });

    expect(report.overallStatus).toBe('risk');
    const touchCheck = report.checks.find((c) => c.id === 'yubikey-touch');
    expect(touchCheck?.severity).toBe('risk');
    expect(touchCheck?.summary).toMatch(/silently decrypt/i);
    expect(touchCheck?.remediationCommand).toBe('ykman openpgp keys set-touch dec on');

    const ttlCheck = report.checks.find((c) => c.id === 'gpg-agent-ttl');
    expect(ttlCheck?.severity).toBe('warn');
    expect(ttlCheck?.remediationCommand).toContain('default-cache-ttl 60');
    expect(ttlCheck?.remediationCommand).toContain('max-cache-ttl 300');
  });

  it('flags touch=cached as warn with remediation command', () => {
    const report = evaluateSecurityPosture({
      yubikey: { dec: 'cached', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
      gpgAgent: {
        defaultCacheTtl: 60,
        maxCacheTtl: 300,
        defaultCacheTtlExplicit: true,
        maxCacheTtlExplicit: true,
      },
      recipientCount: 2,
      algorithms: { available: false, algorithms: [], hasClassicalOnly: false, hasPostQuantum: false, keyCount: 0 },
      pinentryStatus: activePinentry,
    });

    expect(report.overallStatus).toBe('warn');
    const touchCheck = report.checks.find((c) => c.id === 'yubikey-touch');
    expect(touchCheck?.severity).toBe('warn');
    expect(touchCheck?.remediationCommand).toBe('ykman openpgp keys set-touch dec on');
  });

  it('flags single-recipient vault as warn (Single Key) with helpful copy and upgrade action', () => {
    const singleReport = evaluateSecurityPosture({
      yubikey: { dec: 'on', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
      gpgAgent: {
        defaultCacheTtl: 60,
        maxCacheTtl: 300,
        defaultCacheTtlExplicit: true,
        maxCacheTtlExplicit: true,
      },
      recipientCount: 1,
      algorithms: { available: false, algorithms: [], hasClassicalOnly: false, hasPostQuantum: false, keyCount: 0 },
      pinentryStatus: activePinentry,
    });

    expect(singleReport.overallStatus).toBe('warn');
    const recCheck = singleReport.checks.find((c) => c.id === 'vault-recipients');
    expect(recCheck?.severity).toBe('warn');
    expect(recCheck?.statusLabel).toBe('Single Key');
    expect(recCheck?.summary).toMatch(/common for personal setups/i);
    expect(recCheck?.remediationCommand).toBe('gopass recipients add <backup-key-id>');
    expect(recCheck?.actions?.map((a) => a.id)).toEqual([
      'upgrade-age-pq-recovery',
      'open-identity-manager',
    ]);
  });

  it('provides actionable guidance for empty OpenPGP slot and Unknown touch policy', () => {
    const emptySlot = evaluateSecurityPosture({
      yubikey: { dec: 'unknown', sig: 'unknown', aut: 'unknown', detected: true, ykmanAvailable: true, decSlotEmpty: true },
      gpgAgent: { defaultCacheTtl: 60, maxCacheTtl: 300, defaultCacheTtlExplicit: true, maxCacheTtlExplicit: true },
      recipientCount: 2,
      algorithms: { available: false, algorithms: [], hasClassicalOnly: false, hasPostQuantum: false, keyCount: 0 },
      pinentryStatus: activePinentry,
    });
    expect(emptySlot.checks.find((c) => c.id === 'yubikey-touch')?.statusLabel).toBe('No OpenPGP Key');

    const unknownPolicy = evaluateSecurityPosture({
      yubikey: { dec: 'unknown', sig: 'unknown', aut: 'unknown', detected: true, ykmanAvailable: true },
      gpgAgent: { defaultCacheTtl: 60, maxCacheTtl: 300, defaultCacheTtlExplicit: true, maxCacheTtlExplicit: true },
      recipientCount: 2,
      algorithms: { available: false, algorithms: [], hasClassicalOnly: false, hasPostQuantum: false, keyCount: 0 },
      pinentryStatus: activePinentry,
    });
    const touchCheck = unknownPolicy.checks.find((c) => c.id === 'yubikey-touch');
    expect(touchCheck?.statusLabel).toBe('Unknown');
    expect(touchCheck?.remediationCommand).toBe('ykman openpgp keys set-touch dec on');
    expect(touchCheck?.actions?.[0]?.kind).toBe('set-yubikey-touch');
  });

  it('evaluates vault-aware Age PQ readiness, mixed PQ+classical warning, and YubiKey Age/PIV touch', () => {
    const pqReport = evaluateSecurityPosture({
      yubikey: { dec: 'unknown', sig: 'unknown', aut: 'unknown', detected: false, ykmanAvailable: false },
      gpgAgent: { defaultCacheTtl: 60, maxCacheTtl: 300, defaultCacheTtlExplicit: true, maxCacheTtlExplicit: true },
      recipientCount: 1,
      algorithms: { available: true, algorithms: ['Ed25519'], hasClassicalOnly: true, hasPostQuantum: false, keyCount: 1 },
      pinentryStatus: activePinentry,
      ageVaults: [
        {
          id: 'personal-pq',
          alias: 'personal-pq',
          kind: 'void-native',
          isDefault: true,
          recipients: [
            { id: 'age1pq1aaa', kind: 'age-pq', algorithm: 'mlkem768-x25519', isPostQuantum: true },
            { id: 'age1tagpq1bbb', kind: 'age-pq', algorithm: 'mlkem768-p256-tag', isPostQuantum: true, isHardwareBacked: true },
          ],
        },
      ],
      yubikeyAgeSlots: [
        {
          serial: '123456',
          slot: '2',
          name: 'Void PQ',
          recipient: 'age1tagpq1bbb',
          isPostQuantum: true,
          pinPolicy: 'once',
          touchPolicy: 'always',
        },
      ],
    });
    expect(pqReport.overallStatus).toBe('pass');
    expect(pqReport.checks.find((c) => c.id === 'yubikey-touch')?.severity).toBe('pass');
    expect(pqReport.checks.find((c) => c.id === 'vault-recipients')?.severity).toBe('pass');
    expect(pqReport.checks.find((c) => c.id === 'crypto-algorithms')?.statusLabel).toBe('PQ Ready');

    const mixedReport = evaluateSecurityPosture({
      yubikey: { dec: 'unknown', sig: 'unknown', aut: 'unknown', detected: false, ykmanAvailable: false },
      gpgAgent: { defaultCacheTtl: 60, maxCacheTtl: 300, defaultCacheTtlExplicit: true, maxCacheTtlExplicit: true },
      recipientCount: 2,
      algorithms: { available: false, algorithms: [], hasClassicalOnly: false, hasPostQuantum: false, keyCount: 0 },
      pinentryStatus: activePinentry,
      ageVaults: [
        {
          id: 'mixed',
          alias: 'mixed',
          kind: 'void-native',
          isDefault: true,
          recipients: [
            { id: 'age1pq1aaa', kind: 'age-pq', isPostQuantum: true },
            { id: 'age1classic', kind: 'age', isPostQuantum: false },
          ],
        },
      ],
    });
    expect(mixedReport.checks.find((c) => c.id === 'crypto-algorithms')?.statusLabel).toBe('Mixed PQ + Classical');
    expect(mixedReport.checks.find((c) => c.id === 'crypto-algorithms')?.severity).toBe('warn');
  });

  it('reports inactive pinentry-void as warn', () => {
    const report = evaluateSecurityPosture({
      yubikey: { dec: 'unknown', sig: 'unknown', aut: 'unknown', detected: false, ykmanAvailable: false },
      gpgAgent: {
        defaultCacheTtl: 60,
        maxCacheTtl: 300,
        defaultCacheTtlExplicit: true,
        maxCacheTtlExplicit: true,
      },
      recipientCount: 2,
      algorithms: { available: false, algorithms: [], hasClassicalOnly: false, hasPostQuantum: false, keyCount: 0 },
      pinentryStatus: { ...activePinentry, active: false },
    });

    expect(report.pinentryActive).toBe(false);
    expect(report.checks.find((c) => c.id === 'pinentry-void')?.severity).toBe('warn');
    expect(report.overallStatus).toBe('warn');
  });
});

describe('runSecurityPostureAudit', () => {
  it('gracefully handles missing ykman (ENOENT) without throwing', async () => {
    const enoent = Object.assign(new Error('spawn ykman ENOENT'), { code: 'ENOENT' });
    const execCommand = vi.fn(async (file: string) => {
      if (file === 'ykman') throw enoent;
      if (file === 'gpg') {
        return {
          stdout: 'sec:u:255:22:AAAABBBB:1700000000:::u:::scESC:::::ed25519:\n',
          stderr: '',
        };
      }
      return { stdout: '', stderr: '' };
    });

    const report = await runSecurityPostureAudit(mockConfig, {
      execCommand,
      existsSync: () => true,
      readFile: (filePath: string) => {
        if (filePath.endsWith('gpg-agent.conf')) {
          return 'default-cache-ttl 60\nmax-cache-ttl 300\n';
        }
        return 'KEY1\nKEY2\n';
      },
      listMounts: async () => [{ alias: 'root', path: '/mock/store', isRoot: true }],
      getPinentryStatus: async () => activePinentry,
      now: () => '2026-12-22T12:00:00.000Z',
    });

    expect(report.yubikey.ykmanAvailable).toBe(false);
    expect(report.yubikey.detected).toBe(false);
    expect(report.checks.find((c) => c.id === 'yubikey-touch')?.severity).toBe('info');
    expect(report.overallStatus).toBe('pass');
    expect(report.recipientCount).toBe(2);
    expect(report.checkedAt).toBe('2026-12-22T12:00:00.000Z');
  });

  it('gracefully handles disconnected YubiKey (non-zero ykman exit)', async () => {
    const execCommand = vi.fn(async (file: string) => {
      if (file === 'ykman') {
        throw Object.assign(new Error('No YubiKey detected'), {
          code: 2,
          stderr: 'Error: No YubiKey detected',
        });
      }
      return { stdout: '', stderr: '' };
    });

    const report = await runSecurityPostureAudit(mockConfig, {
      execCommand,
      existsSync: () => false,
      readFile: () => '',
      listMounts: async () => [{ alias: 'root', path: '/mock/store', isRoot: true }],
      getPinentryStatus: async () => activePinentry,
    });

    expect(report.yubikey.ykmanAvailable).toBe(true);
    expect(report.yubikey.detected).toBe(false);
    const touchCheck = report.checks.find((c) => c.id === 'yubikey-touch');
    expect(touchCheck?.severity).toBe('info');
    expect(touchCheck?.statusLabel).toBe('Not detected');
  });

  it('attaches structured one-click actions for actionable checks', () => {
    const report = evaluateSecurityPosture({
      yubikey: { dec: 'unknown', sig: 'unknown', aut: 'unknown', detected: false, ykmanAvailable: false },
      gpgAgent: {
        defaultCacheTtl: 600,
        maxCacheTtl: 7200,
        defaultCacheTtlExplicit: false,
        maxCacheTtlExplicit: false,
      },
      recipientCount: 1,
      algorithms: { available: true, algorithms: ['Ed25519'], hasClassicalOnly: true, hasPostQuantum: false, keyCount: 1 },
      pinentryStatus: { ...activePinentry, active: false },
    });

    expect(report.checks.find((c) => c.id === 'yubikey-touch')?.actions?.map((a) => a.id)).toEqual([
      'install-ykman',
      'download-ykman',
    ]);
    expect(report.checks.find((c) => c.id === 'gpg-agent-ttl')?.actions?.map((a) => a.id)).toEqual([
      'fix-gpg-agent-ttl',
    ]);
    expect(report.checks.find((c) => c.id === 'vault-recipients')?.actions?.map((a) => a.id)).toEqual([
      'upgrade-age-pq-recovery',
      'open-identity-manager',
    ]);
    expect(report.checks.find((c) => c.id === 'crypto-algorithms')?.actions?.map((a) => a.id)).toEqual([
      'upgrade-age-pq',
    ]);
    expect(report.checks.find((c) => c.id === 'pinentry-void')?.actions?.map((a) => a.id)).toEqual([
      'enable-pinentry-void',
    ]);

    const decOffReport = evaluateSecurityPosture({
      yubikey: { dec: 'off', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
      gpgAgent: {
        defaultCacheTtl: 60,
        maxCacheTtl: 300,
        defaultCacheTtlExplicit: true,
        maxCacheTtlExplicit: true,
      },
      recipientCount: 2,
      algorithms: { available: false, algorithms: [], hasClassicalOnly: false, hasPostQuantum: false, keyCount: 0 },
      pinentryStatus: { ...activePinentry, gpgAvailable: false, active: false },
    });

    expect(decOffReport.checks.find((c) => c.id === 'yubikey-touch')?.actions?.[0]).toMatchObject({
      id: 'set-yubikey-touch',
      kind: 'set-yubikey-touch',
      requiresAdminPin: true,
    });
    expect(decOffReport.checks.find((c) => c.id === 'pinentry-void')?.actions?.map((a) => a.id)).toEqual([
      'install-gnupg',
      'download-gnupg',
    ]);
  });

  it('invokes refreshPath before probing ykman and continues gracefully if refreshPath rejects', async () => {
    const order: string[] = [];
    const refreshPath = vi.fn(async () => {
      order.push('refresh');
    });
    const execCommand = vi.fn(async (file: string) => {
      order.push(file);
      return { stdout: '', stderr: '' };
    });

    await runSecurityPostureAudit(mockConfig, {
      refreshPath,
      execCommand,
      existsSync: () => false,
      readFile: () => '',
      listMounts: async () => [{ alias: 'root', path: '/mock/store', isRoot: true }],
      getPinentryStatus: async () => activePinentry,
    });

    expect(refreshPath).toHaveBeenCalledTimes(1);
    expect(order[0]).toBe('refresh');
    expect(order.indexOf('ykman')).toBeGreaterThan(0);

    const failingRefresh = vi.fn(async () => {
      throw new Error('path refresh failed');
    });
    const report = await runSecurityPostureAudit(mockConfig, {
      refreshPath: failingRefresh,
      execCommand: vi.fn(async () => ({ stdout: '', stderr: '' })),
      existsSync: () => false,
      readFile: () => '',
      listMounts: async () => [{ alias: 'root', path: '/mock/store', isRoot: true }],
      getPinentryStatus: async () => activePinentry,
    });

    expect(failingRefresh).toHaveBeenCalledTimes(1);
    expect(report.yubikey.ykmanAvailable).toBe(true);
  });

  it('parses OpenPGP UIF touch policies from gpg-connect-agent and gpg --card-status', () => {
    const scdOut = [
      'S UIF-1 %00+',
      'S UIF-2 %01+',
      'S UIF-3 %00+',
      'OK',
    ].join('\n');
    expect(parseGpgCardUif(scdOut)).toEqual({
      sig: 'off',
      dec: 'on',
      aut: 'off',
      detected: true,
    });

    expect(parseGpgCardUif('uif:0:2:3:\n')).toEqual({
      sig: 'off',
      dec: 'fixed',
      aut: 'cached',
      detected: true,
    });

    expect(parseGpgCardUif('ERR 100663404 Card removed')).toEqual({
      sig: 'unknown',
      dec: 'unknown',
      aut: 'unknown',
      detected: false,
    });
  });

  it('probes scdaemon UIF first so locked ykman does not hide touch policy', async () => {
    const execCommand = vi.fn(async (file: string) => {
      if (file === 'gpg-connect-agent') {
        return { stdout: 'S UIF-1 %00+\nS UIF-2 %01+\nS UIF-3 %00+\nOK\n', stderr: '' };
      }
      throw new Error('No YubiKey detected!');
    });

    const policies = await probeYubiKeyTouchPolicies({
      execCommand,
      refreshPath: async () => {},
    });

    expect(policies).toEqual({
      dec: 'on',
      sig: 'off',
      aut: 'off',
      detected: true,
      ykmanAvailable: true,
    });
    expect(execCommand).toHaveBeenCalledWith('gpg-connect-agent', ['SCD GETATTR UIF', '/bye'], 5000);
    expect(execCommand).not.toHaveBeenCalledWith('ykman', expect.anything(), expect.anything());
  });

  it('falls back to ykman when gpg-connect-agent UIF probe fails', async () => {
    const execCommand = vi.fn(async (file: string) => {
      if (file === 'gpg-connect-agent') {
        throw new Error('agent unavailable');
      }
      return {
        stdout: 'Decryption key\n  Touch policy: On\n',
        stderr: '',
      };
    });

    const policies = await probeYubiKeyTouchPolicies({
      execCommand,
      refreshPath: async () => {},
    });

    expect(policies.detected).toBe(true);
    expect(policies.dec).toBe('on');
  });

  it('falls back to scdaemon UIF inside runSecurityPostureAudit when ykman is locked out', async () => {
    const execCommand = vi.fn(async (file: string) => {
      if (file === 'ykman') {
        throw new Error('error: No YubiKey detected!');
      }
      if (file === 'gpg-connect-agent') {
        return { stdout: 'S UIF-1 %00+\nS UIF-2 %01+\nS UIF-3 %00+\nOK\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    });

    const report = await runSecurityPostureAudit(mockConfig, {
      refreshPath: async () => {},
      execCommand,
      existsSync: () => false,
      readFile: () => '',
      listMounts: async () => [{ alias: 'root', path: '/mock/store', isRoot: true }],
      getPinentryStatus: async () => activePinentry,
    });

    expect(report.yubikey.detected).toBe(true);
    expect(report.yubikey.dec).toBe('on');
  });
});
