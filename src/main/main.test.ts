import { EventEmitter } from 'events';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { app, BrowserWindow, globalShortcut, ipcMain, Tray, session, shell, clipboard, powerMonitor, dialog } from 'electron';
import { loadConfig, migrateLegacyGopassConfig } from './config';
import { showSecret, executeGopassBinary } from './gopass';

const mockSpawn = vi.hoisted(() => vi.fn());

vi.mock('child_process', () => ({
  spawn: mockSpawn,
  default: { spawn: mockSpawn },
}));

vi.mock('fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('fs')>();
  return {
    ...actual,
    writeFileSync: vi.fn(actual.writeFileSync),
    readFileSync: vi.fn(actual.readFileSync),
    unlinkSync: vi.fn(actual.unlinkSync),
    existsSync: vi.fn(actual.existsSync),
  };
});

// Mock config
vi.mock('./config', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./config')>();
  return {
    ...actual,
    loadConfig: vi.fn(() => ({
      version: '1.0.0',
      application: {
        start_at_login: false,
        hide_on_blur: true,
        clipboard_purge_delay_seconds: 45,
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
      theme: { mode: 'system' }
    })),
    saveConfig: vi.fn(),
    sanitizeVoidDropsForDisk: vi.fn((drops?: any[]) => drops || []),
    migrateLegacyGopassConfig: vi.fn(() => []),
  };
});

// Mock gopass CLI runner
vi.mock('./gopass', () => {
  return {
    listSecrets: vi.fn(),
    showSecret: vi.fn(),
    insertSecret: vi.fn(),
    deleteSecret: vi.fn(),
    mergeSecrets: vi.fn(),
    moveSecret: vi.fn(),
    moveSecrets: vi.fn(),
    syncSecrets: vi.fn(),
    setGopassPath: vi.fn(),
    executeGopassBinary: vi.fn(),
    listMounts: vi.fn(),
    addMount: vi.fn(),
    removeMount: vi.fn(),
  };
});

// Mock Gatekeeper / pinentry modules
const mockGatekeeperStart = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));
const mockGatekeeperStop = vi.hoisted(() => vi.fn().mockResolvedValue(undefined));
const mockGatekeeperCtor = vi.hoisted(() =>
  vi.fn().mockImplementation(() => ({
    start: mockGatekeeperStart,
    stop: mockGatekeeperStop,
    getEndpoint: vi.fn().mockReturnValue('\\\\.\\pipe\\void-gatekeeper-mock'),
    getTransportKind: vi.fn().mockReturnValue('native-bridge'),
  }))
);
const mockCleanupLegacyRuntime = vi.hoisted(() => vi.fn().mockReturnValue(false));

vi.mock('./gatekeeper/gatekeeperServer', () => {
  return {
    GatekeeperServer: mockGatekeeperCtor,
  };
});

vi.mock('./gatekeeper/ipcTransport', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./gatekeeper/ipcTransport')>();
  return {
    ...actual,
    getGatekeeperEndpointPath: vi.fn().mockReturnValue('\\\\.\\pipe\\void-gatekeeper-mock'),
  };
});

vi.mock('./pinentryInstaller', () => {
  return {
    reconcilePinentry: vi.fn().mockResolvedValue({ configChanged: false, reloadedAgent: false, status: {} }),
    getPinentryStatus: vi.fn().mockResolvedValue({}),
    testPinentry: vi.fn().mockResolvedValue({ ok: true }),
    getBundledGatekeeperIpcPath: vi.fn().mockReturnValue('/mock/bin/void-gatekeeper-ipc'),
    cleanupLegacyPinentryRuntimeFile: mockCleanupLegacyRuntime,
  };
});

vi.mock('./securityPosture', () => {
  return {
    runSecurityPostureAudit: vi.fn().mockResolvedValue({ overallStatus: 'pass', checks: [] }),
    probeYubiKeyTouchPolicies: vi.fn().mockResolvedValue({
      dec: 'unknown',
      sig: 'unknown',
      aut: 'unknown',
      detected: false,
      ykmanAvailable: false,
    }),
  };
});

// Mock electron modules
vi.mock('electron', () => {
  const mockWindow = {
    setContentProtection: vi.fn(),
    isDestroyed: vi.fn().mockReturnValue(false),
    isMinimized: vi.fn().mockReturnValue(false),
    restore: vi.fn(),
    setAlwaysOnTop: vi.fn(),
    loadURL: vi.fn(),
    on: vi.fn(),
    once: vi.fn(),
    hide: vi.fn(),
    show: vi.fn(),
    showInactive: vi.fn(),
    isVisible: vi.fn().mockReturnValue(true),
    moveTop: vi.fn(),
    focus: vi.fn(),
    center: vi.fn(),
    getBounds: vi.fn().mockReturnValue({ x: 730, y: 360, width: 460, height: 360 }),
    setBounds: vi.fn(),
    setResizable: vi.fn(),
    setIcon: vi.fn(),
    webContents: {
      send: vi.fn(),
      setWindowOpenHandler: vi.fn(),
      on: vi.fn(),
    },
  };

  const mockTray = {
    setToolTip: vi.fn(),
    setContextMenu: vi.fn(),
    setImage: vi.fn(),
    on: vi.fn(),
  };

  return {
    app: {
      whenReady: vi.fn().mockResolvedValue(true),
      isPackaged: false,
      isQuitting: false,
      getVersion: vi.fn().mockReturnValue('1.1.6'),
      getPath: vi.fn().mockReturnValue('/mock/path'),
      requestSingleInstanceLock: vi.fn().mockReturnValue(true),
      quit: vi.fn(),
      on: vi.fn(),
    },
    BrowserWindow: Object.assign(
      vi.fn().mockImplementation(() => mockWindow),
      { fromWebContents: vi.fn().mockReturnValue(mockWindow) }
    ),
    dialog: {
      showOpenDialog: vi.fn().mockResolvedValue({ canceled: true, filePaths: [] }),
      showSaveDialog: vi.fn().mockResolvedValue({ canceled: true }),
    },
    globalShortcut: {
      register: vi.fn(),
      unregisterAll: vi.fn(),
    },
    ipcMain: {
      handle: vi.fn(),
    },
    nativeTheme: {
      shouldUseDarkColors: false,
      on: vi.fn(),
    },
    powerMonitor: {
      on: vi.fn(),
    },
    clipboard: {
      writeText: vi.fn(),
      readText: vi.fn().mockReturnValue(''),
      clear: vi.fn(),
      writeBuffer: vi.fn(),
    },
    safeStorage: {
      isEncryptionAvailable: vi.fn().mockReturnValue(false),
      encryptString: vi.fn(),
      decryptString: vi.fn(),
    },
    Tray: vi.fn().mockImplementation(() => mockTray),
    Menu: {
      buildFromTemplate: vi.fn().mockReturnValue({}),
      setApplicationMenu: vi.fn(),
    },
    nativeImage: {
      createFromPath: vi.fn().mockReturnValue({
        resize: vi.fn().mockReturnThis(),
      }),
      createFromDataURL: vi.fn().mockReturnValue({
        resize: vi.fn().mockReturnThis(),
      }),
    },
    net: {
      request: vi.fn().mockReturnValue({
        on: vi.fn((event, cb) => {
          // Immediately invoke error callback to resolve checkDevServer to false
          if (event === 'error') cb(new Error('Connection refused'));
        }),
        end: vi.fn(),
        abort: vi.fn(),
      }),
    },
    screen: {
      getCursorScreenPoint: vi.fn().mockReturnValue({ x: 100, y: 100 }),
      getDisplayNearestPoint: vi.fn().mockReturnValue({
        workArea: { x: 0, y: 0, width: 1920, height: 1080 },
      }),
      getDisplayMatching: vi.fn().mockReturnValue({
        workArea: { x: 0, y: 0, width: 1920, height: 1080 },
      }),
    },
    session: {
      defaultSession: {
        webRequest: {
          onHeadersReceived: vi.fn(),
        },
      },
    },
    shell: {
      openExternal: vi.fn().mockResolvedValue(undefined),
    },
    systemPreferences: {
      canPromptTouchID: vi.fn().mockReturnValue(false),
      promptTouchID: vi.fn().mockResolvedValue(undefined),
    },
  };
});

describe('Main Process Entry', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.resetModules();
  });

  it('should initialize app, load config, create windows, tray and shortcuts when app is ready', async () => {
    // Mock app.whenReady resolution
    let whenReadyCallback: (() => void) | null = null;
    vi.mocked(app.whenReady).mockImplementation(() => {
      return {
        then: (cb: () => void) => {
          whenReadyCallback = cb;
          return Promise.resolve();
        }
      } as any;
    });

    // Load main.ts
    await import('./main');

    // Trigger the whenReady hook
    expect(whenReadyCallback).toBeDefined();
    if (whenReadyCallback) {
      await (whenReadyCallback as () => Promise<void>)();
    }

    // Verify config is loaded
    expect(loadConfig).toHaveBeenCalled();

    // Verify Tray and Windows are created
    expect(Tray).toHaveBeenCalled();
    expect(BrowserWindow).toHaveBeenCalledTimes(5); // Quick Access, Quick Create, Dashboard, Pwgen, Pinentry
    expect(globalShortcut.register).toHaveBeenCalledWith('CommandOrControl+Shift+P', expect.any(Function));
    expect(globalShortcut.register).toHaveBeenCalledWith('CommandOrControl+Shift+G', expect.any(Function));
    expect(globalShortcut.register).not.toHaveBeenCalledWith('CommandOrControl+N', expect.any(Function));
    expect(globalShortcut.register).not.toHaveBeenCalledWith('CommandOrControl+Shift+N', expect.any(Function));
    expect(globalShortcut.register).not.toHaveBeenCalledWith('Control+N', expect.any(Function));
    expect(globalShortcut.register).not.toHaveBeenCalledWith('Control+Shift+N', expect.any(Function));

    // Verify IPC handlers are registered
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:list', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:show', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:insert', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:quick-create', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:delete', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:move', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:move-batch', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:sync', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('config:load', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('config:save', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('win:hide-quick-access', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('win:open-quick-create', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('win:hide-quick-create', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('win:resize-quick-create', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('quick-create:get-draft', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('win:open-dashboard', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:pwgen', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('win:hide-pwgen', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('pinentry:get-active', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('pinentry:resize', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('pinentry:respond', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('pinentry:status', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('pinentry:test', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gatekeeper:get-active', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gatekeeper:resize', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gatekeeper:respond', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gatekeeper:status', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gatekeeper:test', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gatekeeper:request-biometric', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gatekeeper:request-agent-consent', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('security:posture-audit', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:update:check', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:update:status', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:update:download', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:update:apply', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('gopass:update:preview-splash', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('shell:open-external', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('clipboard:write', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:copy-field', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:list-vaults', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:list', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:get', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:put', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:delete', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:move', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:move-batch', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:sync', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:recipients', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('vault:pwgen', expect.any(Function));
    expect(powerMonitor.on).toHaveBeenCalledWith('lock-screen', expect.any(Function));
    expect(powerMonitor.on).toHaveBeenCalledWith('suspend', expect.any(Function));
    expect(app.on).toHaveBeenCalledWith('before-quit', expect.any(Function));
    expect(app.on).toHaveBeenCalledWith('will-quit', expect.any(Function));

    // Verify arbitrary file-read IPC is removed and opaque file-token IPCs are registered
    expect(ipcMain.handle).not.toHaveBeenCalledWith('gpg:read-file-base64', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('file-token:select', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('file-token:read-base64', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('file-token:release', expect.any(Function));

    // Verify RAM-backed Void Drop IPCs are registered
    expect(ipcMain.handle).toHaveBeenCalledWith('void-drop:list', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('void-drop:upsert', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('void-drop:update', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('void-drop:consume', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('void-drop:remove', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('void-drop:clear', expect.any(Function));
    expect(ipcMain.handle).toHaveBeenCalledWith('void-drop:get-file-bytes', expect.any(Function));

    // Verify all created BrowserWindows enable sandbox, contextIsolation, and disable nodeIntegration
    const windowCalls = vi.mocked(BrowserWindow).mock.calls;
    expect(windowCalls.length).toBeGreaterThanOrEqual(5);
    for (const [opts] of windowCalls) {
      expect(opts?.webPreferences?.sandbox).toBe(true);
      expect(opts?.webPreferences?.contextIsolation).toBe(true);
      expect(opts?.webPreferences?.nodeIntegration).toBe(false);
    }

    // Verify CSP header handler is installed on defaultSession
    expect(session.defaultSession.webRequest.onHeadersReceived).toHaveBeenCalledTimes(1);

    // Verify navigation lockdown and popup denial are attached
    const mockWinInstance = vi.mocked(BrowserWindow).mock.results[0].value;
    expect(mockWinInstance.webContents.setWindowOpenHandler).toHaveBeenCalled();
    expect(mockWinInstance.webContents.on).toHaveBeenCalledWith('will-navigate', expect.any(Function));

    // Verify shell:open-external allows only http:, https:, and mailto: schemes
    const openExternalCall = vi.mocked(ipcMain.handle).mock.calls.find(
      (call) => call[0] === 'shell:open-external'
    );
    expect(openExternalCall).toBeDefined();
    const openExternalHandler = openExternalCall![1];

    expect(await openExternalHandler({} as any, 'javascript:alert(1)')).toBe(false);
    expect(await openExternalHandler({} as any, 'vbscript:msgbox(1)')).toBe(false);
    expect(await openExternalHandler({} as any, 'file:///etc/passwd')).toBe(false);
    expect(await openExternalHandler({} as any, 'data:text/html,<script>alert(1)</script>')).toBe(false);
    expect(await openExternalHandler({} as any, 'ms-settings:privacy')).toBe(false);
    expect(shell.openExternal).not.toHaveBeenCalled();

    expect(await openExternalHandler({} as any, 'https://example.com')).toBe(true);
    expect(shell.openExternal).toHaveBeenCalledWith('https://example.com/');

    expect(await openExternalHandler({} as any, 'mailto:user@example.com')).toBe(true);
    expect(shell.openExternal).toHaveBeenCalledWith('mailto:user@example.com');
  });

  async function bootMainAndGetHandlers() {
    let whenReadyCallback: (() => Promise<void>) | null = null;
    vi.mocked(app.whenReady).mockImplementation(() => {
      return {
        then: (cb: () => Promise<void>) => {
          whenReadyCallback = cb;
          return Promise.resolve();
        },
      } as any;
    });

    await import('./main');
    await whenReadyCallback!();

    const handlers = new Map<string, (...args: any[]) => any>();
    for (const [channel, handler] of vi.mocked(ipcMain.handle).mock.calls) {
      handlers.set(channel, handler);
    }

    const appEvents = new Map<string, (...args: any[]) => any>();
    for (const [event, handler] of vi.mocked(app.on).mock.calls) {
      appEvents.set(event, handler);
    }

    return { handlers, appEvents };
  }

  it('handles vault:copy-field in main process and purges clipboard/state on lock-screen and suspend', async () => {
    let clipboardText = '';
    vi.mocked(clipboard.writeText).mockImplementation((text: string) => {
      clipboardText = text;
    });
    vi.mocked(clipboard.readText).mockImplementation(() => clipboardText);
    vi.mocked(clipboard.clear).mockImplementation(() => {
      clipboardText = '';
    });

    vi.mocked(showSecret).mockResolvedValue({
      password: 'top-secret-password',
      metadata: { Username: 'alice@example.com' },
      rawBody: '',
      totpUri: 'otpauth://totp/Work:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Work',
    });

    mockSpawn.mockImplementation(() => {
      const child = new EventEmitter() as EventEmitter & {
        stdin: EventEmitter & { end: ReturnType<typeof vi.fn> };
        kill: ReturnType<typeof vi.fn>;
      };
      const stdin = new EventEmitter() as EventEmitter & { end: ReturnType<typeof vi.fn> };
      stdin.end = vi.fn(() => {
        queueMicrotask(() => child.emit('close', 0));
      });
      child.stdin = stdin;
      child.kill = vi.fn();
      return child;
    });

    const { handlers, appEvents } = await bootMainAndGetHandlers();
    const copyFieldHandler = handlers.get('vault:copy-field') as (_e: unknown, path: string, field: string) => Promise<{ ok: boolean; copied: boolean }>;
    expect(copyFieldHandler).toBeDefined();

    const passResult = await copyFieldHandler({}, 'work/email', 'password');
    expect(passResult).toEqual({ ok: true, copied: true });
    expect(showSecret).toHaveBeenCalledWith('work/email');
    expect(clipboard.writeBuffer).not.toHaveBeenCalled();
    // Failsafe writes text if atomic subprocess did not populate clipboard readback
    expect(clipboard.writeText).toHaveBeenCalledWith('top-secret-password');
    if (process.platform === 'win32' || process.platform === 'darwin') {
      expect(mockSpawn).toHaveBeenCalledTimes(1);
    }

    // Username copies should not invoke atomic concealed writer
    mockSpawn.mockClear();
    const userResult = await copyFieldHandler({}, 'work/email', 'username');
    expect(userResult).toEqual({ ok: true, copied: true });
    expect(clipboard.writeText).toHaveBeenCalledWith('alice@example.com');
    expect(mockSpawn).not.toHaveBeenCalled();
    expect(clipboard.writeBuffer).not.toHaveBeenCalled();

    // TOTP copy should compute a live 6-digit code, apply secret handling, and be purged on lock-screen
    const totpResult = await copyFieldHandler({}, 'work/email', 'totp');
    expect(totpResult).toEqual({ ok: true, copied: true });
    expect(clipboard.writeText).toHaveBeenLastCalledWith(expect.stringMatching(/^\d{6}$/));
    if (process.platform === 'win32' || process.platform === 'darwin') {
      expect(mockSpawn).toHaveBeenCalledTimes(1);
    }

    const lockCall = vi.mocked(powerMonitor.on).mock.calls.find(([event]) => event === 'lock-screen');
    expect(lockCall).toBeDefined();
    const lockHandler = lockCall![1] as () => void;

    const mockWinInstance = vi.mocked(BrowserWindow).mock.results[0].value;
    mockWinInstance.webContents.send.mockClear();
    mockWinInstance.hide.mockClear();

    lockHandler();
    expect(clipboard.clear).toHaveBeenCalledTimes(1);
    expect(mockWinInstance.hide).toHaveBeenCalled();
    expect(mockWinInstance.webContents.send).toHaveBeenCalledWith('security:purge-volatile-state');

    // Suspend also purges newly copied secret
    await copyFieldHandler({}, 'work/email', 'password');
    const suspendCall = vi.mocked(powerMonitor.on).mock.calls.find(([event]) => event === 'suspend');
    expect(suspendCall).toBeDefined();
    const suspendHandler = suspendCall![1] as () => void;

    mockWinInstance.webContents.send.mockClear();
    suspendHandler();
    expect(clipboard.clear).toHaveBeenCalledTimes(2);
    expect(mockWinInstance.webContents.send).toHaveBeenCalledWith('security:purge-volatile-state');

    // will-quit also purges owned secret
    await copyFieldHandler({}, 'work/email', 'password');
    const willQuitHandler = appEvents.get('will-quit');
    expect(willQuitHandler).toBeDefined();
    willQuitHandler!();
    expect(clipboard.clear).toHaveBeenCalledTimes(3);
  });

  it('streams gopass:binary:read strictly in RAM via gopass cat and zeroizes the buffer', async () => {
    const writeSpy = vi.mocked(fs.writeFileSync);
    const readSpy = vi.mocked(fs.readFileSync);
    const unlinkSpy = vi.mocked(fs.unlinkSync);
    const existsSpy = vi.mocked(fs.existsSync);

    const { handlers } = await bootMainAndGetHandlers();
    // Clear startup fs/path calls (e.g., macOS Homebrew checks in ensureManagedBinOnPath)
    // so assertions below verify strictly what gopass:binary:read itself touches.
    writeSpy.mockClear();
    readSpy.mockClear();
    unlinkSpy.mockClear();
    existsSpy.mockClear();
    vi.mocked(app.getPath).mockClear();

    const binaryRead = handlers.get('gopass:binary:read')!;
    expect(binaryRead).toBeDefined();

    const secretBytes = Buffer.from('binary-secret-payload');
    const expectedB64 = secretBytes.toString('base64');
    vi.mocked(executeGopassBinary).mockResolvedValueOnce(secretBytes);

    const result = await binaryRead({}, 'attachments/id-card.png');
    expect(result).toBe(expectedB64);
    expect(executeGopassBinary).toHaveBeenCalledWith(['cat', 'attachments/id-card.png']);
    expect(app.getPath).not.toHaveBeenCalledWith('temp');
    expect(writeSpy).not.toHaveBeenCalled();
    expect(readSpy).not.toHaveBeenCalled();
    expect(unlinkSpy).not.toHaveBeenCalled();
    expect(existsSpy).not.toHaveBeenCalled();
    expect(secretBytes.every((b) => b === 0)).toBe(true);

    // Error path leaves zero temp files
    vi.mocked(executeGopassBinary).mockRejectedValueOnce(new Error('cat failed'));
    await expect(binaryRead({}, 'attachments/broken.bin')).rejects.toThrow('cat failed');
    expect(app.getPath).not.toHaveBeenCalledWith('temp');
    expect(writeSpy).not.toHaveBeenCalled();
    expect(unlinkSpy).not.toHaveBeenCalled();

    // Oversized buffer (> 50 MB) is rejected and zeroized
    const oversized = Buffer.alloc(50 * 1024 * 1024 + 1, 0x41);
    vi.mocked(executeGopassBinary).mockResolvedValueOnce(oversized);
    await expect(binaryRead({}, 'attachments/huge.bin')).rejects.toThrow(/maximum allowed size/i);
    expect(oversized[0]).toBe(0);
    expect(oversized[oversized.length - 1]).toBe(0);
  });

  it('serves user-selected files only via opaque file tokens and clears them on release and will-quit', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-main-token-'));
    const tempFile = path.join(tempDir, 'payload.bin');
    const contents = Buffer.from('opaque-token-contents');
    fs.writeFileSync(tempFile, contents);

    try {
      const { handlers, appEvents } = await bootMainAndGetHandlers();
      const select = handlers.get('file-token:select')!;
      const read = handlers.get('file-token:read-base64')!;
      const release = handlers.get('file-token:release')!;

      // Invalid/arbitrary path passed as token is rejected
      await expect(read({}, tempFile)).rejects.toThrow(/Invalid or expired file token/i);

      // Canceled dialog returns null
      vi.mocked(dialog.showOpenDialog).mockResolvedValueOnce({ canceled: true, filePaths: [] });
      expect(await select({ sender: {} })).toBeNull();

      // Selected file yields opaque token without leaking raw path
      vi.mocked(dialog.showOpenDialog).mockResolvedValueOnce({ canceled: false, filePaths: [tempFile] });
      const info = await select({ sender: {} });
      expect(info).toMatchObject({ name: 'payload.bin', size: contents.length });
      expect(info).not.toHaveProperty('filePath');
      expect(await read({}, info.token)).toBe(contents.toString('base64'));

      // Release invalidates token
      await release({}, info.token);
      await expect(read({}, info.token)).rejects.toThrow(/Invalid or expired file token/i);

      // will-quit clears remaining tokens
      vi.mocked(dialog.showOpenDialog).mockResolvedValueOnce({ canceled: false, filePaths: [tempFile] });
      const info2 = await select({ sender: {} });
      expect(await read({}, info2.token)).toBe(contents.toString('base64'));
      appEvents.get('will-quit')?.();
      await expect(read({}, info2.token)).rejects.toThrow(/Invalid or expired file token/i);
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('preserves active Void Drops on lock-screen by default and purges when purge_on_lock_or_suspend is true', async () => {
    const { handlers } = await bootMainAndGetHandlers();
    const drop = {
      sessionId: 'ram-sess-1',
      name: 'RAM Secret',
      isFile: true,
      size: 6,
      created: Date.now(),
      expiresAt: Date.now() + 60_000,
      url: 'https://duhruh.me/void/drop.html#host.ram-sess-1.key',
      status: 'pending',
      aesKeyHex: 'ab'.repeat(32),
    };
    const fileB64 = Buffer.from('secret').toString('base64');
    await handlers.get('void-drop:upsert')!({}, drop, fileB64);
    expect(await handlers.get('void-drop:list')!({})).toHaveLength(1);
    expect(await handlers.get('void-drop:get-file-bytes')!({}, 'ram-sess-1')).toBe(fileB64);

    // By default (purge_on_lock_or_suspend: false), lock-screen MUST preserve active drops
    const lockHandler = vi.mocked(powerMonitor.on).mock.calls.find(([evt]) => evt === 'lock-screen')?.[1];
    expect(lockHandler).toBeDefined();
    lockHandler!();
    expect(await handlers.get('void-drop:list')!({})).toHaveLength(1);

    // When user opts into purge_on_lock_or_suspend: true, lock-screen clears active drops
    const baseCfg = loadConfig();
    await handlers.get('config:save')!({}, {
      ...baseCfg,
      void_drop_security: { strict_ram_only: false, purge_on_lock_or_suspend: true },
    });
    lockHandler!();
    expect(await handlers.get('void-drop:list')!({})).toHaveLength(0);
    expect(await handlers.get('void-drop:get-file-bytes')!({}, 'ram-sess-1')).toBeNull();
  });

  it('should resize and clamp the pinentry window via pinentry:resize IPC handler', async () => {
    let whenReadyCallback: (() => void) | null = null;
    vi.mocked(app.whenReady).mockImplementation(() => {
      return {
        then: (cb: () => void) => {
          whenReadyCallback = cb;
          return Promise.resolve();
        }
      } as any;
    });

    await import('./main');
    if (whenReadyCallback) {
      await (whenReadyCallback as () => Promise<void>)();
    }

    const resizeCall = vi.mocked(ipcMain.handle).mock.calls.find(([channel]) => channel === 'pinentry:resize');
    expect(resizeCall).toBeDefined();
    const resizeHandler = resizeCall![1];

    const pinentryWinInstance = vi.mocked(BrowserWindow).mock.results[4].value;

    // Resizes from 360 to 440, staying vertically centered
    pinentryWinInstance.getBounds.mockReturnValue({ x: 730, y: 360, width: 460, height: 360 });
    await resizeHandler({} as any, 440);
    expect(pinentryWinInstance.setResizable).toHaveBeenNthCalledWith(1, true);
    expect(pinentryWinInstance.setBounds).toHaveBeenCalledWith({
      x: 730,
      y: 320,
      width: 460,
      height: 440,
    });
    expect(pinentryWinInstance.setResizable).toHaveBeenNthCalledWith(2, false);

    // Clamps below minimum to 180
    pinentryWinInstance.setBounds.mockClear();
    pinentryWinInstance.setResizable.mockClear();
    pinentryWinInstance.getBounds.mockReturnValue({ x: 730, y: 360, width: 460, height: 360 });
    await resizeHandler({} as any, 100);
    expect(pinentryWinInstance.setBounds).toHaveBeenCalledWith({
      x: 730,
      y: 450,
      width: 460,
      height: 180,
    });

    // Clamps above display workArea height - 40 (1040) and keeps y inside workArea
    pinentryWinInstance.setBounds.mockClear();
    pinentryWinInstance.getBounds.mockReturnValue({ x: 730, y: 360, width: 460, height: 360 });
    await resizeHandler({} as any, 1500);
    expect(pinentryWinInstance.setBounds).toHaveBeenCalledWith({
      x: 730,
      y: 20,
      width: 460,
      height: 1040,
    });

    // Ignores non-finite heights
    pinentryWinInstance.setBounds.mockClear();
    await resizeHandler({} as any, Number.NaN);
    expect(pinentryWinInstance.setBounds).not.toHaveBeenCalled();

    // Skips setBounds when height already matches
    pinentryWinInstance.setBounds.mockClear();
    pinentryWinInstance.getBounds.mockReturnValue({ x: 730, y: 360, width: 460, height: 360 });
    await resizeHandler({} as any, 360);
    expect(pinentryWinInstance.setBounds).not.toHaveBeenCalled();
  });

  it('serves vault:list-vaults and vault:list safely when mocked config has no vaults array', async () => {
    const { handlers } = await bootMainAndGetHandlers();
    const listVaults = handlers.get('vault:list-vaults');
    const listEntries = handlers.get('vault:list');

    expect(listVaults).toBeDefined();
    expect(listEntries).toBeDefined();
    expect(await listVaults!({})).toEqual([]);
    expect(await listEntries!({})).toEqual([]);
  });

  it('validates runtime arguments on vault:* IPC handlers and checks sender access context', async () => {
    const { handlers } = await bootMainAndGetHandlers();
    const listEntries = handlers.get('vault:list')!;
    const getEntry = handlers.get('vault:get')!;
    const putEntry = handlers.get('vault:put')!;
    const deleteEntry = handlers.get('vault:delete')!;
    const syncVault = handlers.get('vault:sync')!;
    const getRecipients = handlers.get('vault:recipients')!;
    const pwgen = handlers.get('vault:pwgen')!;

    await expect(listEntries({}, 123 as any)).rejects.toThrow(/Invalid vaultId/i);
    await expect(syncVault({}, {} as any)).rejects.toThrow(/Invalid vaultId/i);
    await expect(getRecipients({}, '')).rejects.toThrow(/Invalid vaultId/i);
    await expect(getRecipients({}, 42 as any)).rejects.toThrow(/Invalid vaultId/i);
    await expect(getEntry({}, 42 as any, 'e1')).rejects.toThrow(/Invalid vaultId/i);
    await expect(getEntry({}, 'default', '')).rejects.toThrow(/Invalid entry id/i);
    await expect(deleteEntry({}, 'default', null as any)).rejects.toThrow(/Invalid entry id/i);
    await expect(putEntry({}, '', { id: 'e1', path: 'a/b', type: 'login' })).rejects.toThrow(/Invalid vaultId/i);
    await expect(putEntry({}, 'default', null as any)).rejects.toThrow(/Invalid vault entry/i);
    await expect(putEntry({}, 'default', [] as any)).rejects.toThrow(/Invalid vault entry/i);
    await expect(putEntry({}, 'default', { id: '', path: 'a/b', type: 'login' })).rejects.toThrow(/Invalid entry\.id/i);
    await expect(putEntry({}, 'default', { id: 'e1', path: '', type: 'login' })).rejects.toThrow(/Invalid entry\.path/i);
    await expect(putEntry({}, 'default', { id: 'e1', path: 'a/b', type: 'bogus' })).rejects.toThrow(/Invalid entry\.type/i);
    await expect(pwgen({}, 12345 as any)).rejects.toThrow(/Invalid argsStr/i);

    // Verify AccessContext passed to VaultRegistry for trusted vs unknown/untrusted callers
    const { VaultRegistry } = await import('./core/vaultRegistry');
    const getEntrySpy = vi.spyOn(VaultRegistry.prototype, 'getEntry').mockResolvedValue({
      id: 'e1',
      path: 'a/b',
      type: 'login',
      tags: [],
      updatedAt: 1,
      brokerable: false,
      secret: 's',
      metadata: {},
      body: '',
    });

    try {
      const dashboardWin = vi.mocked(BrowserWindow).mock.results[2].value;
      vi.mocked(BrowserWindow.fromWebContents).mockReturnValueOnce(dashboardWin);
      await getEntry(
        { sender: {}, senderFrame: { url: 'file:///app/dist/index.html#/dashboard' } },
        'default',
        'e1'
      );
      expect(getEntrySpy).toHaveBeenLastCalledWith('default', 'e1', {
        caller: 'dashboard',
        userInitiated: true,
        signal: expect.any(AbortSignal),
      });

      // Dev server localhost URL is trusted when not packaged
      vi.mocked(BrowserWindow.fromWebContents).mockReturnValueOnce(dashboardWin);
      await getEntry(
        { sender: {}, senderFrame: { url: 'http://localhost:5173/#/dashboard' } },
        'default',
        'e1'
      );
      expect(getEntrySpy).toHaveBeenLastCalledWith('default', 'e1', {
        caller: 'dashboard',
        userInitiated: true,
        signal: expect.any(AbortSignal),
      });

      // Untrusted frame URL marks userInitiated: false
      vi.mocked(BrowserWindow.fromWebContents).mockReturnValueOnce(dashboardWin);
      await getEntry(
        { sender: {}, senderFrame: { url: 'https://evil.example/payload' } },
        'default',
        'e1'
      );
      expect(getEntrySpy).toHaveBeenLastCalledWith('default', 'e1', {
        caller: 'dashboard',
        userInitiated: false,
        signal: expect.any(AbortSignal),
      });

      // Missing event sender marks caller: 'unknown', userInitiated: false
      await getEntry({}, 'default', 'e1');
      expect(getEntrySpy).toHaveBeenLastCalledWith('default', 'e1', {
        caller: 'unknown',
        userInitiated: false,
        signal: expect.any(AbortSignal),
      });

      // will-quit also purges VaultRegistry volatile state
      const purgeSpy = vi.spyOn(VaultRegistry.prototype, 'purgeAllVolatileState');
      const willQuitHandler = vi.mocked(app.on).mock.calls.find(([evt]) => evt === 'will-quit')?.[1];
      expect(willQuitHandler).toBeDefined();
      willQuitHandler!();
      expect(purgeSpy).toHaveBeenCalledTimes(1);
      purgeSpy.mockRestore();
    } finally {
      getEntrySpy.mockRestore();
    }
  });

  it('registers default GopassBackend from migrateLegacyGopassConfig and uses built-in CSPRNG pwgen', async () => {
    vi.mocked(migrateLegacyGopassConfig).mockReturnValueOnce([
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

    const { handlers } = await bootMainAndGetHandlers();
    const vaults = await handlers.get('vault:list-vaults')!({});
    expect(vaults).toHaveLength(1);
    expect(vaults[0]).toMatchObject({
      id: 'default',
      alias: 'root',
      kind: 'gopass',
      isDefault: true,
      supportsEncryptedIndex: false,
      supportsNativePQ: false,
    });

    const pw1 = await handlers.get('gopass:pwgen')!({}, '-1 --symbols 24 1');
    const pw2 = await handlers.get('vault:pwgen')!({}, '-1 --xkcd 4 1');
    expect(pw1).toHaveLength(24);
    expect(pw1).toMatch(/[^a-zA-Z0-9]/);
    expect(pw2.split('-')).toHaveLength(4);
    expect(mockSpawn).not.toHaveBeenCalled();
  });

  it('treats legacyStoreAlias="all" as unscoped root and resyncs vaultRegistry on config:save', async () => {
    vi.mocked(migrateLegacyGopassConfig).mockReturnValueOnce([
      {
        id: 'all-vault',
        alias: 'all',
        kind: 'gopass',
        path: '',
        isDefault: true,
        autoSyncOnWrite: true,
        legacyExecutablePath: 'gopass',
        legacyStoreAlias: 'all',
      },
    ]);
    vi.mocked(showSecret).mockResolvedValueOnce({
      password: 'pw',
      metadata: {},
      rawBody: '',
    });

    const { handlers } = await bootMainAndGetHandlers();
    // With legacyStoreAlias='all', storePrefix must NOT be 'all'
    await handlers.get('vault:get')!({}, 'all-vault', 'sites/example');
    expect(showSecret).toHaveBeenCalledWith('sites/example');

    // Saving config with changed default_store re-syncs vaultRegistry
    vi.mocked(migrateLegacyGopassConfig).mockReturnValueOnce([
      {
        id: 'work-vault',
        alias: 'work',
        kind: 'gopass',
        path: '',
        isDefault: true,
        autoSyncOnWrite: true,
        legacyExecutablePath: 'gopass',
        legacyStoreAlias: 'work',
      },
    ]);
    const baseCfg = loadConfig();
    await handlers.get('config:save')!({}, {
      ...baseCfg,
      gopass_core: {
        ...baseCfg.gopass_core,
        default_store: 'work',
      },
    });
    const updatedVaults = await handlers.get('vault:list-vaults')!({});
    expect(updatedVaults.map((v: any) => v.id)).toEqual(['work-vault']);
  });

  it('blocks gopass write handlers when matching gopass vault is marked readOnly after migration', async () => {
    const baseCfg = loadConfig();
    vi.mocked(loadConfig).mockReturnValueOnce({
      ...baseCfg,
      vaults: [
        {
          id: 'default',
          alias: 'root',
          kind: 'gopass',
          path: '',
          isDefault: true,
          readOnly: true,
          legacyStoreAlias: 'root',
        },
      ],
    });
    const { handlers } = await bootMainAndGetHandlers();

    await expect(
      handlers.get('gopass:insert')!({}, 'sites/example', 'pw', {}, '')
    ).rejects.toThrow(/read-only/i);
    await expect(
      handlers.get('gopass:quick-create')!({}, 'sites/example', 'pw', {}, '')
    ).rejects.toThrow(/read-only/i);
    await expect(
      handlers.get('gopass:delete')!({}, 'sites/example')
    ).rejects.toThrow(/read-only/i);
    await expect(
      handlers.get('gopass:binary:import')!({}, 'files/doc.pdf', '/tmp/doc.pdf')
    ).rejects.toThrow(/read-only/i);
  });

  it('preserves authoritative vaults[] during config:save when Settings omits or sends stale vaults', async () => {
    const baseCfg = loadConfig();
    vi.mocked(loadConfig).mockReturnValueOnce({
      ...baseCfg,
      vaults: [
        {
          id: 'personal-pq',
          alias: 'personal-pq',
          kind: 'void-native',
          path: '/tmp/personal-pq',
          isDefault: true,
          vcs: 'git',
          needsRotation: true,
        },
      ],
    });
    const { handlers } = await bootMainAndGetHandlers();

    await handlers.get('config:save')!({}, {
      ...baseCfg,
      vaults: [],
    });

    const loaded = await handlers.get('config:load')!({});
    expect(loaded.vaults).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: 'personal-pq',
          kind: 'void-native',
          needsRotation: true,
        }),
      ])
    );
  });

  it('routes vault:copy-field through vaultRegistry when a vault is registered', async () => {
    vi.mocked(migrateLegacyGopassConfig).mockReturnValueOnce([
      {
        id: 'default',
        alias: 'root',
        kind: 'gopass',
        path: '',
        isDefault: true,
        legacyStoreAlias: 'root',
      },
    ]);
    vi.mocked(showSecret).mockResolvedValueOnce({
      password: 'registry-routed-secret',
      metadata: { username: 'bob@example.com' },
      rawBody: '',
    });

    const { handlers } = await bootMainAndGetHandlers();
    const res = await handlers.get('vault:copy-field')!({}, 'mail/bob', 'username', 'default');
    expect(res).toEqual({ ok: true, copied: true });
    expect(showSecret).toHaveBeenCalledWith('mail/bob');
    expect(clipboard.writeText).toHaveBeenCalledWith('bob@example.com');
  });

  it('rejects unapproved directories and OS roots in vault:create and vault:migration-preflight', async () => {
    vi.mocked(migrateLegacyGopassConfig).mockReturnValueOnce([
      {
        id: 'default',
        alias: 'root',
        kind: 'gopass',
        path: '',
        isDefault: true,
        legacyStoreAlias: 'root',
      },
    ]);
    const { handlers } = await bootMainAndGetHandlers();

    await expect(
      handlers.get('vault:create')!({}, {
        alias: 'unapproved',
        kind: 'void-native',
        path: process.platform === 'win32' ? 'C:\\Windows\\System32' : '/etc/void',
        recipients: ['age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p'],
      })
    ).rejects.toThrow(/OS root|system directory|Browse dialog/i);

    await expect(
      handlers.get('vault:migration-preflight')!({}, {
        sourceVaultId: 'default',
        targetPath: process.platform === 'win32' ? 'C:\\some-unapproved-dir' : '/tmp/some-unapproved-dir',
        recipients: ['age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p'],
      })
    ).rejects.toThrow(/Browse dialog|OS root|system directory/i);
  });

  it('deduplicates recipients and blocks invalid recipient lines in vault:migration-preflight', async () => {
    const approvedDir = process.platform === 'win32' ? 'C:\\Users\\test\\void-pq-target' : '/home/test/void-pq-target';
    vi.mocked(dialog.showOpenDialog).mockResolvedValueOnce({
      canceled: false,
      filePaths: [approvedDir],
    } as any);
    vi.mocked(migrateLegacyGopassConfig).mockReturnValueOnce([
      {
        id: 'default',
        alias: 'root',
        kind: 'gopass',
        path: '',
        isDefault: true,
        legacyStoreAlias: 'root',
      },
    ]);
    const { handlers } = await bootMainAndGetHandlers();

    const winMock = { id: 1 };
    vi.mocked(BrowserWindow.fromWebContents).mockReturnValueOnce(winMock as any);
    await handlers.get('win:select-directory')!({ sender: {} });

    const singleKey = 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
    const preflight = await handlers.get('vault:migration-preflight')!({}, {
      sourceVaultId: 'default',
      targetPath: approvedDir,
      recipients: [singleKey, singleKey, 'not-a-valid-age-recipient'],
    });

    expect(preflight.ok).toBe(false);
    expect(preflight.recipientCount).toBe(1);
    expect(preflight.hasBackupRecipient).toBe(false);
    expect(preflight.checks.some((c: any) => c.id === 'invalid-recipients' && c.severity === 'fail')).toBe(true);
  });

  it('requires at least one valid age recipient when creating a void-native vault', async () => {
    const approvedDir = process.platform === 'win32' ? 'C:\\Users\\test\\void-empty-rec' : '/home/test/void-empty-rec';
    vi.mocked(dialog.showOpenDialog).mockResolvedValueOnce({
      canceled: false,
      filePaths: [approvedDir],
    } as any);
    const { handlers } = await bootMainAndGetHandlers();

    vi.mocked(BrowserWindow.fromWebContents).mockReturnValueOnce({ id: 1 } as any);
    await handlers.get('win:select-directory')!({ sender: {} });

    await expect(
      handlers.get('vault:create')!({}, {
        alias: 'no-rec',
        kind: 'void-native',
        path: approvedDir,
        recipients: [],
      })
    ).rejects.toThrow(/At least one valid age recipient/i);
  });

  it('registers audit:* IPC handlers and exports via save dialog without accepting renderer paths', async () => {
    const { handlers } = await bootMainAndGetHandlers();

    expect(handlers.has('audit:query')).toBe(true);
    expect(handlers.has('audit:verify')).toBe(true);
    expect(handlers.has('audit:export')).toBe(true);
    expect(handlers.has('audit:rotate')).toBe(true);
    expect(handlers.has('audit:stats')).toBe(true);

    const verifyResult = await handlers.get('audit:verify')!({});
    expect(verifyResult).toHaveProperty('valid');
    expect(verifyResult).toHaveProperty('totalEntries');

    const stats = await handlers.get('audit:stats')!({});
    expect(stats).toHaveProperty('fileSizeBytes');
    expect(stats).toHaveProperty('chainValid');

    const exportFilePath = path.join(os.tmpdir(), `void-audit-export-test-${Date.now()}.jsonl`);
    vi.mocked(dialog.showSaveDialog).mockResolvedValueOnce({
      canceled: false,
      filePath: exportFilePath,
    } as any);
    vi.mocked(BrowserWindow.fromWebContents).mockReturnValueOnce({ id: 1 } as any);

    const exportResult = await handlers.get('audit:export')!({ sender: {} });
    expect(dialog.showSaveDialog).toHaveBeenCalled();
    expect(exportResult.ok).toBe(true);
    expect(exportResult.filePath).toBe(exportFilePath);

    await fs.promises.rm(exportFilePath, { force: true });
  });

  it('enforces contentProtection on Gatekeeper, uses showInactive for agent-consent, and audits decision with verified caller', async () => {
    const { handlers } = await bootMainAndGetHandlers();
    const gatekeeperWin = vi.mocked(BrowserWindow).mock.results[4].value;

    // Unconditionally protected even when developer screenshot toggle is enabled
    const baseCfg = loadConfig();
    gatekeeperWin.setContentProtection.mockClear();
    await handlers.get('config:save')!({}, {
      ...baseCfg,
      developer: { enabled: true, enable_screenshots: true },
    });
    expect(gatekeeperWin.setContentProtection).toHaveBeenCalledWith(true);

    // Agent consent uses showInactive() instead of focus() to prevent focus stealing
    gatekeeperWin.showInactive.mockClear();
    gatekeeperWin.focus.mockClear();
    gatekeeperWin.webContents.send.mockClear();

    const consentPromise = handlers.get('gatekeeper:request-agent-consent')!(
      {},
      {
        targetHandle: 'void://prod/api-key',
        allowedHosts: ['api.example.com'],
        injectMode: 'http_header',
        requestedTtlSeconds: 120,
      },
      { pid: 9001, processName: 'agent', verified: true, transport: 'named-pipe' }
    );

    // Wait a tick for async showGatekeeperPrompt to deliver
    await Promise.resolve();
    await Promise.resolve();

    expect(gatekeeperWin.showInactive).toHaveBeenCalled();
    expect(gatekeeperWin.focus).not.toHaveBeenCalled();
    expect(gatekeeperWin.webContents.send).toHaveBeenCalledWith(
      'gatekeeper:prompt',
      expect.objectContaining({
        mode: 'agent-consent',
        payload: expect.objectContaining({ targetHandle: 'void://prod/api-key' }),
      })
    );

    const active = await handlers.get('gatekeeper:get-active')!({});
    expect(active).toMatchObject({ mode: 'agent-consent' });

    await handlers.get('gatekeeper:respond')!({}, {
      id: active.id,
      ok: false,
      decision: 'denied',
      secret: 'should-never-be-logged',
    });

    expect(await consentPromise).toMatchObject({
      ok: false,
      decision: 'denied',
    });

    // Verify broker_request entry was audited with real OS caller attribution and zero plaintext secret
    const queried = await handlers.get('audit:query')!({}, { eventType: 'broker_request', targetHandle: 'void://prod/api-key' });
    expect(queried.length).toBeGreaterThanOrEqual(1);
    const entry = queried.find((e: any) => e.caller?.pid === 9001);
    expect(entry).toMatchObject({
      eventType: 'broker_request',
      decision: 'denied',
      targetHandle: 'void://prod/api-key',
      caller: expect.objectContaining({ id: 'agent', pid: 9001, verified: true }),
    });
    expect(JSON.stringify(entry)).not.toContain('should-never-be-logged');
    const verifyAfter = await handlers.get('audit:verify')!({});
    expect(verifyAfter.valid).toBe(true);
  });

  it('starts GatekeeperServer with --gatekeeper-endpoint, cleans up legacy runtime file, and forwards req.caller without duplicating it in payload', async () => {
    const origArgv = [...process.argv];
    process.argv = [...origArgv, '--pinentry-only', '--gatekeeper-endpoint=\\\\.\\pipe\\void-gatekeeper-ephemeral-test'];
    try {
      let whenReadyCallback: (() => void) | null = null;
      vi.mocked(app.whenReady).mockImplementation(() => {
        return {
          then: (cb: () => void) => {
            whenReadyCallback = cb;
            return Promise.resolve();
          },
        } as any;
      });

      await import('./main');
      if (whenReadyCallback) {
        await (whenReadyCallback as () => Promise<void>)();
      }

      expect(mockCleanupLegacyRuntime).toHaveBeenCalledTimes(1);
      expect(mockGatekeeperCtor).toHaveBeenCalledWith(
        expect.objectContaining({
          endpoint: '\\\\.\\pipe\\void-gatekeeper-ephemeral-test',
          bridgeBinaryPath: '/mock/bin/void-gatekeeper-ipc',
        })
      );
      const passedOpts = mockGatekeeperCtor.mock.calls[0][0];
      expect(passedOpts).not.toHaveProperty('runtimeFilePath');
      expect(mockGatekeeperStart).toHaveBeenCalledTimes(1);

      const gatekeeperWin = vi.mocked(BrowserWindow).mock.results[0].value;
      gatekeeperWin.webContents.send.mockClear();
      const caller = { pid: 4242, processName: 'gpg-agent', verified: true, transport: 'named-pipe' as const };
      const promptPromise = passedOpts.onPrompt({
        action: 'getpin',
        title: 'Unlock Key',
        desc: '',
        prompt: 'PIN:',
        error: '',
        okLabel: '',
        cancelLabel: '',
        notOkLabel: '',
        repeatPrompt: '',
        repeatError: '',
        qualityBar: '',
        keyInfo: '',
        caller,
      });

      await Promise.resolve();
      await Promise.resolve();

      const sentCall = gatekeeperWin.webContents.send.mock.calls.find(
        (call: any[]) => call[0] === 'gatekeeper:prompt'
      );
      expect(sentCall).toBeDefined();
      expect(sentCall[1].caller).toEqual(caller);
      expect(sentCall[1].payload).not.toHaveProperty('caller');

      const respondHandler = vi.mocked(ipcMain.handle).mock.calls.find(
        (call: any[]) => call[0] === 'gatekeeper:respond'
      )?.[1];
      expect(respondHandler).toBeDefined();
      await respondHandler!({}, { id: sentCall[1].id, ok: false, decision: 'cancelled' });
      expect(await promptPromise).toMatchObject({ ok: false });
    } finally {
      process.argv = origArgv;
    }
  });

  it('registers broker policy and lease IPC handlers and validates handles/policies', async () => {
    const { handlers } = await bootMainAndGetHandlers();

    expect(handlers.has('broker:get-policy')).toBe(true);
    expect(handlers.has('broker:set-policy')).toBe(true);
    expect(handlers.has('broker:delete-policy')).toBe(true);
    expect(handlers.has('broker:list-brokerable')).toBe(true);
    expect(handlers.has('broker:list-leases')).toBe(true);
    expect(handlers.has('broker:revoke-lease')).toBe(true);
    expect(handlers.has('broker:revoke-all-leases')).toBe(true);

    const handle = 'void://gopass/broker-ipc-test';
    await handlers.get('broker:delete-policy')!({}, handle);

    const initial = await handlers.get('broker:get-policy')!({}, handle);
    expect(initial.brokerable).toBe(false);

    const saved = await handlers.get('broker:set-policy')!({}, handle, {
      brokerable: true,
      allowed_hosts: ['api.openai.com'],
      inject_mode: 'http_header',
      header_template: 'Authorization: Bearer {{secret}}',
      require_touch: true,
      max_lease_seconds: 300,
    });
    expect(saved.brokerable).toBe(true);
    expect(saved.allowed_hosts).toEqual(['api.openai.com']);

    const brokerable = await handlers.get('broker:list-brokerable')!({});
    expect(brokerable.some((item: any) => item.handle === handle)).toBe(true);

    // broker:get-policy on a VoidNativeBackend must read cached RAM index policy and never call backend.get()
    const { VoidNativeBackend } = await import('./backends/voidNativeBackend');
    const getSpy = vi.spyOn(VoidNativeBackend.prototype, 'get');
    const cachedPolicySpy = vi
      .spyOn(VoidNativeBackend.prototype, 'getCachedEntryPolicy')
      .mockReturnValueOnce({
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: ['cached.example'],
        inject_mode: 'http_header',
        require_touch: true,
        max_lease_seconds: 120,
      });
    const fakeNative = Object.create(VoidNativeBackend.prototype);
    fakeNative.supportsEncryptedIndex = true;
    const { VaultRegistry } = await import('./core/vaultRegistry');
    const hasSpy = vi.spyOn(VaultRegistry.prototype, 'has').mockImplementation((id: string) => id === 'native-policy-test');
    const vaultGetSpy = vi.spyOn(VaultRegistry.prototype, 'get').mockImplementation(() => fakeNative);
    try {
      const nativePolicy = await handlers.get('broker:get-policy')!(
        {},
        'void://native-policy-test/entry-1'
      );
      expect(cachedPolicySpy).toHaveBeenCalledWith('entry-1');
      expect(getSpy).not.toHaveBeenCalled();
      // Without a local trust anchor, resolvePolicy safely fails closed (default-deny).
      expect(nativePolicy.brokerable).toBe(false);
      expect(nativePolicy.allowed_hosts).toEqual([]);
    } finally {
      hasSpy.mockRestore();
      vaultGetSpy.mockRestore();
      getSpy.mockRestore();
      cachedPolicySpy.mockRestore();
    }

    await expect(handlers.get('broker:get-policy')!({}, 'void://gopass/../bad')).rejects.toThrow();
    await expect(
      handlers.get('broker:set-policy')!({}, handle, { brokerable: true, allowed_hosts: ['*'] })
    ).rejects.toThrow();

    expect(await handlers.get('broker:list-leases')!({})).toEqual([]);
    expect(await handlers.get('broker:revoke-lease')!({}, 'nonexistent')).toBe(false);
    expect(await handlers.get('broker:revoke-all-leases')!({})).toBe(0);

    expect(await handlers.get('broker:delete-policy')!({}, handle)).toBe(true);
    expect((await handlers.get('broker:get-policy')!({}, handle)).brokerable).toBe(false);
  });

  it('logs Void Drop lifecycle events without leaking secret text, keys, or URL fragments', async () => {
    const { handlers } = await bootMainAndGetHandlers();

    const sessionId = `audit-drop-${Date.now()}`;
    const expiredSessionId = `audit-expired-${Date.now()}`;
    const secretText = 'TOP_SECRET_SANDBOX_PAYLOAD_VALUE';
    const aesKeyHex = '0f'.repeat(32);
    const fullUrl = `https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.${sessionId}.${aesKeyHex}`;
    const now = Date.now();

    // Create new drop -> should log void_drop_create once
    await handlers.get('void-drop:upsert')!({}, {
      sessionId,
      name: 'sandbox-secret',
      isFile: false,
      size: secretText.length,
      created: now,
      expiresAt: now + 300_000,
      status: 'pending',
      text: secretText,
      aesKeyHex,
      url: fullUrl,
      preparedGpgPayload: '-----BEGIN PGP MESSAGE-----SECRET',
      signature: '-----BEGIN PGP SIGNATURE-----SECRET',
      maxAccess: 1,
      accessCount: 0,
    });

    // Re-upsert same sessionId (e.g. update) -> should NOT emit duplicate void_drop_create
    await handlers.get('void-drop:upsert')!({}, {
      sessionId,
      name: 'sandbox-secret',
      isFile: false,
      size: secretText.length,
      created: now,
      expiresAt: now + 300_000,
      status: 'sending',
      text: secretText,
      aesKeyHex,
      url: fullUrl,
      maxAccess: 1,
      accessCount: 0,
    });

    // Consume -> should log void_drop_consume
    await handlers.get('void-drop:consume')!({}, sessionId);

    // Insert an already-expired drop and trigger list cleanup -> should log void_drop_expire
    await handlers.get('void-drop:upsert')!({}, {
      sessionId: expiredSessionId,
      name: 'expired-secret',
      isFile: true,
      size: 100,
      created: now - 600_000,
      expiresAt: now - 1_000,
      status: 'pending',
      text: 'EXPIRED_SECRET_VALUE',
      aesKeyHex,
      url: fullUrl,
      maxAccess: 2,
      accessCount: 0,
    });
    await handlers.get('void-drop:list')!({});

    // Wait briefly for async fire-and-forget audit appends
    await new Promise((r) => setTimeout(r, 80));

    // Invalid eventType filter is ignored by allowlist
    const invalidFiltered = await handlers.get('audit:query')!({}, { eventType: 'not_a_real_event' });
    expect(Array.isArray(invalidFiltered)).toBe(true);

    const createEvents = await handlers.get('audit:query')!({}, {
      eventType: 'void_drop_create',
      targetHandle: `void-drop://${sessionId}`,
    });
    expect(createEvents).toHaveLength(1);
    expect(createEvents[0].metadata).toEqual({ isFile: false, maxAccess: 1, ttlSeconds: 300 });

    const consumeEvents = await handlers.get('audit:query')!({}, {
      eventType: 'void_drop_consume',
      targetHandle: `void-drop://${sessionId}`,
    });
    expect(consumeEvents).toHaveLength(1);
    expect(consumeEvents[0].metadata).toEqual({ isFile: false, maxAccess: 1, ttlSeconds: 300 });

    const expireEvents = await handlers.get('audit:query')!({}, {
      eventType: 'void_drop_expire',
      targetHandle: `void-drop://${expiredSessionId}`,
    });
    expect(expireEvents).toHaveLength(1);
    expect(expireEvents[0].metadata).toEqual({ isFile: true, maxAccess: 2, ttlSeconds: 599 });

    const exported = await handlers.get('audit:verify')!({});
    expect(exported.valid).toBe(true);

    const serialized = JSON.stringify([...createEvents, ...consumeEvents, ...expireEvents]);
    expect(serialized).not.toContain(secretText);
    expect(serialized).not.toContain('EXPIRED_SECRET_VALUE');
    expect(serialized).not.toContain(aesKeyHex);
    expect(serialized).not.toContain(fullUrl);
    expect(serialized).not.toContain('BEGIN PGP MESSAGE');
    expect(serialized).not.toContain('BEGIN PGP SIGNATURE');
  });
});
