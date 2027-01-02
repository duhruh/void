import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

vi.mock('electron', () => ({ app: undefined }));

import {
  VoidUpdater,
  resolveStableExePath,
  shouldShowDashboardOnStartup,
  UpdateManagerLike,
  DEFAULT_MIN_SPLASH_MS,
  DEFAULT_MIN_APPLY_SPLASH_MS,
  DEFAULT_MIN_POST_UPDATE_SPLASH_MS,
  DOWNLOAD_STALL_THRESHOLD_MS,
  DOWNLOAD_TRICKLE_INTERVAL_MS,
  DOWNLOAD_TRICKLE_MAX_PROGRESS,
} from './updater';
import type { AppConfig } from './config';

function makeConfig(simulate = false): AppConfig {
  return {
    version: '1.1.6',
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
      mode: 'dark',
      profile: 'custom',
      allow_dynamic_system_accent: true,
      custom_profile_seed: {
        light: { seed_color: '#6750A4', tokens: {} },
        dark: { seed_color: '#D0BCFF', tokens: {} },
      },
    },
    developer: {
      enabled: simulate,
      simulate_updates: simulate,
    },
  };
}

function makeFakeUpdateInfo(version = '1.2.0') {
  return {
    TargetFullRelease: {
      PackageId: 'Void',
      Version: version,
      Type: 'Full',
      FileName: `Void-${version}-full.nupkg`,
      SHA1: 'abc',
      SHA256: 'def',
      Size: 1024,
      NotesMarkdown: '',
      NotesHtml: '',
    },
    DeltasToTarget: [],
    IsDowngrade: false,
  };
}

function makeFakeManager(overrides: Partial<UpdateManagerLike> = {}): UpdateManagerLike {
  return {
    getCurrentVersion: vi.fn().mockReturnValue('1.1.6'),
    getAppId: vi.fn().mockReturnValue('Void'),
    isPortable: vi.fn().mockReturnValue(false),
    getUpdatePendingRestart: vi.fn().mockReturnValue(null),
    checkForUpdatesAsync: vi.fn().mockResolvedValue(null),
    downloadUpdateAsync: vi.fn().mockResolvedValue(undefined),
    waitExitThenApplyUpdate: vi.fn(),
    ...overrides,
  };
}

describe('VoidUpdater', () => {
  const noSleep = () => Promise.resolve();

  beforeEach(() => {
    delete process.env.VOID_DEBUG_UPDATE;
    delete process.env.VOID_UPDATE_URL;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('resolves stable root exe path on win32 when inside Velopack current folder', () => {
    if (process.platform === 'win32') {
      expect(resolveStableExePath('C:\\Users\\Alice\\AppData\\Local\\Void\\current\\Void.exe')).toBe(
        'C:\\Users\\Alice\\AppData\\Local\\Void\\Void.exe'
      );
      expect(resolveStableExePath('C:\\Users\\Alice\\AppData\\Local\\Void\\Void.exe')).toBe(
        'C:\\Users\\Alice\\AppData\\Local\\Void\\Void.exe'
      );
    } else {
      expect(resolveStableExePath('/opt/void/Void')).toBe('/opt/void/Void');
    }
  });

  it('returns unmanaged up-to-date status when app is not packaged', async () => {
    const createManager = vi.fn();
    const updater = new VoidUpdater({
      isPackaged: () => false,
      getAppVersion: () => '1.1.6',
      createManager,
      sleep: noSleep,
    });

    const status = await updater.checkForUpdates(makeConfig(false));
    expect(status.phase).toBe('up-to-date');
    expect(status.isManagedInstall).toBe(false);
    expect(createManager).not.toHaveBeenCalled();
  });

  it('checks, downloads with progress, and applies update on restart', async () => {
    const updateInfo = makeFakeUpdateInfo('1.2.0');
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
      downloadUpdateAsync: vi.fn().mockImplementation(async (_info, progress) => {
        progress?.(25);
        progress?.(75);
        progress?.(100);
      }),
    });

    const quit = vi.fn();
    const onBeforeQuit = vi.fn();
    const phases: string[] = [];

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      quit,
      onBeforeQuit,
      sleep: noSleep,
    });

    updater.onStatusChange((s) => phases.push(`${s.phase}:${s.progress ?? ''}`));

    const check = await updater.checkForUpdates(makeConfig(false));
    expect(check.phase).toBe('available');
    expect(check.targetVersion).toBe('1.2.0');

    const dl = await updater.downloadUpdate(makeConfig(false));
    expect(dl.phase).toBe('ready');
    expect(dl.progress).toBe(100);

    await updater.applyUpdateAndRestart(makeConfig(false));
    expect(manager.waitExitThenApplyUpdate).toHaveBeenCalledWith(
      updateInfo.TargetFullRelease,
      true,
      true,
      ['--post-update']
    );
    expect(onBeforeQuit).toHaveBeenCalledTimes(1);
    expect(quit).toHaveBeenCalledTimes(1);
    expect(phases).toContain('downloading:25');
    expect(phases).toContain('downloading:75');
    expect(phases).toContain('ready:100');
    expect(phases).toContain('installing:100');
  });

  it('schedules silent non-restarting swap on quit only once when update is ready', async () => {
    const updateInfo = makeFakeUpdateInfo('1.2.1');
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
      downloadUpdateAsync: vi.fn().mockResolvedValue(undefined),
    });

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      sleep: noSleep,
    });

    await updater.checkForUpdates(makeConfig(false));
    await updater.downloadUpdate(makeConfig(false));

    updater.applyUpdateOnQuitIfPending();
    updater.applyUpdateOnQuitIfPending();

    expect(manager.waitExitThenApplyUpdate).toHaveBeenCalledTimes(1);
    expect(manager.waitExitThenApplyUpdate).toHaveBeenCalledWith(
      updateInfo.TargetFullRelease,
      true,
      false
    );
  });

  it('detects already-staged pending restart updates during check', async () => {
    const updateInfo = makeFakeUpdateInfo('1.3.0');
    const manager = makeFakeManager({
      getUpdatePendingRestart: vi.fn().mockReturnValue(updateInfo.TargetFullRelease),
    });

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      sleep: noSleep,
    });

    const status = await updater.checkForUpdates(makeConfig(false));
    expect(status.phase).toBe('ready');
    expect(status.targetVersion).toBe('1.3.0');
    expect(manager.checkForUpdatesAsync).not.toHaveBeenCalled();
  });

  it('handles boot update check when update is available and restarts', async () => {
    const updateInfo = makeFakeUpdateInfo('2.0.0');
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
      downloadUpdateAsync: vi.fn().mockResolvedValue(undefined),
    });
    const quit = vi.fn();

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      onBeforeQuit: vi.fn(),
      quit,
      sleep: noSleep,
    });

    const result = await updater.runBootUpdateCheck(makeConfig(false));
    expect(result.shouldRestart).toBe(true);
    expect(quit).toHaveBeenCalledTimes(1);
  });

  it('continues boot cleanly when update check fails offline', async () => {
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockRejectedValue(new Error('Network down')),
    });
    const quit = vi.fn();

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      onBeforeQuit: vi.fn(),
      quit,
      sleep: noSleep,
    });

    const result = await updater.runBootUpdateCheck(makeConfig(false));
    expect(result.shouldRestart).toBe(false);
    expect(updater.getStatus().phase).toBe('error');
    expect(quit).not.toHaveBeenCalled();
  });

  it('holds splash for minimum visible duration after ready-to-show when up to date', async () => {
    let clock = 0;
    const sleeps: number[] = [];
    const emitted: Array<{ phase: string; message: string; at: number }> = [];
    let resolveVisible!: () => void;
    const visiblePromise = new Promise<void>((resolve) => {
      resolveVisible = resolve;
    });

    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockImplementation(async () => {
        clock += 200; // Fast network response before splash even finishes loading
        resolveVisible();
        return null;
      }),
    });

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      now: () => clock,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock += ms;
      },
    });

    updater.onStatusChange((s) => emitted.push({ phase: s.phase, message: s.message, at: clock }));

    const result = await updater.runBootUpdateCheck(makeConfig(false), {
      waitForSplashVisible: () => visiblePromise,
      minDisplayMs: DEFAULT_MIN_SPLASH_MS,
    });

    expect(result.shouldRestart).toBe(false);
    expect(emitted).toEqual([
      { phase: 'checking', message: 'Loading Void...', at: 0 },
      { phase: 'up-to-date', message: 'Opening your vault...', at: 2800 },
    ]);
    // 3500 - 900 outro = 2600 loading wait, then 900 outro
    expect(sleeps).toEqual([2600, 900]);
  });

  it('adds no extra loading delay when update check already exceeded minimum loading window', async () => {
    let clock = 0;
    const sleeps: number[] = [];
    let resolveVisible!: () => void;
    const visiblePromise = new Promise<void>((resolve) => {
      resolveVisible = resolve;
    });
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockImplementation(async () => {
        resolveVisible();
        await visiblePromise; // Runs after updater's visibility listener records t = 0
        clock += 3000;
        return null;
      }),
    });

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      now: () => clock,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock += ms;
      },
    });

    const result = await updater.runBootUpdateCheck(makeConfig(false), {
      waitForSplashVisible: () => visiblePromise,
      minDisplayMs: DEFAULT_MIN_SPLASH_MS,
    });

    expect(result.shouldRestart).toBe(false);
    expect(sleeps).toEqual([900]);
  });

  it('skips minimum loading delay when an update is available on boot', async () => {
    let clock = 0;
    const sleeps: number[] = [];
    const emitted: string[] = [];
    const updateInfo = makeFakeUpdateInfo('2.0.0');
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
      downloadUpdateAsync: vi.fn().mockResolvedValue(undefined),
    });
    const quit = vi.fn();

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      onBeforeQuit: vi.fn(),
      quit,
      now: () => clock,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock += ms;
      },
    });

    updater.onStatusChange((s) => emitted.push(`${s.phase}:${s.message}`));

    const result = await updater.runBootUpdateCheck(makeConfig(false), {
      waitForSplashVisible: () => Promise.resolve(),
      minDisplayMs: DEFAULT_MIN_SPLASH_MS,
    });

    expect(result.shouldRestart).toBe(true);
    // 300ms download settle (no 100% callback emitted) + 3500ms applying splash hold
    expect(sleeps).toEqual([300, DEFAULT_MIN_APPLY_SPLASH_MS]);
    expect(emitted[0]).toBe('checking:Loading Void...');
    expect(emitted).toContain('available:Update v2.0.0 available');
    expect(quit).toHaveBeenCalledTimes(1);
  });

  it('shows neutral loading cycle for minimum visible time in unmanaged dev mode', async () => {
    let clock = 0;
    const sleeps: number[] = [];
    const emitted: Array<{ phase: string; message: string; at: number }> = [];

    const updater = new VoidUpdater({
      isPackaged: () => false,
      getAppVersion: () => '1.1.6',
      now: () => clock,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock += ms;
      },
    });

    updater.onStatusChange((s) => emitted.push({ phase: s.phase, message: s.message, at: clock }));

    const result = await updater.runBootUpdateCheck(makeConfig(false), {
      waitForSplashVisible: () => Promise.resolve(),
      minDisplayMs: DEFAULT_MIN_SPLASH_MS,
    });

    expect(result.shouldRestart).toBe(false);
    expect(emitted).toEqual([
      { phase: 'checking', message: 'Loading Void...', at: 0 },
      { phase: 'up-to-date', message: 'Opening your vault...', at: 2600 },
    ]);
    expect(sleeps).toEqual([2600, 900]);
  });

  it('reuses in-flight boot check when checkForUpdates is called concurrently', async () => {
    let resolveCheck!: (val: null) => void;
    const checkPromise = new Promise<null>((resolve) => {
      resolveCheck = resolve;
    });
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockReturnValue(checkPromise),
    });
    const emittedMessages: string[] = [];

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.1.6',
      createManager: () => manager,
      sleep: noSleep,
    });

    updater.onStatusChange((s) => emittedMessages.push(s.message));

    const bootPromise = updater.runBootUpdateCheck(makeConfig(false));
    const concurrentCheck = updater.checkForUpdates(makeConfig(false));

    resolveCheck(null);
    const [bootResult, status] = await Promise.all([bootPromise, concurrentCheck]);

    expect(bootResult.shouldRestart).toBe(false);
    expect(status.phase).toBe('up-to-date');
    expect(manager.checkForUpdatesAsync).toHaveBeenCalledTimes(1);
    expect(emittedMessages).not.toContain('Checking for updates...');
    expect(emittedMessages).toEqual(['Loading Void...', 'Opening your vault...']);
  });

  it('supports developer simulation mode end-to-end', async () => {
    const relaunch = vi.fn();
    const exit = vi.fn();

    const updater = new VoidUpdater({
      isPackaged: () => false,
      getAppVersion: () => '1.1.6',
      relaunch,
      exit,
      sleep: noSleep,
    });

    const check = await updater.checkForUpdates(makeConfig(true));
    expect(check.phase).toBe('available');
    expect(check.isSimulated).toBe(true);

    const dl = await updater.downloadUpdate(makeConfig(true));
    expect(dl.phase).toBe('ready');

    await updater.applyUpdateAndRestart(makeConfig(true));
    expect(relaunch).toHaveBeenCalledWith(expect.arrayContaining(['--post-update']));
    expect(exit).toHaveBeenCalledWith(0);
  });

  it('invokes beforeExit after emitting installing and skips it when no update is staged', async () => {
    const events: string[] = [];
    const updateInfo = makeFakeUpdateInfo('1.3.1');
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
      downloadUpdateAsync: vi.fn().mockResolvedValue(undefined),
      waitExitThenApplyUpdate: vi.fn(() => {
        events.push('waitExitThenApplyUpdate');
      }),
    });
    const quit = vi.fn(() => {
      events.push('quit');
    });

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.3.0',
      createManager: () => manager,
      onBeforeQuit: vi.fn(),
      quit,
      sleep: noSleep,
    });

    const beforeExit = vi.fn(async () => {
      events.push('beforeExit');
    });

    await expect(
      updater.applyUpdateAndRestart(makeConfig(false), { beforeExit })
    ).rejects.toThrow('No downloaded update ready to apply');
    expect(beforeExit).not.toHaveBeenCalled();

    updater.onStatusChange((s) => {
      if (s.phase === 'installing') events.push('emit:installing');
    });

    await updater.checkForUpdates(makeConfig(false));
    await updater.downloadUpdate(makeConfig(false));
    await updater.applyUpdateAndRestart(makeConfig(false), { beforeExit });

    expect(beforeExit).toHaveBeenCalledTimes(1);
    expect(events).toEqual([
      'emit:installing',
      'beforeExit',
      'waitExitThenApplyUpdate',
      'quit',
    ]);
  });

  it('holds applying splash for DEFAULT_MIN_APPLY_SPLASH_MS after beforeExit resolves', async () => {
    const events: string[] = [];
    const updateInfo = makeFakeUpdateInfo('1.4.1');
    const manager = makeFakeManager({
      checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
      downloadUpdateAsync: vi.fn().mockImplementation(async (_info, progress) => {
        progress?.(100);
      }),
      waitExitThenApplyUpdate: vi.fn(() => {
        events.push('waitExitThenApplyUpdate');
      }),
    });
    const quit = vi.fn(() => {
      events.push('quit');
    });

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.4.0',
      createManager: () => manager,
      onBeforeQuit: vi.fn(),
      quit,
      sleep: async (ms) => {
        events.push(`sleep:${ms}`);
      },
    });

    updater.onStatusChange((s) => {
      if (s.phase === 'installing') events.push('emit:installing');
    });

    await updater.checkForUpdates(makeConfig(false));
    await updater.downloadUpdate(makeConfig(false));
    await updater.applyUpdateAndRestart(makeConfig(false), {
      beforeExit: async () => {
        events.push('beforeExit');
      },
    });

    expect(events).toEqual([
      'emit:installing',
      'beforeExit',
      `sleep:${DEFAULT_MIN_APPLY_SPLASH_MS}`,
      'waitExitThenApplyUpdate',
      'quit',
    ]);

    const simSleeps: number[] = [];
    const simUpdater = new VoidUpdater({
      isPackaged: () => false,
      getAppVersion: () => '1.4.0',
      relaunch: vi.fn(),
      exit: vi.fn(),
      sleep: async (ms) => {
        simSleeps.push(ms);
      },
    });
    await simUpdater.checkForUpdates(makeConfig(true));
    await simUpdater.downloadUpdate(makeConfig(true));
    simSleeps.length = 0;
    await simUpdater.applyUpdateAndRestart(makeConfig(true));
    expect(simSleeps).toEqual([DEFAULT_MIN_APPLY_SPLASH_MS]);
  });

  it('detects Velopack ~70% delta-patching stall and trickles smoothly to cap before resolving ready', async () => {
    vi.useFakeTimers();
    try {
      const updateInfo = makeFakeUpdateInfo('1.4.1');
      let resolveDownload!: () => void;
      const emitted: Array<{ phase: string; progress?: number; message: string }> = [];

      const manager = makeFakeManager({
        checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
        downloadUpdateAsync: vi.fn().mockImplementation((_info, progress) => {
          progress?.(35);
          progress?.(70);
          // Duplicate 70 callbacks must not reset the stall timer
          progress?.(70);
          return new Promise<void>((resolve) => {
            resolveDownload = resolve;
          });
        }),
      });

      const updater = new VoidUpdater({
        isPackaged: () => true,
        getAppVersion: () => '1.4.0',
        createManager: () => manager,
        now: () => Date.now(),
        sleep: noSleep,
      });

      updater.onStatusChange((s) =>
        emitted.push({ phase: s.phase, progress: s.progress, message: s.message })
      );

      await updater.checkForUpdates(makeConfig(false));
      const dlPromise = updater.downloadUpdate(makeConfig(false));

      await vi.advanceTimersByTimeAsync(
        DOWNLOAD_STALL_THRESHOLD_MS + DOWNLOAD_TRICKLE_INTERVAL_MS * 4
      );

      const patchingEvents = emitted.filter((e) =>
        e.message.includes('Applying patch & verifying Void v1.4.1...')
      );
      expect(patchingEvents.length).toBeGreaterThanOrEqual(2);
      expect(patchingEvents[0].progress).toBeGreaterThan(70);
      expect(patchingEvents[patchingEvents.length - 1].progress).toBeLessThanOrEqual(
        DOWNLOAD_TRICKLE_MAX_PROGRESS
      );

      // Advance far enough to verify trickle caps at DOWNLOAD_TRICKLE_MAX_PROGRESS
      await vi.advanceTimersByTimeAsync(DOWNLOAD_TRICKLE_INTERVAL_MS * 40);
      const maxProgress = Math.max(
        ...emitted
          .filter((e) => e.phase === 'downloading')
          .map((e) => e.progress ?? 0)
      );
      expect(maxProgress).toBe(DOWNLOAD_TRICKLE_MAX_PROGRESS);

      resolveDownload();
      const result = await dlPromise;
      expect(result.phase).toBe('ready');
      expect(result.progress).toBe(100);
      expect(emitted).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ phase: 'downloading', progress: 100 }),
          expect.objectContaining({ phase: 'ready', progress: 100 }),
        ])
      );

      const eventCountAfterReady = emitted.length;
      await vi.advanceTimersByTimeAsync(DOWNLOAD_TRICKLE_INTERVAL_MS * 5);
      expect(emitted.length).toBe(eventCountAfterReady);
    } finally {
      vi.useRealTimers();
    }
  });

  it('resets patching state when Velopack falls back from delta to full package download', async () => {
    vi.useFakeTimers();
    try {
      const updateInfo = makeFakeUpdateInfo('1.4.1');
      let emitProgress!: (perc: number) => void;
      let resolveDownload!: () => void;
      const emitted: Array<{ phase: string; progress?: number; message: string }> = [];

      const manager = makeFakeManager({
        checkForUpdatesAsync: vi.fn().mockResolvedValue(updateInfo),
        downloadUpdateAsync: vi.fn().mockImplementation((_info, progress) => {
          emitProgress = progress!;
          progress?.(70);
          return new Promise<void>((resolve) => {
            resolveDownload = resolve;
          });
        }),
      });

      const updater = new VoidUpdater({
        isPackaged: () => true,
        getAppVersion: () => '1.4.0',
        createManager: () => manager,
        now: () => Date.now(),
        sleep: noSleep,
      });

      updater.onStatusChange((s) =>
        emitted.push({ phase: s.phase, progress: s.progress, message: s.message })
      );

      await updater.checkForUpdates(makeConfig(false));
      const dlPromise = updater.downloadUpdate(makeConfig(false));

      await vi.advanceTimersByTimeAsync(
        DOWNLOAD_STALL_THRESHOLD_MS + DOWNLOAD_TRICKLE_INTERVAL_MS * 2
      );
      expect(
        emitted.some((e) => e.message.includes('Applying patch & verifying Void v1.4.1...'))
      ).toBe(true);

      // Simulate Velopack falling back from delta patch to full package download
      emitProgress(10);
      expect(emitted[emitted.length - 1]).toEqual({
        phase: 'downloading',
        progress: 10,
        message: 'Downloading Void v1.4.1...',
      });

      emitProgress(100);
      resolveDownload();
      const result = await dlPromise;
      expect(result.phase).toBe('ready');
      expect(result.progress).toBe(100);
    } finally {
      vi.useRealTimers();
    }
  });

  it('plays post-update finalizing splash without re-checking network when isPostUpdate is true', async () => {
    let clock = 0;
    const sleeps: number[] = [];
    const manager = makeFakeManager();
    const emitted: Array<{ phase: string; message: string }> = [];

    const updater = new VoidUpdater({
      isPackaged: () => true,
      getAppVersion: () => '1.3.1',
      createManager: () => manager,
      now: () => clock,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock += ms;
      },
    });

    updater.onStatusChange((s) => emitted.push({ phase: s.phase, message: s.message }));

    const result = await updater.runBootUpdateCheck(makeConfig(false), {
      isPostUpdate: true,
      waitForSplashVisible: () => Promise.resolve(),
    });

    expect(result).toEqual({ shouldRestart: false });
    expect(manager.checkForUpdatesAsync).not.toHaveBeenCalled();
    expect(sleeps).toEqual([DEFAULT_MIN_POST_UPDATE_SPLASH_MS - 1000, 1000]);
    expect(emitted).toEqual([
      { phase: 'installing', message: 'Finalizing Void v1.3.1...' },
      { phase: 'up-to-date', message: 'Updated to Void v1.3.1!' },
    ]);
  });
});

describe('shouldShowDashboardOnStartup', () => {
  it('stays hidden on normal launch when show_dashboard_on_startup is false', () => {
    const result = shouldShowDashboardOnStartup({
      showDashboardOnStartup: false,
      argv: ['Void.exe'],
      velopackHookTriggered: false,
      previousVersion: '1.1.7',
      currentVersion: '1.1.7',
      isPackaged: true,
    });
    expect(result).toEqual({ show: false, versionChanged: false });
  });

  it('shows dashboard when --post-update flag is present', () => {
    const result = shouldShowDashboardOnStartup({
      showDashboardOnStartup: false,
      argv: ['Void.exe', '--post-update'],
      velopackHookTriggered: false,
      previousVersion: '1.1.7',
      currentVersion: '1.1.7',
      isPackaged: true,
    });
    expect(result.show).toBe(true);
  });

  it('shows dashboard when Velopack onRestarted/onFirstRun hook fired', () => {
    const result = shouldShowDashboardOnStartup({
      showDashboardOnStartup: false,
      argv: ['Void.exe'],
      velopackHookTriggered: true,
      previousVersion: '1.1.7',
      currentVersion: '1.1.7',
      isPackaged: true,
    });
    expect(result.show).toBe(true);
  });

  it('shows dashboard and flags versionChanged after Apply on Quit update', () => {
    const result = shouldShowDashboardOnStartup({
      showDashboardOnStartup: false,
      argv: ['Void.exe'],
      velopackHookTriggered: false,
      previousVersion: '1.1.6',
      currentVersion: '1.1.7',
      isPackaged: true,
    });
    expect(result).toEqual({ show: true, versionChanged: true });
  });

  it('does not flag versionChanged in unpackaged dev mode', () => {
    const result = shouldShowDashboardOnStartup({
      showDashboardOnStartup: false,
      argv: ['electron'],
      velopackHookTriggered: false,
      previousVersion: '1.0.0',
      currentVersion: '1.1.7',
      isPackaged: false,
    });
    expect(result).toEqual({ show: false, versionChanged: false });
  });
});
