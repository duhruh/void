import { app } from 'electron';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type { AppConfig } from './config';
import type {
  UpdateInfo,
  VelopackAsset,
  UpdateOptions,
  HttpSource as HttpSourceType,
  UpdateManager as UpdateManagerType,
} from 'velopack';

export type UpdatePhase =
  | 'idle'
  | 'checking'
  | 'available'
  | 'downloading'
  | 'ready'
  | 'installing'
  | 'up-to-date'
  | 'error';

export interface UpdateStatus {
  phase: UpdatePhase;
  currentVersion: string;
  targetVersion?: string;
  progress?: number; // 0..100
  message: string;
  error?: string;
  isSimulated?: boolean;
  isManagedInstall?: boolean;
}

export const DEFAULT_UPDATE_FEED_URL =
  'https://github.com/duhruh/void/releases/latest/download';

export interface UpdateManagerLike {
  getCurrentVersion(): string;
  getAppId(): string;
  isPortable(): boolean;
  getUpdatePendingRestart(): VelopackAsset | null;
  checkForUpdatesAsync(): Promise<UpdateInfo | null>;
  downloadUpdateAsync(
    update: UpdateInfo,
    progress?: (perc: number) => void
  ): Promise<void>;
  waitExitThenApplyUpdate(
    update: UpdateInfo | VelopackAsset,
    silent?: boolean,
    restart?: boolean,
    restartArgs?: string[]
  ): void;
}

export const DEFAULT_MIN_SPLASH_MS = 3500;
export const DEFAULT_MIN_APPLY_SPLASH_MS = 3500;
export const DEFAULT_MIN_POST_UPDATE_SPLASH_MS = 3500;
const SPLASH_OUTRO_READY_MS = 900;
const SPLASH_OUTRO_ERROR_MS = 1000;
const SPLASH_OUTRO_DOWNLOAD_ERROR_MS = 1200;
const SPLASH_OUTRO_POST_UPDATE_MS = 1000;

export const DOWNLOAD_STALL_THRESHOLD_MS = 1200;
export const DOWNLOAD_TRICKLE_INTERVAL_MS = 350;
export const DOWNLOAD_TRICKLE_MAX_PROGRESS = 95;
const DOWNLOAD_COMPLETE_SETTLE_MS = 300;

export interface BootUpdateCheckOptions {
  waitForSplashVisible?: () => Promise<void>;
  minDisplayMs?: number;
  isPostUpdate?: boolean;
}

export interface ApplyUpdateOptions {
  beforeExit?: () => Promise<void>;
  minDisplayMs?: number;
}

export interface VoidUpdaterDeps {
  createManager?: (url: string, timeoutMs: number) => UpdateManagerLike | null;
  getAppVersion?: () => string;
  isPackaged?: () => boolean;
  relaunch?: (args?: string[]) => void;
  exit?: (code?: number) => void;
  quit?: () => void;
  onBeforeQuit?: () => void;
  feedUrl?: string;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

const defaultSleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));

let velopackInitialized = false;
let launchedViaVelopackHook = false;

/**
 * Returns true if Velopack invoked onRestarted or onFirstRun during startup.
 */
export function wasLaunchedAfterVelopackUpdate(): boolean {
  return launchedViaVelopackHook;
}

/**
 * Determines whether the main Dashboard window should be shown on startup.
 * Ensures the main UI always surfaces after an update (even when
 * `show_dashboard_on_startup` is false) across immediate restarts, Velopack
 * startup-applied updates, and "Apply on Quit" followed by a later launch.
 */
export function shouldShowDashboardOnStartup(opts: {
  showDashboardOnStartup: boolean;
  argv: string[];
  velopackHookTriggered: boolean;
  previousVersion?: string;
  currentVersion: string;
  isPackaged: boolean;
}): { show: boolean; versionChanged: boolean } {
  const hasPostUpdateFlag = opts.argv.includes('--post-update');
  const versionChanged = Boolean(
    opts.isPackaged &&
      opts.previousVersion &&
      opts.previousVersion !== opts.currentVersion
  );
  const show = Boolean(
    opts.showDashboardOnStartup ||
      hasPostUpdateFlag ||
      opts.velopackHookTriggered ||
      versionChanged
  );
  return { show, versionChanged };
}

/**
 * Cleans up the provisioned pinentry-void binary and GPG agent registration on
 * Windows uninstall (replaces the legacy NSIS scripts/installer.nsh hook).
 */
export function cleanupPinentryOnWindowsUninstall(localAppData = process.env.LOCALAPPDATA): void {
  if (process.platform !== 'win32' || !localAppData) {
    return;
  }
  const pinentryDir = path.join(localAppData, 'Void', 'pinentry');
  const pinentryExe = path.join(pinentryDir, 'pinentry-void.exe');
  if (!fs.existsSync(pinentryExe)) {
    return;
  }
  try {
    execFileSync(pinentryExe, ['--cleanup-uninstall'], {
      timeout: 10000,
      windowsHide: true,
      stdio: 'ignore',
    });
  } catch (err) {
    console.warn('Pinentry uninstall cleanup failed:', err);
  }
  try {
    fs.unlinkSync(pinentryExe);
    fs.rmdirSync(pinentryDir);
  } catch {
    // Ignore if file is locked or directory is non-empty
  }
}

/**
 * Runs Velopack's startup lifecycle hook as early as possible in the main process.
 * Handles install/update/uninstall fast callbacks. Staged updates are applied
 * silently via runBootUpdateCheck() so users only see Void's custom splash UI.
 */
export function initVelopackApp(): void {
  if (velopackInitialized) return;
  if (
    process.env.VITEST === 'true' ||
    process.env.E2E_TEST === 'true' ||
    !app?.isPackaged
  ) {
    return;
  }
  velopackInitialized = true;
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { VelopackApp } = require('velopack');
    VelopackApp.build()
      .setAutoApplyOnStartup(false)
      .onBeforeUninstallFastCallback(() => {
        cleanupPinentryOnWindowsUninstall();
      })
      .onRestarted(() => {
        launchedViaVelopackHook = true;
      })
      .onFirstRun(() => {
        launchedViaVelopackHook = true;
      })
      .setLogger((level: string, msg: string) => {
        if (level === 'error' || level === 'warn') {
          console.warn(`[Velopack:${level}] ${msg}`);
        }
      })
      .run();
  } catch (err) {
    console.warn('VelopackApp startup hook skipped or failed:', err);
  }
}

/**
 * Resolves the stable login-item executable path.
 * On Windows Velopack installs, the active binary lives inside `<root>/current/<app>.exe`,
 * while the stable stub launcher lives one directory up at `<root>/<app>.exe`.
 * Pointing login items at the root stub ensures reopening always launches the active version.
 */
export function resolveStableExePath(execPath: string): string {
  const dir = path.dirname(execPath);
  const exeName = path.basename(execPath);
  if (process.platform === 'win32' && path.basename(dir).toLowerCase() === 'current') {
    return path.resolve(dir, '..', exeName);
  }
  return execPath;
}

function defaultCreateManager(
  url: string,
  timeoutMs: number
): UpdateManagerLike | null {
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const velopack = require('velopack') as {
      UpdateManager: typeof UpdateManagerType;
      HttpSource: typeof HttpSourceType;
    };
    const isLocalPath =
      !url.startsWith('http://') && !url.startsWith('https://');
    const source = isLocalPath
      ? url
      : new velopack.HttpSource(url, {
          Headers: [],
          TimeoutMilliseconds: timeoutMs,
        });
    const options: UpdateOptions = {
      AllowVersionDowngrade: false,
      MaximumDeltasBeforeFallback: 10,
    };
    return new velopack.UpdateManager(source, options);
  } catch (err) {
    console.warn('Velopack UpdateManager unavailable (unmanaged/dev install):', err);
    return null;
  }
}

function getTargetVersion(update: UpdateInfo | VelopackAsset): string {
  if ('TargetFullRelease' in update && update.TargetFullRelease) {
    return update.TargetFullRelease.Version;
  }
  return (update as VelopackAsset).Version;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  if (timeoutMs <= 0) return promise;
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${Math.round(timeoutMs / 1000)}s`));
    }, timeoutMs);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

export class VoidUpdater {
  private readonly deps: Required<VoidUpdaterDeps>;
  private status: UpdateStatus;
  private pendingUpdate: UpdateInfo | null = null;
  private pendingAsset: VelopackAsset | null = null;
  private updateAppliedOnExit = false;
  private activeDownload: Promise<UpdateStatus> | null = null;
  private bootCheckPromise: Promise<{ shouldRestart: boolean }> | null = null;
  private previewRunning = false;
  private readonly listeners = new Set<(status: UpdateStatus) => void>();

  constructor(deps: VoidUpdaterDeps = {}) {
    this.deps = {
      createManager: deps.createManager ?? defaultCreateManager,
      getAppVersion: deps.getAppVersion ?? (() => app.getVersion()),
      isPackaged: deps.isPackaged ?? (() => app.isPackaged),
      relaunch:
        deps.relaunch ??
        ((args?: string[]) => app.relaunch({ args: args ?? process.argv.slice(1) })),
      exit: deps.exit ?? ((code = 0) => app.exit(code)),
      quit: deps.quit ?? (() => app.quit()),
      onBeforeQuit:
        deps.onBeforeQuit ??
        (() => {
          (app as any).isQuitting = true;
        }),
      feedUrl:
        deps.feedUrl ??
        (process.env.VOID_UPDATE_URL || DEFAULT_UPDATE_FEED_URL),
      sleep: deps.sleep ?? defaultSleep,
      now: deps.now ?? (() => Date.now()),
    };

    this.status = {
      phase: 'idle',
      currentVersion: this.safeVersion(),
      message: 'Ready',
      isManagedInstall: this.deps.isPackaged(),
    };
  }

  private safeVersion(): string {
    try {
      return this.deps.getAppVersion();
    } catch {
      return '0.0.0';
    }
  }

  getStatus(): UpdateStatus {
    return { ...this.status };
  }

  onStatusChange(listener: (status: UpdateStatus) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(partial: Partial<UpdateStatus>): UpdateStatus {
    this.status = {
      ...this.status,
      currentVersion: this.safeVersion(),
      ...partial,
    };
    const snapshot = this.getStatus();
    for (const listener of this.listeners) {
      try {
        listener(snapshot);
      } catch (err) {
        console.error('Error in update status listener:', err);
      }
    }
    return snapshot;
  }

  isSimulationMode(config?: AppConfig): boolean {
    return (
      process.env.VOID_DEBUG_UPDATE === 'true' ||
      Boolean(config?.developer?.enabled && config?.developer?.simulate_updates)
    );
  }

  private createActiveManager(timeoutMs: number): UpdateManagerLike | null {
    if (!this.deps.isPackaged() && !process.env.VOID_UPDATE_URL) {
      return null;
    }
    return this.deps.createManager(this.deps.feedUrl, timeoutMs);
  }

  async checkForUpdates(
    config?: AppConfig,
    options?: { autoDownload?: boolean; timeoutMs?: number }
  ): Promise<UpdateStatus> {
    if (this.bootCheckPromise) {
      await this.bootCheckPromise;
      return this.getStatus();
    }
    return this.performCheckForUpdates(config, options);
  }

  private buildStatusSnapshot(partial: Partial<UpdateStatus>): UpdateStatus {
    return {
      ...this.status,
      currentVersion: this.safeVersion(),
      ...partial,
    };
  }

  private async performCheckForUpdates(
    config?: AppConfig,
    options?: {
      autoDownload?: boolean;
      timeoutMs?: number;
      checkingMessage?: string;
      deferTerminalEmit?: boolean;
    }
  ): Promise<UpdateStatus> {
    const timeoutMs = options?.timeoutMs ?? 10000;
    const checkingMessage = options?.checkingMessage ?? 'Checking for updates...';
    const emitTerminal = (partial: Partial<UpdateStatus>): UpdateStatus =>
      options?.deferTerminalEmit
        ? this.buildStatusSnapshot(partial)
        : this.emit(partial);

    if (this.isSimulationMode(config)) {
      this.emit({
        phase: 'checking',
        progress: undefined,
        error: undefined,
        isSimulated: true,
        isManagedInstall: true,
        message: checkingMessage,
      });
      await this.deps.sleep(450);
      this.pendingUpdate = null;
      this.pendingAsset = null;
      const available = this.emit({
        phase: 'available',
        targetVersion: '9.9.9-debug',
        progress: undefined,
        error: undefined,
        isSimulated: true,
        isManagedInstall: true,
        message: 'Update v9.9.9-debug available',
      });
      if (options?.autoDownload) {
        return this.downloadUpdate(config);
      }
      return available;
    }

    const manager = this.createActiveManager(timeoutMs);
    if (!manager) {
      return emitTerminal({
        phase: 'up-to-date',
        targetVersion: undefined,
        progress: undefined,
        error: undefined,
        isSimulated: false,
        isManagedInstall: false,
        message: 'Running in local/unmanaged mode',
      });
    }

    // If an update was already downloaded on disk and is waiting for restart, surface it immediately
    const pendingRestart = manager.getUpdatePendingRestart();
    if (pendingRestart) {
      this.pendingAsset = pendingRestart;
      return this.emit({
        phase: 'ready',
        targetVersion: pendingRestart.Version,
        progress: 100,
        error: undefined,
        isSimulated: false,
        isManagedInstall: true,
        message: `Void v${pendingRestart.Version} is ready to install`,
      });
    }

    this.emit({
      phase: 'checking',
      progress: undefined,
      error: undefined,
      isSimulated: false,
      isManagedInstall: true,
      message: checkingMessage,
    });

    try {
      const updateInfo = await withTimeout(
        manager.checkForUpdatesAsync(),
        timeoutMs,
        'Update check'
      );

      if (!updateInfo) {
        this.pendingUpdate = null;
        this.pendingAsset = null;
        return emitTerminal({
          phase: 'up-to-date',
          targetVersion: undefined,
          progress: undefined,
          error: undefined,
          isSimulated: false,
          isManagedInstall: true,
          message: 'Void is up to date',
        });
      }

      const targetVersion = getTargetVersion(updateInfo);
      this.pendingUpdate = updateInfo;
      this.pendingAsset = updateInfo.TargetFullRelease;

      const available = this.emit({
        phase: 'available',
        targetVersion,
        progress: undefined,
        error: undefined,
        isSimulated: false,
        isManagedInstall: true,
        message: `Update v${targetVersion} available`,
      });

      if (options?.autoDownload) {
        return this.downloadUpdate(config);
      }
      return available;
    } catch (err: any) {
      const errorMsg = err?.message || String(err);
      console.error('Update check failed:', errorMsg);
      return emitTerminal({
        phase: 'error',
        progress: undefined,
        error: errorMsg,
        isSimulated: false,
        isManagedInstall: true,
        message: 'Could not check for updates',
      });
    }
  }

  async downloadUpdate(config?: AppConfig): Promise<UpdateStatus> {
    if (this.activeDownload) {
      return this.activeDownload;
    }

    const simulated = this.isSimulationMode(config) || this.status.isSimulated;
    const targetVersion =
      this.status.targetVersion ||
      (this.pendingUpdate ? getTargetVersion(this.pendingUpdate) : undefined) ||
      (simulated ? '9.9.9-debug' : undefined);

    if (
      this.status.phase === 'ready' &&
      targetVersion &&
      this.status.targetVersion === targetVersion
    ) {
      return this.getStatus();
    }

    this.activeDownload = (async () => {
      if (simulated) {
        const simVersion = targetVersion || '9.9.9-debug';
        for (let progress = 0; progress <= 100; progress += 5) {
          this.emit({
            phase: 'downloading',
            targetVersion: simVersion,
            progress,
            error: undefined,
            isSimulated: true,
            isManagedInstall: true,
            message: `Downloading Void v${simVersion}...`,
          });
          if (progress < 100) {
            await this.deps.sleep(110);
          }
        }
        return this.emit({
          phase: 'ready',
          targetVersion: simVersion,
          progress: 100,
          error: undefined,
          isSimulated: true,
          isManagedInstall: true,
          message: `Void v${simVersion} is ready to install`,
        });
      }

      if (!this.pendingUpdate) {
        return this.emit({
          phase: 'error',
          error: 'No pending update to download',
          message: 'No pending update available',
        });
      }

      const manager = this.createActiveManager(0);
      if (!manager) {
        return this.emit({
          phase: 'error',
          error: 'Velopack updater unavailable',
          isManagedInstall: false,
          message: 'Updates require a Velopack install',
        });
      }

      const version = getTargetVersion(this.pendingUpdate);
      this.emit({
        phase: 'downloading',
        targetVersion: version,
        progress: 0,
        error: undefined,
        isSimulated: false,
        isManagedInstall: true,
        message: `Downloading Void v${version}...`,
      });

      let lastRawProgress = 0;
      let displayedProgress = 0;
      let lastRawProgressAt = this.deps.now();
      let isPatchingPhase = false;
      let stallTimer: ReturnType<typeof setInterval> | null = setInterval(() => {
        if (
          lastRawProgress >= 50 &&
          lastRawProgress < 100 &&
          this.deps.now() - lastRawProgressAt >= DOWNLOAD_STALL_THRESHOLD_MS
        ) {
          const enteringPatching = !isPatchingPhase;
          isPatchingPhase = true;
          const nextProgress =
            displayedProgress < DOWNLOAD_TRICKLE_MAX_PROGRESS
              ? Math.min(
                  DOWNLOAD_TRICKLE_MAX_PROGRESS,
                  displayedProgress +
                    Math.max(
                      1,
                      Math.ceil((DOWNLOAD_TRICKLE_MAX_PROGRESS - displayedProgress) * 0.08)
                    )
                )
              : displayedProgress;
          if (enteringPatching || nextProgress > displayedProgress) {
            displayedProgress = nextProgress;
            this.emit({
              phase: 'downloading',
              targetVersion: version,
              progress: displayedProgress,
              error: undefined,
              isSimulated: false,
              isManagedInstall: true,
              message: `Applying patch & verifying Void v${version}...`,
            });
          }
        }
      }, DOWNLOAD_TRICKLE_INTERVAL_MS);

      try {
        await manager.downloadUpdateAsync(this.pendingUpdate, (perc) => {
          const clamped = Math.max(0, Math.min(100, Math.round(perc)));
          if (clamped < lastRawProgress) {
            isPatchingPhase = false;
            lastRawProgress = clamped;
            displayedProgress = clamped;
            lastRawProgressAt = this.deps.now();
            this.emit({
              phase: 'downloading',
              targetVersion: version,
              progress: displayedProgress,
              error: undefined,
              isSimulated: false,
              isManagedInstall: true,
              message: `Downloading Void v${version}...`,
            });
          } else if (clamped > lastRawProgress) {
            lastRawProgress = clamped;
            lastRawProgressAt = this.deps.now();
            isPatchingPhase = false;
            displayedProgress = Math.max(displayedProgress, clamped);
            this.emit({
              phase: 'downloading',
              targetVersion: version,
              progress: displayedProgress,
              error: undefined,
              isSimulated: false,
              isManagedInstall: true,
              message: `Downloading Void v${version}...`,
            });
          }
        });

        if (stallTimer) {
          clearInterval(stallTimer);
          stallTimer = null;
        }

        if (displayedProgress < 100) {
          this.emit({
            phase: 'downloading',
            targetVersion: version,
            progress: 100,
            error: undefined,
            isSimulated: false,
            isManagedInstall: true,
            message: isPatchingPhase
              ? `Applying patch & verifying Void v${version}...`
              : `Downloading Void v${version}...`,
          });
          await this.deps.sleep(DOWNLOAD_COMPLETE_SETTLE_MS);
        }

        this.pendingAsset = this.pendingUpdate.TargetFullRelease;
        return this.emit({
          phase: 'ready',
          targetVersion: version,
          progress: 100,
          error: undefined,
          isSimulated: false,
          isManagedInstall: true,
          message: `Void v${version} is ready to install`,
        });
      } catch (err: any) {
        const errorMsg = err?.message || String(err);
        console.error('Update download failed:', errorMsg);
        return this.emit({
          phase: 'error',
          error: errorMsg,
          isSimulated: false,
          isManagedInstall: true,
          message: 'Download failed — please try again later',
        });
      } finally {
        if (stallTimer) {
          clearInterval(stallTimer);
          stallTimer = null;
        }
      }
    })();

    try {
      return await this.activeDownload;
    } finally {
      this.activeDownload = null;
    }
  }

  async applyUpdateAndRestart(
    config?: AppConfig,
    options?: ApplyUpdateOptions
  ): Promise<void> {
    const simulated = this.isSimulationMode(config) || this.status.isSimulated;
    const version =
      this.status.targetVersion ||
      (this.pendingAsset ? this.pendingAsset.Version : undefined);

    const target = simulated
      ? null
      : this.pendingAsset ?? this.pendingUpdate?.TargetFullRelease;
    if (!simulated && !target) {
      this.updateAppliedOnExit = false;
      this.emit({
        phase: 'error',
        error: 'No downloaded update ready to apply',
        message: 'No update ready to install',
      });
      throw new Error('No downloaded update ready to apply');
    }

    const manager = simulated ? null : this.createActiveManager(0);
    if (!simulated && !manager) {
      this.updateAppliedOnExit = false;
      throw new Error('Velopack updater unavailable');
    }

    this.updateAppliedOnExit = true;
    this.emit({
      phase: 'installing',
      targetVersion: version,
      progress: 100,
      error: undefined,
      isSimulated: simulated,
      isManagedInstall: true,
      message: 'Applying update & restarting...',
    });

    if (options?.beforeExit) {
      await options.beforeExit();
    }

    const minDisplayMs = options?.minDisplayMs ?? DEFAULT_MIN_APPLY_SPLASH_MS;
    if (minDisplayMs > 0) {
      await this.deps.sleep(minDisplayMs);
    }

    if (simulated) {
      const args = process.argv.slice(1).filter((a) => a !== '--post-update');
      args.push('--post-update');
      this.deps.relaunch(args);
      this.deps.exit(0);
      return;
    }

    manager!.waitExitThenApplyUpdate(target!, true, true, ['--post-update']);
    this.deps.onBeforeQuit();
    this.deps.quit();
  }

  /**
   * Called on graceful app shutdown. If an update was already downloaded to disk
   * and hasn't been scheduled yet, silently swap it in after exit so the next
   * launch always opens the new version.
   */
  applyUpdateOnQuitIfPending(): void {
    if (this.updateAppliedOnExit) return;
    if (this.status.phase !== 'ready') return;
    if (this.status.isSimulated) return;

    const target = this.pendingAsset ?? this.pendingUpdate?.TargetFullRelease;
    if (!target) return;

    const manager = this.createActiveManager(0);
    if (!manager) return;

    try {
      this.updateAppliedOnExit = true;
      manager.waitExitThenApplyUpdate(target, true, false);
    } catch (err) {
      this.updateAppliedOnExit = false;
      console.error('Failed to schedule update on quit:', err);
    }
  }

  /**
   * Orchestrates the Discord-style boot splash check.
   * Uses a short timeout so offline launches never stall.
   */
  async runBootUpdateCheck(
    config: AppConfig,
    options?: BootUpdateCheckOptions
  ): Promise<{ shouldRestart: boolean }> {
    if (this.bootCheckPromise) {
      return this.bootCheckPromise;
    }

    this.bootCheckPromise = (async () => {
      const minDisplayMs =
        options?.minDisplayMs ??
        (options?.isPostUpdate
          ? DEFAULT_MIN_POST_UPDATE_SPLASH_MS
          : DEFAULT_MIN_SPLASH_MS);
      let splashVisibleAt: number | null = null;
      const recordSplashVisible = () => {
        splashVisibleAt = this.deps.now();
      };
      const splashVisiblePromise = options?.waitForSplashVisible
        ? options.waitForSplashVisible().then(recordSplashVisible, recordSplashVisible)
        : (() => {
            recordSplashVisible();
            return Promise.resolve();
          })();

      const waitForMinimumLoading = async (outroMs: number) => {
        await splashVisiblePromise;
        const visibleSince = splashVisibleAt ?? this.deps.now();
        const targetLoadingMs = Math.max(0, minDisplayMs - outroMs);
        const remaining = Math.max(0, targetLoadingMs - (this.deps.now() - visibleSince));
        if (remaining > 0) {
          await this.deps.sleep(remaining);
        }
      };

      if (options?.isPostUpdate) {
        const version = this.safeVersion();
        const isSimulated = this.isSimulationMode(config);
        const isManagedInstall = this.deps.isPackaged() || isSimulated;
        this.emit({
          phase: 'installing',
          targetVersion: version,
          progress: 100,
          error: undefined,
          isSimulated,
          isManagedInstall,
          message: `Finalizing Void v${version}...`,
        });
        await waitForMinimumLoading(SPLASH_OUTRO_POST_UPDATE_MS);
        this.emit({
          phase: 'up-to-date',
          targetVersion: undefined,
          progress: 100,
          error: undefined,
          isSimulated,
          isManagedInstall,
          message: `Updated to Void v${version}!`,
        });
        await this.deps.sleep(SPLASH_OUTRO_POST_UPDATE_MS);
        return { shouldRestart: false };
      }

      if (!this.isSimulationMode(config) && !this.deps.isPackaged() && !process.env.VOID_UPDATE_URL) {
        this.emit({
          phase: 'checking',
          targetVersion: undefined,
          progress: undefined,
          error: undefined,
          isSimulated: false,
          isManagedInstall: false,
          message: 'Loading Void...',
        });
        await waitForMinimumLoading(SPLASH_OUTRO_READY_MS);
        this.emit({
          phase: 'up-to-date',
          targetVersion: undefined,
          progress: undefined,
          error: undefined,
          isSimulated: false,
          isManagedInstall: false,
          message: 'Opening your vault...',
        });
        await this.deps.sleep(SPLASH_OUTRO_READY_MS);
        return { shouldRestart: false };
      }

      const checkResult = await this.performCheckForUpdates(config, {
        timeoutMs: 6000,
        checkingMessage: 'Loading Void...',
        deferTerminalEmit: true,
      });

      if (checkResult.phase === 'ready') {
        await this.applyUpdateAndRestart(config, {
          beforeExit: () => splashVisiblePromise,
        });
        return { shouldRestart: true };
      }

      if (checkResult.phase === 'available') {
        const downloadResult = await this.downloadUpdate(config);
        if (downloadResult.phase === 'ready') {
          await this.applyUpdateAndRestart(config, {
            beforeExit: () => splashVisiblePromise,
          });
          return { shouldRestart: true };
        }
        this.emit({
          phase: 'error',
          error: downloadResult.error,
          isSimulated: downloadResult.isSimulated,
          isManagedInstall: downloadResult.isManagedInstall,
          message: 'Could not update — opening your vault...',
        });
        await this.deps.sleep(SPLASH_OUTRO_DOWNLOAD_ERROR_MS);
        return { shouldRestart: false };
      }

      if (checkResult.phase === 'error') {
        await waitForMinimumLoading(SPLASH_OUTRO_ERROR_MS);
        this.emit({
          phase: 'error',
          targetVersion: undefined,
          progress: undefined,
          error: checkResult.error,
          isSimulated: checkResult.isSimulated,
          isManagedInstall: checkResult.isManagedInstall,
          message: 'Offline — opening your vault...',
        });
        await this.deps.sleep(SPLASH_OUTRO_ERROR_MS);
        return { shouldRestart: false };
      }

      await waitForMinimumLoading(SPLASH_OUTRO_READY_MS);
      this.emit({
        phase: 'up-to-date',
        targetVersion: undefined,
        progress: undefined,
        error: undefined,
        isSimulated: checkResult.isSimulated,
        isManagedInstall: checkResult.isManagedInstall,
        message: 'Opening your vault...',
      });
      await this.deps.sleep(SPLASH_OUTRO_READY_MS);
      return { shouldRestart: false };
    })();

    try {
      return await this.bootCheckPromise;
    } finally {
      this.bootCheckPromise = null;
    }
  }

  /**
   * Plays a harmless simulated update cycle on the splash screen without exiting the app.
   * Invoked from Developer Mode -> Preview Update Splash.
   */
  async runSplashPreview(): Promise<void> {
    if (this.previewRunning) return;
    this.previewRunning = true;
    const savedStatus = this.getStatus();
    try {
      this.emit({
        phase: 'checking',
        targetVersion: undefined,
        progress: undefined,
        error: undefined,
        isSimulated: true,
        isManagedInstall: true,
        message: 'Checking for updates...',
      });
      await this.deps.sleep(2600);

      for (let progress = 0; progress <= 100; progress += 4) {
        this.emit({
          phase: 'downloading',
          targetVersion: '9.9.9-preview',
          progress,
          error: undefined,
          isSimulated: true,
          isManagedInstall: true,
          message: 'Downloading Void v9.9.9-preview...',
        });
        await this.deps.sleep(75);
      }

      this.emit({
        phase: 'ready',
        targetVersion: '9.9.9-preview',
        progress: 100,
        error: undefined,
        isSimulated: true,
        isManagedInstall: true,
        message: 'Update ready — preparing restart...',
      });
      await this.deps.sleep(1100);

      this.emit({
        phase: 'up-to-date',
        targetVersion: undefined,
        progress: undefined,
        error: undefined,
        isSimulated: true,
        isManagedInstall: true,
        message: 'Opening your vault...',
      });
      await this.deps.sleep(1000);
    } finally {
      this.previewRunning = false;
      this.emit(savedStatus);
    }
  }
}
