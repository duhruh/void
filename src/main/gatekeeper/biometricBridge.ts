import { randomUUID } from 'crypto';
import type {
  BiometricPromptPayload,
  CallerAttribution,
  GatekeeperDecision,
  GatekeeperPromptRequest,
  GatekeeperPromptResponse,
} from './types';

export const DEFAULT_BIOMETRIC_TIMEOUT_MS = 60_000;
export const BIOMETRIC_FALLBACK_MARKER = 'BIOMETRIC_FALLBACK';

export type BiometricMechanism = BiometricPromptPayload['mechanism'];

export interface OsBiometricProvider {
  platform?: NodeJS.Platform;
  canPromptTouchID?: () => boolean;
  promptTouchID?: (reason: string) => Promise<void>;
  canPromptWindowsHello?: () => boolean | Promise<boolean>;
  promptWindowsHello?: (reason: string) => Promise<boolean>;
  canPromptWebAuthnPrf?: () => boolean | Promise<boolean>;
  promptWebAuthnPrf?: (reason: string) => Promise<boolean>;
}

export interface BiometricGatekeeperBridgeOptions {
  requestPrompt: (
    req: GatekeeperPromptRequest,
    signal?: AbortSignal
  ) => Promise<GatekeeperPromptResponse>;
  onDismiss?: (promptId: string) => void;
  osProvider?: OsBiometricProvider;
  defaultTimeoutMs?: number;
  idGenerator?: () => string;
}

export interface BiometricVerifyOptions {
  reason: string;
  title?: string;
  vaultId?: string;
  vaultAlias?: string;
  mechanism?: BiometricMechanism;
  fallbackAvailable?: boolean;
  caller?: CallerAttribution;
  timeoutMs?: number;
}

export interface BiometricVerifyResult {
  ok: boolean;
  decision: GatekeeperDecision;
  mechanism: BiometricMechanism;
  usedFallback?: boolean;
  errorMessage?: string;
}

export interface ElectronSystemPreferencesLike {
  canPromptTouchID?: () => boolean;
  promptTouchID?: (reason: string) => Promise<void>;
}

function defaultIdGenerator(): string {
  try {
    if (typeof randomUUID === 'function') {
      return `bio-${randomUUID()}`;
    }
  } catch {
    // Fallback below
  }
  return `bio-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function isCancelError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /\b(cancel|cancelled|canceled|dismissed|user\s+abort|aborted)\b/i.test(msg);
}

/**
 * Builds an OS biometric provider backed by Electron's `systemPreferences` (Touch ID on macOS).
 * Windows Hello / WebAuthn PRF adapters can be supplied by platform modules or tests.
 */
export function createElectronBiometricProvider(
  systemPreferences?: ElectronSystemPreferencesLike
): OsBiometricProvider {
  return {
    platform: process.platform,
    canPromptTouchID: () => {
      try {
        return Boolean(systemPreferences?.canPromptTouchID?.());
      } catch {
        return false;
      }
    },
    promptTouchID: async (reason: string) => {
      if (!systemPreferences?.promptTouchID) {
        throw new Error('Touch ID prompt API is unavailable.');
      }
      await systemPreferences.promptTouchID(reason);
    },
  };
}

/**
 * Routes platform biometric verification (`touch-id`, `windows-hello`, `webauthn-prf`, `platform`)
 * through the unified Void Gatekeeper UI with deterministic fallback and cancellation handling.
 */
export class BiometricGatekeeperBridge {
  private readonly requestPrompt: BiometricGatekeeperBridgeOptions['requestPrompt'];
  private readonly onDismiss?: (promptId: string) => void;
  private readonly osProvider: OsBiometricProvider;
  private readonly defaultTimeoutMs: number;
  private readonly idGenerator: () => string;

  constructor(options: BiometricGatekeeperBridgeOptions) {
    this.requestPrompt = options.requestPrompt;
    this.onDismiss = options.onDismiss;
    this.osProvider = options.osProvider ?? {};
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_BIOMETRIC_TIMEOUT_MS;
    this.idGenerator = options.idGenerator ?? defaultIdGenerator;
  }

  public async detectMechanism(): Promise<BiometricMechanism> {
    const platform = this.osProvider.platform ?? process.platform;

    if (platform === 'darwin') {
      try {
        if (this.osProvider.canPromptTouchID?.()) {
          return 'touch-id';
        }
      } catch {
        // Fall through to secondary checks
      }
    }

    if (platform === 'win32') {
      try {
        if (await this.osProvider.canPromptWindowsHello?.()) {
          return 'windows-hello';
        }
      } catch {
        // Fall through to secondary checks
      }
    }

    try {
      if (await this.osProvider.canPromptWebAuthnPrf?.()) {
        return 'webauthn-prf';
      }
    } catch {
      // Fall through to generic platform mechanism
    }

    if (platform === 'win32') return 'windows-hello';
    if (platform === 'darwin') return 'touch-id';
    return 'platform';
  }

  public async isAvailable(): Promise<{ available: boolean; mechanism: BiometricMechanism }> {
    const platform = this.osProvider.platform ?? process.platform;

    if (platform === 'darwin') {
      try {
        if (this.osProvider.canPromptTouchID?.()) {
          return { available: true, mechanism: 'touch-id' };
        }
      } catch {
        // Continue checking fallback mechanisms
      }
    }

    if (platform === 'win32') {
      try {
        if (await this.osProvider.canPromptWindowsHello?.()) {
          return { available: true, mechanism: 'windows-hello' };
        }
      } catch {
        // Continue checking fallback mechanisms
      }
    }

    try {
      if (await this.osProvider.canPromptWebAuthnPrf?.()) {
        return { available: true, mechanism: 'webauthn-prf' };
      }
    } catch {
      // Continue
    }

    const mechanism = await this.detectMechanism();
    return { available: false, mechanism };
  }

  public async verify(
    options: BiometricVerifyOptions,
    signal?: AbortSignal
  ): Promise<BiometricVerifyResult> {
    const mechanism = options.mechanism ?? (await this.detectMechanism());

    if (signal?.aborted) {
      return {
        ok: false,
        decision: 'cancelled',
        mechanism,
        errorMessage: 'Operation cancelled',
      };
    }

    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    const id = this.idGenerator();
    const controller = new AbortController();
    let timedOut = false;
    let aborted = false;

    const payload: BiometricPromptPayload = {
      reason: options.reason,
      ...(options.title ? { title: options.title } : {}),
      ...(options.vaultId ? { vaultId: options.vaultId } : {}),
      ...(options.vaultAlias ? { vaultAlias: options.vaultAlias } : {}),
      mechanism,
      fallbackAvailable: Boolean(options.fallbackAvailable),
    };

    const req: GatekeeperPromptRequest = {
      id,
      mode: 'biometric',
      ...(options.caller ? { caller: options.caller } : {}),
      payload,
      timeoutMs,
    };

    let timer: ReturnType<typeof setTimeout> | undefined;
    let resolveRace!: (res: GatekeeperPromptResponse) => void;
    const racePromise = new Promise<GatekeeperPromptResponse>((resolve) => {
      resolveRace = resolve;
    });

    const onCallerAbort = () => {
      aborted = true;
      if (!controller.signal.aborted) {
        controller.abort();
      }
      this.onDismiss?.(id);
      resolveRace({ id, ok: false, decision: 'cancelled', errorMessage: 'Operation cancelled' });
    };

    if (signal) {
      signal.addEventListener('abort', onCallerAbort, { once: true });
    }

    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = true;
        if (!controller.signal.aborted) {
          controller.abort();
        }
        this.onDismiss?.(id);
        resolveRace({ id, ok: false, decision: 'timeout', errorMessage: 'Biometric prompt timed out' });
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }
    }

    try {
      const uiResponse = await Promise.race([
        Promise.resolve().then(() => this.requestPrompt(req, controller.signal)),
        racePromise,
      ]);

      if (aborted) {
        return {
          ok: false,
          decision: 'cancelled',
          mechanism,
          errorMessage: 'Operation cancelled',
        };
      }
      if (timedOut || uiResponse.decision === 'timeout') {
        return {
          ok: false,
          decision: 'timeout',
          mechanism,
          errorMessage: uiResponse.errorMessage || 'Biometric prompt timed out',
        };
      }
      if (!uiResponse.ok) {
        if (uiResponse.errorMessage === BIOMETRIC_FALLBACK_MARKER) {
          return {
            ok: false,
            decision: 'denied',
            mechanism,
            usedFallback: true,
            errorMessage: 'User chose passphrase fallback',
          };
        }
        return {
          ok: false,
          decision: uiResponse.decision ?? 'cancelled',
          mechanism,
          ...(uiResponse.errorMessage ? { errorMessage: uiResponse.errorMessage } : {}),
        };
      }

      // User approved verifying with platform biometrics; invoke OS prompt if available.
      return await this.invokeOsBiometricPrompt(mechanism, options, controller.signal, racePromise);
    } catch (err) {
      return {
        ok: false,
        decision: isCancelError(err) ? 'cancelled' : 'error',
        mechanism,
        errorMessage: err instanceof Error ? err.message : String(err),
      };
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
      if (signal) {
        signal.removeEventListener('abort', onCallerAbort);
      }
    }
  }

  private async invokeOsBiometricPrompt(
    mechanism: BiometricMechanism,
    options: BiometricVerifyOptions,
    signal: AbortSignal,
    racePromise: Promise<GatekeeperPromptResponse>
  ): Promise<BiometricVerifyResult> {
    if (signal.aborted) {
      return { ok: false, decision: 'cancelled', mechanism, errorMessage: 'Operation cancelled' };
    }

    const osOutcomePromise = (async (): Promise<BiometricVerifyResult> => {
      if (mechanism === 'touch-id') {
        if (!this.osProvider.canPromptTouchID?.() || !this.osProvider.promptTouchID) {
          return {
            ok: false,
            decision: options.fallbackAvailable ? 'denied' : 'error',
            mechanism,
            ...(options.fallbackAvailable ? { usedFallback: true } : {}),
            errorMessage: 'Touch ID is unavailable on this device.',
          };
        }
        await this.osProvider.promptTouchID(options.reason);
        return { ok: true, decision: 'approved', mechanism };
      }

      if (mechanism === 'windows-hello') {
        const available = await this.osProvider.canPromptWindowsHello?.();
        if (!available || !this.osProvider.promptWindowsHello) {
          return {
            ok: false,
            decision: options.fallbackAvailable ? 'denied' : 'error',
            mechanism,
            ...(options.fallbackAvailable ? { usedFallback: true } : {}),
            errorMessage: 'Windows Hello is unavailable on this device.',
          };
        }
        const ok = await this.osProvider.promptWindowsHello(options.reason);
        return ok
          ? { ok: true, decision: 'approved', mechanism }
          : { ok: false, decision: 'cancelled', mechanism, errorMessage: 'Windows Hello verification cancelled' };
      }

      if (mechanism === 'webauthn-prf') {
        const available = await this.osProvider.canPromptWebAuthnPrf?.();
        if (!available || !this.osProvider.promptWebAuthnPrf) {
          return {
            ok: false,
            decision: options.fallbackAvailable ? 'denied' : 'error',
            mechanism,
            ...(options.fallbackAvailable ? { usedFallback: true } : {}),
            errorMessage: 'WebAuthn PRF authenticator is unavailable.',
          };
        }
        const ok = await this.osProvider.promptWebAuthnPrf(options.reason);
        return ok
          ? { ok: true, decision: 'approved', mechanism }
          : { ok: false, decision: 'cancelled', mechanism, errorMessage: 'WebAuthn PRF verification cancelled' };
      }

      return {
        ok: false,
        decision: options.fallbackAvailable ? 'denied' : 'error',
        mechanism,
        ...(options.fallbackAvailable ? { usedFallback: true } : {}),
        errorMessage: 'No platform biometric verifier is available.',
      };
    })();

    const raceOutcome = racePromise.then(
      (res): BiometricVerifyResult => ({
        ok: false,
        decision: res.decision ?? 'timeout',
        mechanism,
        errorMessage: res.errorMessage || 'Biometric prompt timed out',
      })
    );

    try {
      return await Promise.race([osOutcomePromise, raceOutcome]);
    } catch (err) {
      return {
        ok: false,
        decision: isCancelError(err) ? 'cancelled' : 'error',
        mechanism,
        errorMessage: err instanceof Error ? err.message : String(err),
      };
    }
  }
}
