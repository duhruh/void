import { randomUUID } from 'crypto';
import type {
  AgePromptHandler,
  AgePromptRequest,
  AgePromptResponse,
} from '../crypto/agePlugins';
import type {
  AgePluginPromptPayload,
  CallerAttribution,
  GatekeeperPromptRequest,
  GatekeeperPromptResponse,
} from './types';

export const DEFAULT_AGE_PROMPT_TIMEOUT_MS = 120_000;

export interface AgePluginGatekeeperBridgeOptions {
  requestPrompt: (
    req: GatekeeperPromptRequest,
    signal?: AbortSignal
  ) => Promise<GatekeeperPromptResponse>;
  onDismiss?: (promptId: string) => void;
  onLog?: (message: string) => void;
  onTouchCancelled?: (promptId: string, response: GatekeeperPromptResponse) => void;
  defaultTimeoutMs?: number;
  headless?: boolean;
  idGenerator?: () => string;
  getCaller?: () => CallerAttribution | undefined;
}

function defaultIdGenerator(): string {
  try {
    if (typeof randomUUID === 'function') {
      return `age-${randomUUID()}`;
    }
  } catch {
    // Fallback below
  }
  return `age-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function formatPluginDisplayName(plugin?: string): string {
  if (!plugin) return 'hardware key';
  const normalized = plugin.toLowerCase();
  if (normalized === 'yubikey' || normalized === 'age-plugin-yubikey') return 'YubiKey';
  if (normalized === 'fido2-hmac' || normalized === 'age-plugin-fido2-hmac') return 'FIDO2 security key';
  if (normalized === 'tpm' || normalized === 'age-plugin-tpm') return 'TPM 2.0 device';
  if (normalized === 'se' || normalized === 'age-plugin-se') return 'Touch ID / Secure Enclave';
  return plugin;
}

function buildPayload(request: AgePromptRequest): AgePluginPromptPayload {
  const plugin = request.plugin || 'age-plugin';
  const displayName = formatPluginDisplayName(request.plugin);

  if (request.kind === 'touch') {
    const message =
      request.message && request.message.trim().length > 0
        ? request.message.trim()
        : `Touch your ${displayName}…`;
    return {
      kind: 'touch',
      plugin,
      message,
      title: `Touch your ${displayName}…`,
      allowDismiss: true,
      ...(request.afterPinAccepted ? { afterPinAccepted: true } : {}),
    };
  }

  if (request.kind === 'request-secret') {
    return {
      kind: 'request-secret',
      plugin,
      message: request.message || `Enter PIN or passphrase for ${displayName}.`,
      title: `${displayName} PIN Required`,
      secretLabel: request.secretLabel || 'PIN / Passphrase',
      confirmLabel: request.confirmLabel || 'Unlock',
      rejectLabel: request.rejectLabel || 'Cancel',
      allowDismiss: false,
    };
  }

  if (request.kind === 'confirm') {
    return {
      kind: 'confirm',
      plugin,
      message: request.message || `Confirm operation requested by ${displayName}.`,
      title: `${displayName} Confirmation`,
      confirmLabel: request.confirmLabel || 'Approve',
      rejectLabel: request.rejectLabel || 'Reject',
      allowDismiss: false,
    };
  }

  return {
    kind: 'msg',
    plugin,
    message: request.message || `Message from ${displayName}.`,
    title: `${displayName} Notice`,
    confirmLabel: request.confirmLabel || 'Acknowledge',
    allowDismiss: true,
  };
}

function scrubResponseSecret(response: GatekeeperPromptResponse | undefined): void {
  if (!response || typeof response !== 'object') return;
  try {
    if ('secret' in response) {
      response.secret = undefined;
    }
    if ('pin' in response) {
      response.pin = undefined;
    }
  } catch {
    // Response object may be frozen; ignore safely.
  }
}

function isApprovedResponse(response: GatekeeperPromptResponse | undefined): boolean {
  if (!response || !response.ok) return false;
  if (
    response.decision === 'denied' ||
    response.decision === 'cancelled' ||
    response.decision === 'timeout' ||
    response.decision === 'error'
  ) {
    return false;
  }
  return true;
}

/**
 * Bridges `age-plugin` protocol prompts (`request-secret`, `confirm`, `msg`, `touch`)
 * into the unified Void Gatekeeper UI without hanging headless TTYs.
 */
export class AgePluginGatekeeperBridge {
  private readonly requestPrompt: AgePluginGatekeeperBridgeOptions['requestPrompt'];
  private readonly onDismiss?: (promptId: string) => void;
  private readonly onLog: (message: string) => void;
  private readonly onTouchCancelled?: (promptId: string, response: GatekeeperPromptResponse) => void;
  private readonly defaultTimeoutMs: number;
  private readonly headless: boolean;
  private readonly idGenerator: () => string;
  private readonly getCaller?: () => CallerAttribution | undefined;
  private readonly activeTouchControllers = new Map<string, AbortController>();

  constructor(options: AgePluginGatekeeperBridgeOptions) {
    this.requestPrompt = options.requestPrompt;
    this.onDismiss = options.onDismiss;
    this.onLog = options.onLog ?? ((msg) => console.info(msg));
    this.onTouchCancelled = options.onTouchCancelled;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_AGE_PROMPT_TIMEOUT_MS;
    this.headless = Boolean(options.headless);
    this.idGenerator = options.idGenerator ?? defaultIdGenerator;
    this.getCaller = options.getCaller;
  }

  public getActiveTouchPromptIds(): string[] {
    return Array.from(this.activeTouchControllers.keys());
  }

  public dismissPrompt(promptId: string): boolean {
    const controller = this.activeTouchControllers.get(promptId);
    if (controller) {
      this.activeTouchControllers.delete(promptId);
      if (!controller.signal.aborted) {
        controller.abort();
      }
      this.onDismiss?.(promptId);
      return true;
    }
    return false;
  }

  public dismissAllTouchPrompts(): number {
    const ids = this.getActiveTouchPromptIds();
    let count = 0;
    for (const id of ids) {
      if (this.dismissPrompt(id)) {
        count += 1;
      }
    }
    return count;
  }

  public createHandler(): AgePromptHandler {
    return (request: AgePromptRequest, signal?: AbortSignal) =>
      this.handlePrompt(request, signal);
  }

  public async handlePrompt(
    request: AgePromptRequest,
    signal?: AbortSignal
  ): Promise<AgePromptResponse> {
    if (signal?.aborted) {
      return { accepted: false };
    }

    const prefix = request.plugin ? `[age:${request.plugin}]` : '[age]';

    if (this.headless) {
      if (request.kind === 'msg' || request.kind === 'touch') {
        this.onLog(`${prefix} ${request.message}`);
        return { accepted: true };
      }
      if (request.kind === 'confirm') {
        return { accepted: false };
      }
      throw new Error(
        `Interactive ${request.kind} prompt from ${request.plugin || 'age plugin'} is not available in headless mode. ` +
          'Use Void Gatekeeper or configure an identity file via Identities & Keys.'
      );
    }

    const id = this.idGenerator();
    const caller = this.getCaller?.();
    const payload = buildPayload(request);
    const promptRequest: GatekeeperPromptRequest = {
      id,
      mode: 'age-plugin',
      ...(caller ? { caller } : {}),
      payload,
      timeoutMs: this.defaultTimeoutMs,
    };

    // Touch prompts must be non-blocking so `age` / `age-plugin-*` can continue waiting on USB hardware
    // while Gatekeeper displays the pulsing "Touch your YubiKey…" indicator.
    if (request.kind === 'touch') {
      const touchController = new AbortController();
      this.activeTouchControllers.set(id, touchController);

      const onCallerAbort = () => {
        this.dismissPrompt(id);
      };
      if (signal) {
        signal.addEventListener('abort', onCallerAbort, { once: true });
      }

      const timeoutTimer =
        this.defaultTimeoutMs > 0
          ? setTimeout(() => {
              this.dismissPrompt(id);
            }, this.defaultTimeoutMs)
          : undefined;
      if (timeoutTimer && typeof timeoutTimer.unref === 'function') {
        timeoutTimer.unref();
      }

      // Fire-and-observe: resolve immediately once dispatched so decrypt never hangs on UI.
      Promise.resolve()
        .then(() => {
          if (touchController.signal.aborted) {
            return { id, ok: false, decision: 'cancelled' } as GatekeeperPromptResponse;
          }
          return this.requestPrompt(promptRequest, touchController.signal);
        })
        .then((response) => {
          if (!isApprovedResponse(response) && !touchController.signal.aborted) {
            this.onTouchCancelled?.(id, response);
            request.onTouchCancelled?.();
          }
        })
        .catch(() => {
          // Dismissed or aborted touch prompts are expected; never leave unhandled rejections.
        })
        .finally(() => {
          if (timeoutTimer) {
            clearTimeout(timeoutTimer);
          }
          if (signal) {
            signal.removeEventListener('abort', onCallerAbort);
          }
          this.activeTouchControllers.delete(id);
        });

      return { accepted: true };
    }

    return this.awaitInteractivePrompt(promptRequest, request.kind, signal);
  }

  private async awaitInteractivePrompt(
    promptRequest: GatekeeperPromptRequest,
    kind: 'request-secret' | 'confirm' | 'msg',
    signal?: AbortSignal
  ): Promise<AgePromptResponse> {
    const controller = new AbortController();
    let settled = false;
    let abortedOrTimedOut = false;

    const cleanupDismiss = () => {
      if (!settled) {
        settled = true;
      }
      if (!controller.signal.aborted) {
        controller.abort();
      }
      this.onDismiss?.(promptRequest.id);
    };

    let timeoutTimer: ReturnType<typeof setTimeout> | undefined;
    let resolveRace!: (value: AgePromptResponse) => void;
    const racePromise = new Promise<AgePromptResponse>((resolve) => {
      resolveRace = resolve;
    });

    const onCallerAbort = () => {
      abortedOrTimedOut = true;
      cleanupDismiss();
      resolveRace({ accepted: false });
    };

    if (signal) {
      if (signal.aborted) {
        return { accepted: false };
      }
      signal.addEventListener('abort', onCallerAbort, { once: true });
    }

    if (this.defaultTimeoutMs > 0) {
      timeoutTimer = setTimeout(() => {
        abortedOrTimedOut = true;
        cleanupDismiss();
        resolveRace({ accepted: false });
      }, this.defaultTimeoutMs);
      if (typeof timeoutTimer.unref === 'function') {
        timeoutTimer.unref();
      }
    }

    const promptPromise = Promise.resolve()
      .then(() => this.requestPrompt(promptRequest, controller.signal))
      .then((response): AgePromptResponse => {
        if (abortedOrTimedOut) {
          scrubResponseSecret(response);
          return { accepted: false };
        }
        const approved = isApprovedResponse(response);
        if (kind === 'request-secret') {
          const secret =
            approved
              ? typeof response.secret === 'string'
                ? response.secret
                : typeof response.pin === 'string'
                  ? response.pin
                  : undefined
              : undefined;
          scrubResponseSecret(response);
          if (!approved || secret === undefined) {
            return { accepted: false };
          }
          return { accepted: true, secret };
        }
        scrubResponseSecret(response);
        return { accepted: approved };
      })
      .catch((): AgePromptResponse => {
        return { accepted: false };
      });

    try {
      return await Promise.race([promptPromise, racePromise]);
    } finally {
      settled = true;
      if (timeoutTimer) {
        clearTimeout(timeoutTimer);
      }
      if (signal) {
        signal.removeEventListener('abort', onCallerAbort);
      }
    }
  }
}
