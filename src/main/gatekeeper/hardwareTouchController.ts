import type { YubiKeyTouchPolicy } from '../securityPosture';
import type { GatekeeperPromptMode } from './types';

export const PIN_SESSION_TRUST_WINDOW_MS = 5 * 60 * 1000;
export const PRE_PIN_WARM_DELAY_MS = 750;
export const PRE_PIN_COLD_DELAY_MS = 1800;
export const PRE_PIN_UNKNOWN_DELAY_MS = 2000;
export const POST_PIN_KNOWN_ACTIVE_DELAY_MS = 550;
export const POST_PIN_UNKNOWN_DELAY_MS = 750;

export function isHardwareTouchPolicyActive(policy: YubiKeyTouchPolicy): boolean {
  return (
    policy === 'on' ||
    policy === 'fixed' ||
    policy === 'cached' ||
    policy === 'cached-fixed'
  );
}

export interface HardwareTouchHintControllerOptions {
  initialPolicy?: YubiKeyTouchPolicy;
  onShowHint: (secretLabel: string, afterPinAccepted: boolean) => void;
  onHideHint: () => void;
  onRefreshUnknownPolicy?: (force: boolean) => void;
  now?: () => number;
  pinSessionTrustWindowMs?: number;
  prePinWarmDelayMs?: number;
  prePinColdDelayMs?: number;
  prePinUnknownDelayMs?: number;
  postPinKnownActiveDelayMs?: number;
  postPinUnknownDelayMs?: number;
}

export interface InteractivePromptEndInfo {
  mode?: GatekeeperPromptMode;
  legacyAction?: 'getpin' | 'confirm' | 'message';
  ok: boolean;
}

export interface DecryptTrackingResult {
  hardwareTouchVerified: boolean;
  touchPolicy?: YubiKeyTouchPolicy;
}

export class HardwareTouchHintController {
  private decTouchPolicy: YubiKeyTouchPolicy;
  private readonly onShowHint: (secretLabel: string, afterPinAccepted: boolean) => void;
  private readonly onHideHint: () => void;
  private readonly onRefreshUnknownPolicy?: (force: boolean) => void;
  private readonly now: () => number;
  private readonly pinSessionTrustWindowMs: number;
  private readonly prePinWarmDelayMs: number;
  private readonly prePinColdDelayMs: number;
  private readonly prePinUnknownDelayMs: number;
  private readonly postPinKnownActiveDelayMs: number;
  private readonly postPinUnknownDelayMs: number;

  private activeDecryptCount = 0;
  private activeDecryptLabel = '';
  private inFlightPinPromptCount = 0;
  private interactivePromptActive = false;
  private hintVisible = false;
  private hintShownInCurrentDecrypt = false;
  private lastVerifiedDecryptAt: number | null = null;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(options: HardwareTouchHintControllerOptions) {
    this.decTouchPolicy = options.initialPolicy ?? 'unknown';
    this.onShowHint = options.onShowHint;
    this.onHideHint = options.onHideHint;
    this.onRefreshUnknownPolicy = options.onRefreshUnknownPolicy;
    this.now = options.now ?? (() => Date.now());
    this.pinSessionTrustWindowMs = options.pinSessionTrustWindowMs ?? PIN_SESSION_TRUST_WINDOW_MS;
    this.prePinWarmDelayMs = options.prePinWarmDelayMs ?? PRE_PIN_WARM_DELAY_MS;
    this.prePinColdDelayMs = options.prePinColdDelayMs ?? PRE_PIN_COLD_DELAY_MS;
    this.prePinUnknownDelayMs = options.prePinUnknownDelayMs ?? PRE_PIN_UNKNOWN_DELAY_MS;
    this.postPinKnownActiveDelayMs = options.postPinKnownActiveDelayMs ?? POST_PIN_KNOWN_ACTIVE_DELAY_MS;
    this.postPinUnknownDelayMs = options.postPinUnknownDelayMs ?? POST_PIN_UNKNOWN_DELAY_MS;
  }

  public getPolicy(): YubiKeyTouchPolicy {
    return this.decTouchPolicy;
  }

  public setPolicy(policy: YubiKeyTouchPolicy): void {
    this.decTouchPolicy = policy;
    if (policy === 'off') {
      this.dismissHint();
    }
  }

  public isHintVisible(): boolean {
    return this.hintVisible;
  }

  public canShowHint(): boolean {
    return (
      this.activeDecryptCount > 0 &&
      this.inFlightPinPromptCount === 0 &&
      !this.interactivePromptActive &&
      this.decTouchPolicy !== 'off'
    );
  }

  public hasInFlightOrActivePrompt(): boolean {
    return this.inFlightPinPromptCount > 0 || this.interactivePromptActive;
  }

  public beginDecrypt(secretPath: string): void {
    const sanitizedLabel = String(secretPath || '').slice(0, 120);
    this.activeDecryptCount += 1;
    this.activeDecryptLabel = sanitizedLabel;
    if (this.activeDecryptCount === 1) {
      this.hintShownInCurrentDecrypt = false;
    }
    this.clearTimer();

    if (this.decTouchPolicy === 'unknown') {
      this.onRefreshUnknownPolicy?.(false);
    }

    if (this.decTouchPolicy !== 'off' && !this.hasInFlightOrActivePrompt()) {
      const knownActive = isHardwareTouchPolicyActive(this.decTouchPolicy);
      const isWarm =
        knownActive &&
        this.lastVerifiedDecryptAt !== null &&
        this.now() - this.lastVerifiedDecryptAt < this.pinSessionTrustWindowMs;
      const delayMs = isWarm
        ? this.prePinWarmDelayMs
        : knownActive
          ? this.prePinColdDelayMs
          : this.prePinUnknownDelayMs;
      this.scheduleHint(delayMs, false);
    }
  }

  public endDecrypt(succeeded: boolean): DecryptTrackingResult {
    const wasHintShown = this.hintShownInCurrentDecrypt || this.hintVisible;
    const verified = isHardwareTouchPolicyActive(this.decTouchPolicy);

    if (succeeded) {
      this.lastVerifiedDecryptAt = this.now();
      if (!verified && this.decTouchPolicy === 'unknown' && wasHintShown) {
        this.onRefreshUnknownPolicy?.(true);
      }
    } else {
      this.lastVerifiedDecryptAt = null;
    }

    this.activeDecryptCount = Math.max(0, this.activeDecryptCount - 1);
    if (this.activeDecryptCount === 0) {
      this.activeDecryptLabel = '';
      this.hintShownInCurrentDecrypt = false;
      this.dismissHint();
    }

    return {
      hardwareTouchVerified: verified,
      ...(verified ? { touchPolicy: this.decTouchPolicy } : {}),
    };
  }

  public onIncomingPrompt(_action: 'getpin' | 'confirm' | 'message'): () => void {
    this.inFlightPinPromptCount += 1;
    this.clearTimer();
    if (this.hintVisible) {
      this.hintVisible = false;
      this.onHideHint();
    }

    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.inFlightPinPromptCount = Math.max(0, this.inFlightPinPromptCount - 1);
    };
  }

  public onInteractivePromptStart(): void {
    this.interactivePromptActive = true;
    this.clearTimer();
    this.hintVisible = false;
  }

  public onInteractivePromptEnd(info: InteractivePromptEndInfo): void {
    this.interactivePromptActive = false;
    this.clearTimer();

    if (info.mode === 'legacy-pin' && info.legacyAction === 'getpin') {
      if (!info.ok) {
        this.lastVerifiedDecryptAt = null;
        this.hintVisible = false;
        return;
      }

      if (this.activeDecryptCount > 0 && this.decTouchPolicy !== 'off') {
        const delayMs = isHardwareTouchPolicyActive(this.decTouchPolicy)
          ? this.postPinKnownActiveDelayMs
          : this.postPinUnknownDelayMs;
        this.scheduleHint(delayMs, true);
      }
    }
  }

  public dismissHint(): void {
    this.clearTimer();
    if (this.hintVisible) {
      this.hintVisible = false;
      this.onHideHint();
    }
  }

  private clearTimer(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  private scheduleHint(delayMs: number, afterPinAccepted: boolean): void {
    this.clearTimer();
    this.timer = setTimeout(() => {
      this.timer = null;
      if (this.canShowHint()) {
        this.hintVisible = true;
        this.hintShownInCurrentDecrypt = true;
        this.onShowHint(this.activeDecryptLabel, afterPinAccepted);
      }
    }, delayMs);
    if (typeof this.timer.unref === 'function') {
      this.timer.unref();
    }
  }
}
