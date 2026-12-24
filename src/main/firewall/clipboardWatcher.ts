import * as crypto from 'crypto';
import type { PasteGuard } from './pasteGuard';
import { isOriginMismatch, type NormalizedOriginSnapshot, type OriginBridge } from './originBridge';
import type { ForegroundAppInfo, TargetInspector } from './targetInspector';
import type { PasteGuardDecision } from './types';

export const DEFAULT_CLIPBOARD_POLL_INTERVAL_MS = 500;
export const DEFAULT_OWNED_COPY_TTL_MS = 60_000;

export interface ClipboardReader {
  readText(): string;
}

export interface ClipboardInterceptEvent {
  id: string;
  timestamp: number;
  decision: PasteGuardDecision;
  target: ForegroundAppInfo;
  origin: NormalizedOriginSnapshot | null;
  originMismatch: boolean;
}

export interface ClipboardWatcherOptions {
  clipboard: ClipboardReader;
  pasteGuard: Pick<PasteGuard, 'evaluateClipboardPayload'>;
  targetInspector: Pick<TargetInspector, 'getActiveDestination'>;
  originBridge?: Pick<OriginBridge, 'getCurrentOrigin'>;
  pollIntervalMs?: number;
  ownedCopyTtlMs?: number;
  /** Optional hook to check Void-owned copies (e.g. from ClipboardSecurityManager). */
  isVoidOwned?: (text: string, ephemeralDigest: string) => boolean;
  /** Optional lookup returning allowedHosts for a matched vault handle. */
  getAllowedHostsForHandle?: (handle: string) => readonly string[] | undefined;
  onIntercept?: (event: ClipboardInterceptEvent) => void;
  now?: () => number;
}

/**
 * Lightweight clipboard watcher integrating Void-owned copy suppression,
 * foreground destination inspection, browser origin context, and PasteGuard.
 *
 * Security invariants:
 * - Never retains raw clipboard plaintext in memory (uses an ephemeral random-keyed HMAC).
 * - Never emits raw clipboard plaintext inside ClipboardInterceptEvent.
 * - Probes OS foreground windows only when clipboard content actually changes.
 */
export class ClipboardWatcher {
  private readonly clipboard: ClipboardReader;
  private readonly pasteGuard: Pick<PasteGuard, 'evaluateClipboardPayload'>;
  private readonly targetInspector: Pick<TargetInspector, 'getActiveDestination'>;
  private readonly originBridge?: Pick<OriginBridge, 'getCurrentOrigin'>;
  private readonly pollIntervalMs: number;
  private readonly ownedCopyTtlMs: number;
  private readonly isVoidOwned?: (text: string, ephemeralDigest: string) => boolean;
  private readonly getAllowedHostsForHandle?: (handle: string) => readonly string[] | undefined;
  private readonly onIntercept?: (event: ClipboardInterceptEvent) => void;
  private readonly now: () => number;

  private hmacKey: Buffer;
  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private evaluating = false;
  private generation = 0;
  private lastObservedDigest: string | null = null;
  private ownedDigests = new Map<string, number>();

  constructor(options: ClipboardWatcherOptions) {
    this.clipboard = options.clipboard;
    this.pasteGuard = options.pasteGuard;
    this.targetInspector = options.targetInspector;
    this.originBridge = options.originBridge;
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_CLIPBOARD_POLL_INTERVAL_MS;
    this.ownedCopyTtlMs = options.ownedCopyTtlMs ?? DEFAULT_OWNED_COPY_TTL_MS;
    this.isVoidOwned = options.isVoidOwned;
    this.getAllowedHostsForHandle = options.getAllowedHostsForHandle;
    this.onIntercept = options.onIntercept;
    this.now = options.now ?? (() => Date.now());
    this.hmacKey = crypto.randomBytes(32);
  }

  /**
   * Records an ephemeral HMAC digest for text copied by Void itself so the watcher
   * does not spuriously flag Void's own clipboard transactions.
   */
  markOwnedCopy(text: string): void {
    if (!text) return;
    const digest = this.computeDigest(text);
    this.ownedDigests.set(digest, this.now() + this.ownedCopyTtlMs);
    this.lastObservedDigest = digest;
  }

  clearOwnedCopies(): void {
    this.ownedDigests.clear();
  }

  start(): void {
    if (this.running) {
      return;
    }
    this.running = true;
    this.generation++;

    this.timer = setInterval(() => {
      void this.pollOnce();
    }, this.pollIntervalMs);
    if (typeof this.timer.unref === 'function') {
      this.timer.unref();
    }
  }

  stop(): void {
    this.running = false;
    this.generation++;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.lastObservedDigest = null;
    this.ownedDigests.clear();
    this.hmacKey.fill(0);
    this.hmacKey = crypto.randomBytes(32);
  }

  isRunning(): boolean {
    return this.running;
  }

  /**
   * Runs a single clipboard change inspection pass.
   * Exposed for deterministic testing and event-driven triggers.
   */
  async pollOnce(): Promise<ClipboardInterceptEvent | null> {
    if (this.evaluating) {
      return null;
    }
    const startGeneration = this.generation;

    let text: string;
    try {
      text = this.clipboard.readText();
    } catch {
      return null;
    }

    if (!text) {
      this.lastObservedDigest = null;
      return null;
    }

    const digest = this.computeDigest(text);
    if (digest === this.lastObservedDigest) {
      return null;
    }
    this.lastObservedDigest = digest;

    this.pruneExpiredOwnedDigests();
    if (this.ownedDigests.has(digest) || this.isVoidOwned?.(text, digest)) {
      return null;
    }

    this.evaluating = true;
    try {
      const origin = this.originBridge?.getCurrentOrigin() ?? null;
      const target = await this.targetInspector.getActiveDestination(origin);

      if (startGeneration !== this.generation) {
        return null;
      }

      const evaluation = await this.pasteGuard.evaluateClipboardPayload(text, {
        targetApp: target.appName,
        ...(origin ? { targetOrigin: origin.origin } : {}),
      });

      if (startGeneration !== this.generation) {
        return null;
      }

      if (evaluation.decision.action !== 'warn') {
        return null;
      }

      const originMismatch = this.detectOriginMismatch(
        evaluation.decision.matchedHandles,
        origin?.origin
      );

      const event: ClipboardInterceptEvent = {
        id: crypto.randomUUID(),
        timestamp: this.now(),
        decision: evaluation.decision,
        target,
        origin,
        originMismatch,
      };

      this.onIntercept?.(event);
      return event;
    } catch {
      return null;
    } finally {
      this.evaluating = false;
    }
  }

  private detectOriginMismatch(
    matchedHandles: readonly string[],
    targetOrigin: string | undefined
  ): boolean {
    if (!targetOrigin || matchedHandles.length === 0 || !this.getAllowedHostsForHandle) {
      return false;
    }
    for (const handle of matchedHandles) {
      const allowedHosts = this.getAllowedHostsForHandle(handle);
      if (isOriginMismatch(allowedHosts, targetOrigin)) {
        return true;
      }
    }
    return false;
  }

  private pruneExpiredOwnedDigests(): void {
    const nowMs = this.now();
    for (const [digest, expiresAt] of this.ownedDigests.entries()) {
      if (expiresAt <= nowMs) {
        this.ownedDigests.delete(digest);
      }
    }
  }

  private computeDigest(text: string): string {
    return crypto.createHmac('sha256', this.hmacKey).update(text, 'utf8').digest('hex');
  }
}
