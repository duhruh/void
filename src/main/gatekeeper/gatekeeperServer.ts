import * as fs from 'fs';
import {
  ExpectedPeerIdentity,
  GatekeeperTransport,
  getGatekeeperEndpointPath,
  MAX_FRAME_SIZE_BYTES,
  NativeBridgeTransport,
  NodeSocketTransport,
  PeerCredentialVerifier,
  validatePeerIdentity,
} from './ipcTransport';
import {
  analyzeIntentDeterministically,
  sanitizeAdvisoryIntentSummary,
} from '../core/ai/intentAnalyzer';
import type { BrokerIntentSummary } from '../core/ai/types';
import {
  resolveCallerAttribution,
  ResolveCallerOptions,
  VerifiedPeer,
} from './peerInfo';
import type { CallerAttribution, GatekeeperDecision } from './types';
import type { BrowserOriginReport } from '../firewall/originBridge';

export interface LegacyPinentryRequest {
  action: 'getpin' | 'confirm' | 'message';
  title: string;
  desc: string;
  prompt: string;
  error: string;
  okLabel: string;
  cancelLabel: string;
  notOkLabel: string;
  repeatPrompt: string;
  repeatError: string;
  qualityBar: string;
  keyInfo: string;
  caller?: CallerAttribution;
  intentSummary?: BrokerIntentSummary;
}

export interface LegacyPinentryResponse {
  ok: boolean;
  pin?: string;
  errorCode?: number;
  errorMessage?: string;
  decision?: GatekeeperDecision;
}

export interface GatekeeperAuditEvent {
  action: 'getpin' | 'confirm' | 'message';
  decision: GatekeeperDecision;
  caller?: CallerAttribution;
  keyInfo?: string;
  timestamp: string;
}

export type BrokerIpcAction = 'broker_list' | 'broker_http' | 'broker_exec';

interface RawGatekeeperMessage extends Partial<Omit<LegacyPinentryRequest, 'action' | 'caller'>> {
  action?: 'getpin' | 'confirm' | 'message' | 'shutdown' | 'origin_report' | 'origin_ping' | BrokerIpcAction;
  [key: string]: unknown;
}

export interface GatekeeperServerOptions {
  endpoint?: string;
  bridgeBinaryPath?: string;
  transport?: GatekeeperTransport;
  verifyPeer?: PeerCredentialVerifier;
  expectedIdentity?: ExpectedPeerIdentity;
  requireVerifiedPeer?: boolean;
  resolveCaller?: (peer: VerifiedPeer) => Promise<CallerAttribution>;
  callerOptions?: ResolveCallerOptions;
  onPrompt: (req: LegacyPinentryRequest) => Promise<LegacyPinentryResponse>;
  /**
   * Fires synchronously as soon as an authenticated prompt frame (`getpin` | `confirm` | `message`)
   * arrives, BEFORE async caller attribution, intent analysis, or prompt queueing.
   * May return an idempotent cleanup callback invoked when the prompt finishes or fails.
   */
  onPromptReceived?: (action: 'getpin' | 'confirm' | 'message') => (() => void) | void;
  onShutdown?: () => void;
  onAuditDecision?: (event: GatekeeperAuditEvent) => void;
  onBrokerAction?: (
    action: BrokerIpcAction,
    payload: Record<string, unknown>,
    caller?: CallerAttribution
  ) => Promise<Record<string, unknown>>;
  onOriginReport?: (
    report: BrowserOriginReport,
    caller?: CallerAttribution
  ) => { ok: boolean; origin?: string; error?: string };
  /**
   * Optional advisory intent analyzer.
   * Hard security invariant: output is strictly advisory (attached as `req.intentSummary`);
   * it never skips `onPrompt`, auto-approves requests, or mutates prompt decisions.
   */
  intentAnalyzer?: (
    req: LegacyPinentryRequest
  ) => Promise<BrokerIntentSummary | undefined> | BrokerIntentSummary | undefined;
}

const ERR_CANCELLED = 83886179;
const ERR_UNKNOWN_COMMAND = 536871187;

function inferDecision(res: LegacyPinentryResponse): GatekeeperDecision {
  if (res.decision) return res.decision;
  if (res.ok) return 'approved';
  if (res.errorCode === ERR_CANCELLED) return 'cancelled';
  return 'denied';
}

/**
 * OS-native authenticated Gatekeeper IPC server.
 * Replaces loopback TCP + bearer token file IPC with Named Pipes (Windows)
 * and verified 0700/0600 Unix Domain Sockets (Linux/macOS) with kernel peer attribution.
 */
export class GatekeeperServer {
  private readonly endpoint: string;
  private readonly transport: GatekeeperTransport;
  private readonly expectedIdentity?: ExpectedPeerIdentity;
  private readonly requireVerifiedPeer: boolean;
  private readonly resolveCallerFn: (peer: VerifiedPeer) => Promise<CallerAttribution>;
  private readonly onPrompt: (req: LegacyPinentryRequest) => Promise<LegacyPinentryResponse>;
  private readonly onPromptReceived?: GatekeeperServerOptions['onPromptReceived'];
  private readonly onShutdown?: () => void;
  private readonly onAuditDecision?: (event: GatekeeperAuditEvent) => void;
  private readonly onBrokerAction?: (
    action: BrokerIpcAction,
    payload: Record<string, unknown>,
    caller?: CallerAttribution
  ) => Promise<Record<string, unknown>>;
  private readonly onOriginReport?: (
    report: BrowserOriginReport,
    caller?: CallerAttribution
  ) => { ok: boolean; origin?: string; error?: string };
  private readonly intentAnalyzer?: (
    req: LegacyPinentryRequest
  ) => Promise<BrokerIntentSummary | undefined> | BrokerIntentSummary | undefined;
  private queue: Promise<void> = Promise.resolve();
  private started = false;

  constructor(options: GatekeeperServerOptions) {
    this.endpoint = options.endpoint || getGatekeeperEndpointPath();
    this.expectedIdentity = options.expectedIdentity;
    this.requireVerifiedPeer = options.requireVerifiedPeer ?? Boolean(options.verifyPeer || options.expectedIdentity);
    this.resolveCallerFn =
      options.resolveCaller ?? ((peer) => resolveCallerAttribution(peer, options.callerOptions));
    this.onPrompt = options.onPrompt;
    this.onPromptReceived = options.onPromptReceived;
    this.onShutdown = options.onShutdown;
    this.onAuditDecision = options.onAuditDecision;
    this.onBrokerAction = options.onBrokerAction;
    this.onOriginReport = options.onOriginReport;
    this.intentAnalyzer = options.intentAnalyzer;

    if (options.transport) {
      this.transport = options.transport;
    } else if (options.bridgeBinaryPath && fs.existsSync(options.bridgeBinaryPath)) {
      this.transport = new NativeBridgeTransport(options.bridgeBinaryPath, this.endpoint);
    } else {
      this.transport = new NodeSocketTransport({
        endpoint: this.endpoint,
        verifyPeer: options.verifyPeer,
        expectedIdentity: options.expectedIdentity,
        requireVerifiedPeer: this.requireVerifiedPeer,
      });
    }
  }

  public getEndpoint(): string {
    return this.transport.getEndpoint();
  }

  public getTransportKind(): 'native-bridge' | 'node-socket' {
    return this.transport.getKind();
  }

  public async start(): Promise<void> {
    if (this.started) {
      return;
    }
    await this.transport.start((ctx) => this.handleRawRequest(ctx.peer, ctx.rawPayload));
    this.started = true;
  }

  public async stop(): Promise<void> {
    this.started = false;
    await this.transport.stop();
  }

  private async handleRawRequest(
    peer: VerifiedPeer | undefined,
    rawPayload: string
  ): Promise<Record<string, unknown>> {
    if (Buffer.byteLength(rawPayload, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
      return { ok: false, errorCode: ERR_CANCELLED, errorMessage: 'Request too large' };
    }

    // Fail closed if peer identity verification is required or a peer was supplied with mismatched credentials.
    if (this.requireVerifiedPeer || (peer && this.expectedIdentity)) {
      const check = validatePeerIdentity(peer, this.expectedIdentity ?? {});
      if (!check.ok) {
        return { ok: false, errorCode: ERR_CANCELLED, errorMessage: 'Unauthorized' };
      }
    } else if (peer && !peer.verified) {
      return { ok: false, errorCode: ERR_CANCELLED, errorMessage: 'Unauthorized' };
    }

    let msg: RawGatekeeperMessage;
    try {
      msg = JSON.parse(rawPayload) as RawGatekeeperMessage;
    } catch {
      return { ok: false, errorCode: ERR_CANCELLED, errorMessage: 'Invalid JSON' };
    }

    if (!msg || typeof msg !== 'object') {
      return { ok: false, errorCode: ERR_CANCELLED, errorMessage: 'Invalid JSON' };
    }

    if (msg.action === 'shutdown') {
      if (this.onShutdown) {
        setImmediate(() => this.onShutdown?.());
      }
      return { ok: true };
    }

    if (msg.action === 'origin_report') {
      if (!this.onOriginReport) {
        return { ok: false, errorCode: ERR_UNKNOWN_COMMAND, errorMessage: 'Origin bridge is not enabled' };
      }
      const report: BrowserOriginReport = {
        origin: typeof msg.origin === 'string' ? msg.origin : '',
        ...(typeof msg.hostname === 'string' ? { hostname: msg.hostname } : {}),
        ...(typeof msg.updatedAt === 'number' ? { updatedAt: msg.updatedAt } : {}),
      };
      return this.onOriginReport(report, undefined);
    }

    if (msg.action === 'origin_ping') {
      if (!this.onOriginReport) {
        return { ok: false, errorCode: ERR_UNKNOWN_COMMAND, errorMessage: 'Origin bridge is not enabled' };
      }
      return { ok: true, connected: true };
    }

    const isBrokerAction =
      msg.action === 'broker_list' ||
      msg.action === 'broker_http' ||
      msg.action === 'broker_exec';

    if (
      !isBrokerAction &&
      msg.action !== 'getpin' &&
      msg.action !== 'confirm' &&
      msg.action !== 'message'
    ) {
      return { ok: false, errorCode: ERR_UNKNOWN_COMMAND, errorMessage: 'Unknown action' };
    }

    let released = false;
    let incomingCleanup: (() => void) | void;
    const releaseIncomingPrompt = () => {
      if (released) return;
      released = true;
      try {
        incomingCleanup?.();
      } catch {
        // Lifecycle cleanup must never break prompt responses
      }
    };

    if (!isBrokerAction && this.onPromptReceived) {
      try {
        incomingCleanup = this.onPromptReceived(msg.action as 'getpin' | 'confirm' | 'message');
      } catch {
        // Lifecycle hook errors must never block prompt handling
      }
    }

    let handedOffToQueue = false;
    try {
      let caller: CallerAttribution | undefined;
      if (peer) {
        try {
          caller = await this.resolveCallerFn(peer);
        } catch {
          caller = {
            pid: peer.pid,
            ...(typeof peer.uid === 'number' ? { uid: peer.uid } : {}),
            ...(typeof peer.gid === 'number' ? { gid: peer.gid } : {}),
            ...(peer.sid ? { sid: peer.sid } : {}),
            verified: peer.verified,
            transport: peer.transport,
          };
        }
      }

      if (isBrokerAction) {
        if (!this.onBrokerAction) {
          return { ok: false, errorCode: ERR_UNKNOWN_COMMAND, errorMessage: 'Broker actions are not enabled' };
        }
        try {
          return await this.onBrokerAction(msg.action as BrokerIpcAction, msg as Record<string, unknown>, caller);
        } catch (err: unknown) {
          return {
            ok: false,
            errorCode: ERR_CANCELLED,
            errorMessage: err instanceof Error ? err.message : 'Broker operation failed',
          };
        }
      }

      const req: LegacyPinentryRequest = {
        action: msg.action as 'getpin' | 'confirm' | 'message',
        title: typeof msg.title === 'string' ? msg.title : '',
        desc: typeof msg.desc === 'string' ? msg.desc : '',
        prompt: typeof msg.prompt === 'string' ? msg.prompt : '',
        error: typeof msg.error === 'string' ? msg.error : '',
        okLabel: typeof msg.okLabel === 'string' ? msg.okLabel : '',
        cancelLabel: typeof msg.cancelLabel === 'string' ? msg.cancelLabel : '',
        notOkLabel: typeof msg.notOkLabel === 'string' ? msg.notOkLabel : '',
        repeatPrompt: typeof msg.repeatPrompt === 'string' ? msg.repeatPrompt : '',
        repeatError: typeof msg.repeatError === 'string' ? msg.repeatError : '',
        qualityBar: typeof msg.qualityBar === 'string' ? msg.qualityBar : '',
        keyInfo: typeof msg.keyInfo === 'string' ? msg.keyInfo : '',
        ...(caller ? { caller } : {}),
      };

      // Attach strictly advisory intent summary; never fail open or bypass human consent.
      if (this.intentAnalyzer) {
        const baseline = analyzeIntentDeterministically({
          action: req.action,
          title: req.title,
          desc: req.desc,
          keyInfo: req.keyInfo,
          caller: req.caller,
        });
        try {
          const candidate = await this.intentAnalyzer(req);
          req.intentSummary = candidate
            ? sanitizeAdvisoryIntentSummary(candidate, baseline)
            : baseline;
        } catch {
          req.intentSummary = baseline;
        }
      }

      // Serialize prompts so concurrent gpg calls never clobber each other.
      handedOffToQueue = true;
      return new Promise<Record<string, unknown>>((resolve) => {
        this.queue = this.queue
          .then(async () => {
            let response: LegacyPinentryResponse;
            try {
              response = await this.onPrompt(req);
            } catch (err: unknown) {
              response = {
                ok: false,
                errorCode: ERR_CANCELLED,
                errorMessage: err instanceof Error ? err.message : 'Operation cancelled',
              };
            }

            if (this.onAuditDecision) {
              try {
                this.onAuditDecision({
                  action: req.action,
                  decision: inferDecision(response),
                  caller: req.caller,
                  keyInfo: req.keyInfo || undefined,
                  timestamp: new Date().toISOString(),
                });
              } catch {
                // Audit hooks must never break prompt responses
              }
            }

            resolve(response as unknown as Record<string, unknown>);
          })
          .catch(() => {
            resolve({ ok: false, errorCode: ERR_CANCELLED, errorMessage: 'Operation cancelled' });
          })
          .finally(() => {
            releaseIncomingPrompt();
          });
      });
    } finally {
      if (!handedOffToQueue) {
        releaseIncomingPrompt();
      }
    }
  }
}
