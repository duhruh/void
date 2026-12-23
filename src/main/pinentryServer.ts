import {
  GatekeeperAuditEvent,
  GatekeeperServer,
  GatekeeperServerOptions,
  LegacyPinentryRequest,
  LegacyPinentryResponse,
} from './gatekeeper/gatekeeperServer';
import type { CallerAttribution } from './gatekeeper/types';

export type { CallerAttribution, GatekeeperAuditEvent };
export type PinentryRequest = LegacyPinentryRequest;
export type PinentryResponse = LegacyPinentryResponse;

export interface PinentryServerOptions extends Omit<GatekeeperServerOptions, 'endpoint'> {
  endpoint?: string;
  /**
   * @deprecated Ignored. Loopback TCP + `pinentry-runtime.json` has been replaced
   * by OS-native authenticated IPC (Named Pipe / Unix Domain Socket).
   */
  runtimeFilePath?: string;
}

/**
 * Backwards-compatible adapter wrapping {@link GatekeeperServer}.
 * Uses OS-native authenticated IPC (zero loopback TCP ports, zero token files).
 */
export class PinentryServer extends GatekeeperServer {
  constructor(options: PinentryServerOptions) {
    const { runtimeFilePath: _deprecated, ...rest } = options;
    super(rest);
  }
}
