#!/usr/bin/env node
import * as net from 'net';
import { getGatekeeperEndpointPath, MAX_FRAME_SIZE_BYTES } from '../main/gatekeeper/ipcTransport';
import {
  decodeNativeMessage,
  encodeNativeMessage,
  normalizeOrigin,
  type BrowserOriginReport,
} from '../main/firewall/originBridge';

export interface OriginHostForwardOptions {
  endpoint?: string;
  timeoutMs?: number;
}

export interface OriginHostStdioOptions extends OriginHostForwardOptions {
  stdin?: NodeJS.ReadableStream;
  stdout?: NodeJS.WritableStream;
  exit?: (code: number) => void;
}

interface GatekeeperReply {
  ok: boolean;
  origin?: string;
  connected?: boolean;
  error?: string;
}

async function sendGatekeeperFrame(
  payload: Record<string, unknown>,
  options: OriginHostForwardOptions = {},
  fallbackOrigin?: string
): Promise<GatekeeperReply> {
  const endpoint = options.endpoint || getGatekeeperEndpointPath();
  const timeoutMs = options.timeoutMs ?? 2000;
  const frame = `${JSON.stringify(payload)}\n`;

  if (Buffer.byteLength(frame, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
    return { ok: false, error: 'Payload too large' };
  }

  return new Promise((resolve) => {
    let settled = false;
    let buffer = '';
    const socket = net.createConnection(endpoint);

    const finish = (result: GatekeeperReply) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({ ok: false, error: 'Void Desktop unreachable (timeout)' });
    }, timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    socket.once('connect', () => {
      socket.write(frame, 'utf-8');
    });

    socket.on('data', (chunk: Buffer) => {
      if (settled) return;
      buffer += chunk.toString('utf-8');
      const nlIdx = buffer.indexOf('\n');
      if (nlIdx === -1) return;
      const line = buffer.slice(0, nlIdx).trim();
      try {
        const parsed = JSON.parse(line) as {
          ok?: boolean;
          origin?: string;
          connected?: boolean;
          error?: string;
          errorMessage?: string;
        };
        const outOrigin = parsed.origin || fallbackOrigin;
        const outError = parsed.error || parsed.errorMessage;
        finish({
          ok: Boolean(parsed.ok),
          ...(outOrigin ? { origin: outOrigin } : {}),
          ...(typeof parsed.connected === 'boolean' ? { connected: parsed.connected } : {}),
          ...(outError ? { error: outError } : {}),
        });
      } catch {
        finish({ ok: false, error: 'Malformed response from Void Desktop' });
      }
    });

    socket.once('error', () => {
      finish({ ok: false, error: 'Void Desktop is not running' });
    });

    socket.once('end', () => {
      finish({ ok: false, error: 'Connection closed before response' });
    });
  });
}

/**
 * Sends a zero-URL health check to Void Desktop over the OS-native
 * Gatekeeper Named Pipe / Unix Domain Socket.
 */
export async function pingVoidDesktop(
  options: OriginHostForwardOptions = {}
): Promise<{ ok: boolean; connected?: boolean; error?: string }> {
  return sendGatekeeperFrame({ action: 'origin_ping' }, options);
}

/**
 * Sends a single normalized origin report to Void Desktop over the OS-native
 * Gatekeeper Named Pipe / Unix Domain Socket.
 * Degrades cleanly if Void Desktop is closed or unreachable.
 */
export async function forwardOriginReport(
  report: BrowserOriginReport,
  options: OriginHostForwardOptions = {}
): Promise<{ ok: boolean; origin?: string; error?: string }> {
  const normalized = normalizeOrigin(report.origin);
  if (!normalized) {
    return { ok: false, error: 'Invalid origin' };
  }

  return sendGatekeeperFrame(
    {
      action: 'origin_report',
      origin: normalized.origin,
      hostname: normalized.hostname,
      updatedAt: typeof report.updatedAt === 'number' ? report.updatedAt : Date.now(),
    },
    options,
    normalized.origin
  );
}

export function startOriginHostStdio(options: OriginHostStdioOptions = {}): void {
  const stdin = options.stdin ?? process.stdin;
  const stdout = options.stdout ?? process.stdout;
  const exit = options.exit ?? ((code: number) => process.exit(code));

  let pending: Buffer = Buffer.alloc(0);
  let inFlight = 0;
  let pendingWrites = 0;
  let stdinEnded = false;
  let exited = false;

  const maybeExit = () => {
    if (!exited && stdinEnded && inFlight === 0 && pendingWrites === 0) {
      exited = true;
      exit(0);
    }
  };

  const writeResponse = (payload: Record<string, unknown>, onFlushed?: () => void) => {
    pendingWrites++;
    try {
      stdout.write(encodeNativeMessage(payload), () => {
        pendingWrites--;
        onFlushed?.();
        maybeExit();
      });
    } catch {
      // Ignore broken stdout pipe during browser shutdown
      pendingWrites--;
      onFlushed?.();
      maybeExit();
    }
  };

  stdin.on('data', (chunk: Buffer) => {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 4) {
      let decoded: { message: unknown; remaining: Buffer } | null;
      try {
        decoded = decodeNativeMessage(pending);
      } catch (err) {
        writeResponse({ ok: false, error: err instanceof Error ? err.message : 'Invalid frame' });
        pending = Buffer.alloc(0);
        return;
      }
      if (!decoded) {
        break;
      }
      pending = decoded.remaining;
      const msg = decoded.message as Record<string, unknown> | null;
      inFlight++;
      if (msg && msg.ping === true) {
        void pingVoidDesktop(options).then((res) => {
          writeResponse(res, () => {
            inFlight--;
            maybeExit();
          });
        });
      } else {
        const rawOrigin = msg && typeof msg.origin === 'string' ? msg.origin : '';
        const updatedAt = msg && typeof msg.updatedAt === 'number' ? msg.updatedAt : Date.now();
        void forwardOriginReport({ origin: rawOrigin, updatedAt }, options).then((res) => {
          writeResponse(res, () => {
            inFlight--;
            maybeExit();
          });
        });
      }
    }
  });

  stdin.on('error', () => {
    stdinEnded = true;
    maybeExit();
  });
  stdin.on('end', () => {
    stdinEnded = true;
    maybeExit();
  });
}

if (typeof require !== 'undefined' && typeof module !== 'undefined' && require.main === module) {
  startOriginHostStdio();
}
