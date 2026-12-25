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

  const endpoint = options.endpoint || getGatekeeperEndpointPath();
  const timeoutMs = options.timeoutMs ?? 2000;
  const frame = `${JSON.stringify({
    action: 'origin_report',
    origin: normalized.origin,
    hostname: normalized.hostname,
    updatedAt: typeof report.updatedAt === 'number' ? report.updatedAt : Date.now(),
  })}\n`;

  if (Buffer.byteLength(frame, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
    return { ok: false, error: 'Payload too large' };
  }

  return new Promise((resolve) => {
    let settled = false;
    let buffer = '';
    const socket = net.createConnection(endpoint);

    const finish = (result: { ok: boolean; origin?: string; error?: string }) => {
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
        const parsed = JSON.parse(line) as { ok?: boolean; origin?: string; error?: string };
        finish({
          ok: Boolean(parsed.ok),
          ...(parsed.origin ? { origin: parsed.origin } : { origin: normalized.origin }),
          ...(parsed.error ? { error: parsed.error } : {}),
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

export function startOriginHostStdio(options: OriginHostForwardOptions = {}): void {
  let pending: Buffer = Buffer.alloc(0);

  const writeResponse = (payload: Record<string, unknown>) => {
    try {
      process.stdout.write(encodeNativeMessage(payload));
    } catch {
      // Ignore broken stdout pipe during browser shutdown
    }
  };

  process.stdin.on('data', (chunk: Buffer) => {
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
      const rawOrigin = msg && typeof msg.origin === 'string' ? msg.origin : '';
      const updatedAt = msg && typeof msg.updatedAt === 'number' ? msg.updatedAt : Date.now();
      void forwardOriginReport({ origin: rawOrigin, updatedAt }, options).then((res) => {
        writeResponse(res);
      });
    }
  });

  process.stdin.on('error', () => {
    process.exit(0);
  });
  process.stdin.on('end', () => {
    process.exit(0);
  });
}

if (typeof require !== 'undefined' && typeof module !== 'undefined' && require.main === module) {
  startOriginHostStdio();
}
