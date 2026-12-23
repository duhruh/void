import * as net from 'net';
import { getGatekeeperEndpointPath, MAX_FRAME_SIZE_BYTES } from '../gatekeeper/ipcTransport';
import type {
  BrokerExecRequestInput,
  BrokerExecResponseResult,
  BrokerHttpRequestInput,
  BrokerHttpResponseResult,
  BrokerableEntryInfo,
} from './types';

export type BrokerIpcAction = 'broker_list' | 'broker_http' | 'broker_exec';

export interface BrokerIpcClientOptions {
  endpoint?: string;
  timeoutMs?: number;
}

export const DEFAULT_BROKER_IPC_TIMEOUT_MS = 60_000;

/**
 * OS-native Named Pipe / 0700 Unix Domain Socket client for Void's Agent Broker.
 * Uses bounded 64 KB NDJSON framing with zero TCP and zero token files.
 */
export async function sendBrokerIpcRequest<T = Record<string, unknown>>(
  action: BrokerIpcAction,
  payload: Record<string, unknown> = {},
  options: BrokerIpcClientOptions = {}
): Promise<T> {
  const endpoint = options.endpoint || getGatekeeperEndpointPath();
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_BROKER_IPC_TIMEOUT_MS;

  const frameObj = { ...payload, action };
  const frame = `${JSON.stringify(frameObj)}\n`;
  if (Buffer.byteLength(frame, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
    throw new Error(`IPC request exceeds maximum frame size (${MAX_FRAME_SIZE_BYTES} bytes)`);
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let buffer = '';

    const socket = net.createConnection(endpoint);

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error(`Timed out waiting for Void Gatekeeper IPC response after ${timeoutMs}ms`));
    }, timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }

    const done = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    socket.once('connect', () => {
      socket.write(frame, 'utf-8');
    });

    socket.on('data', (chunk: Buffer) => {
      if (settled) return;
      buffer += chunk.toString('utf-8');
      const nlIdx = buffer.indexOf('\n');
      if (nlIdx === -1) {
        if (Buffer.byteLength(buffer, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
          done(() => {
            socket.destroy();
            reject(new Error(`IPC response exceeds maximum frame size (${MAX_FRAME_SIZE_BYTES} bytes)`));
          });
        }
        return;
      }

      const line = buffer.slice(0, nlIdx).trim();
      if (Buffer.byteLength(line, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
        done(() => {
          socket.destroy();
          reject(new Error(`IPC response exceeds maximum frame size (${MAX_FRAME_SIZE_BYTES} bytes)`));
        });
        return;
      }

      done(() => {
        socket.end();
        try {
          resolve(JSON.parse(line) as T);
        } catch {
          reject(new Error('Invalid JSON response from Void Gatekeeper IPC server'));
        }
      });
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      done(() => {
        if (err.code === 'ENOENT' || err.code === 'ECONNREFUSED') {
          reject(new Error(`Void Gatekeeper IPC server is not running at ${endpoint}`));
          return;
        }
        reject(new Error(`Void Gatekeeper IPC error: ${err.message}`));
      });
    });

    socket.once('end', () => {
      if (settled) return;
      const trimmed = buffer.trim();
      if (!trimmed) {
        done(() => reject(new Error('Void Gatekeeper IPC server closed connection without a response')));
        return;
      }
      if (Buffer.byteLength(trimmed, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
        done(() => reject(new Error(`IPC response exceeds maximum frame size (${MAX_FRAME_SIZE_BYTES} bytes)`)));
        return;
      }
      done(() => {
        try {
          resolve(JSON.parse(trimmed) as T);
        } catch {
          reject(new Error('Invalid JSON response from Void Gatekeeper IPC server'));
        }
      });
    });
  });
}

export interface BrokerListIpcResponse {
  ok: boolean;
  entries?: BrokerableEntryInfo[];
  error?: string;
  errorMessage?: string;
}

export async function brokerListViaIpc(
  options?: BrokerIpcClientOptions
): Promise<BrokerListIpcResponse> {
  return sendBrokerIpcRequest<BrokerListIpcResponse>('broker_list', {}, options);
}

export async function brokerHttpViaIpc(
  req: BrokerHttpRequestInput,
  options?: BrokerIpcClientOptions
): Promise<BrokerHttpResponseResult> {
  return sendBrokerIpcRequest<BrokerHttpResponseResult>(
    'broker_http',
    req as unknown as Record<string, unknown>,
    options
  );
}

export async function brokerExecViaIpc(
  req: BrokerExecRequestInput,
  options?: BrokerIpcClientOptions
): Promise<BrokerExecResponseResult> {
  return sendBrokerIpcRequest<BrokerExecResponseResult>(
    'broker_exec',
    req as unknown as Record<string, unknown>,
    options
  );
}
