import type { CallerAttribution } from '../gatekeeper/types';
import type { BrokerIpcAction } from './ipcClient';
import type {
  BrokerExecRequestInput,
  BrokerExecResponseResult,
  BrokerHttpRequestInput,
  BrokerHttpResponseResult,
  BrokerableEntryInfo,
} from './types';

export interface IpcBrokerHandlers {
  listBrokerable: (caller: CallerAttribution) => Promise<BrokerableEntryInfo[]>;
  executeHttp: (
    req: BrokerHttpRequestInput,
    caller: CallerAttribution
  ) => Promise<BrokerHttpResponseResult>;
  executeSubprocess: (
    req: BrokerExecRequestInput,
    caller: CallerAttribution
  ) => Promise<BrokerExecResponseResult>;
}

export interface IpcBrokerRouterOptions {
  requireVerifiedCaller?: boolean;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function validateStringRecord(value: unknown): Record<string, string> | null {
  if (!isPlainObject(value)) return null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== 'string') return null;
    out[k] = v;
  }
  return out;
}

function parseHttpRequest(payload: Record<string, unknown>): BrokerHttpRequestInput | string {
  const handle = payload.handle;
  const method = payload.method;
  const url = payload.url;

  if (typeof handle !== 'string' || !handle.startsWith('void://')) {
    return 'Invalid or missing "handle" (must start with void://)';
  }
  if (typeof method !== 'string' || !method.trim()) {
    return 'Invalid or missing "method"';
  }
  if (typeof url !== 'string' || !url.trim()) {
    return 'Invalid or missing "url"';
  }

  let headers: Record<string, string> | undefined;
  if (payload.headers !== undefined) {
    const parsed = validateStringRecord(payload.headers);
    if (!parsed) return '"headers" must be an object mapping strings to strings';
    headers = parsed;
  }

  if (payload.body !== undefined && typeof payload.body !== 'string') {
    return '"body" must be a string';
  }

  if (
    payload.timeoutMs !== undefined &&
    (typeof payload.timeoutMs !== 'number' || !Number.isFinite(payload.timeoutMs) || payload.timeoutMs <= 0)
  ) {
    return '"timeoutMs" must be a positive number';
  }

  return {
    handle,
    method: method.trim(),
    url: url.trim(),
    ...(headers ? { headers } : {}),
    ...(typeof payload.body === 'string' ? { body: payload.body } : {}),
    ...(typeof payload.timeoutMs === 'number' ? { timeoutMs: payload.timeoutMs } : {}),
  };
}

function parseExecRequest(payload: Record<string, unknown>): BrokerExecRequestInput | string {
  const command = payload.command;
  if (typeof command !== 'string' || !command.trim()) {
    return 'Invalid or missing "command"';
  }

  const secrets = validateStringRecord(payload.secrets);
  if (!secrets) {
    return '"secrets" must be an object mapping environment variable names to void:// handles';
  }

  let args: string[] | undefined;
  if (payload.args !== undefined) {
    if (!Array.isArray(payload.args) || payload.args.some((a) => typeof a !== 'string')) {
      return '"args" must be an array of strings';
    }
    args = payload.args;
  }

  if (payload.cwd !== undefined && typeof payload.cwd !== 'string') {
    return '"cwd" must be a string';
  }

  if (
    payload.timeoutMs !== undefined &&
    (typeof payload.timeoutMs !== 'number' || !Number.isFinite(payload.timeoutMs) || payload.timeoutMs <= 0)
  ) {
    return '"timeoutMs" must be a positive number';
  }

  return {
    secrets,
    command: command.trim(),
    ...(args ? { args } : {}),
    ...(typeof payload.cwd === 'string' ? { cwd: payload.cwd } : {}),
    ...(typeof payload.timeoutMs === 'number' ? { timeoutMs: payload.timeoutMs } : {}),
  };
}

/**
 * Routes authenticated OS-native Gatekeeper IPC broker actions (`broker_list`, `broker_http`, `broker_exec`)
 * to the injected broker service handlers with strict payload validation.
 */
export function createIpcBrokerRouter(
  handlers: IpcBrokerHandlers,
  options: IpcBrokerRouterOptions = {}
): (
  action: BrokerIpcAction,
  payload: Record<string, unknown>,
  caller?: CallerAttribution
) => Promise<Record<string, unknown>> {
  return async (action, payload, caller) => {
    if (options.requireVerifiedCaller && (!caller || !caller.verified)) {
      return { ok: false, error: 'Unauthorized caller' };
    }

    const effectiveCaller: CallerAttribution = caller ?? {
      pid: 0,
      verified: false,
      transport: 'internal',
    };

    try {
      if (action === 'broker_list') {
        const entries = await handlers.listBrokerable(effectiveCaller);
        return { ok: true, entries };
      }

      if (action === 'broker_http') {
        const parsed = parseHttpRequest(payload);
        if (typeof parsed === 'string') {
          return {
            ok: false,
            status: 0,
            statusText: '',
            headers: {},
            body: '',
            scrubbedCount: 0,
            destinationHost: '',
            error: parsed,
          };
        }
        const res = await handlers.executeHttp(parsed, effectiveCaller);
        return res as unknown as Record<string, unknown>;
      }

      if (action === 'broker_exec') {
        const parsed = parseExecRequest(payload);
        if (typeof parsed === 'string') {
          return {
            ok: false,
            exitCode: null,
            stdout: '',
            stderr: '',
            scrubbedCount: 0,
            error: parsed,
          };
        }
        const res = await handlers.executeSubprocess(parsed, effectiveCaller);
        return res as unknown as Record<string, unknown>;
      }

      return { ok: false, error: `Unknown broker action: ${String(action)}` };
    } catch (err) {
      return {
        ok: false,
        error: err instanceof Error ? err.message : 'Broker operation failed',
      };
    }
  };
}
