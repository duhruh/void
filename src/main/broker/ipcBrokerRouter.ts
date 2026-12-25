import { MAX_FRAME_SIZE_BYTES } from '../gatekeeper/ipcTransport';
import type { CallerAttribution } from '../gatekeeper/types';
import type { BrokerIpcAction } from './ipcClient';
import type {
  BrokerExecRequestInput,
  BrokerExecResponseResult,
  BrokerHttpRequestInput,
  BrokerHttpResponseResult,
  BrokerableEntryInfo,
} from './types';

export const MAX_SAFE_IPC_RESPONSE_BYTES = MAX_FRAME_SIZE_BYTES - 1024;

function sliceUtf8Bytes(input: string, maxBytes: number): string {
  if (maxBytes <= 0 || !input) return '';
  const buf = Buffer.from(input, 'utf-8');
  if (buf.length <= maxBytes) return input;
  let end = maxBytes;
  // Walk back off any UTF-8 continuation bytes (10xxxxxx) so we never split a multi-byte character.
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString('utf-8');
}

function byteSizeOfJson(value: unknown): number {
  return Buffer.byteLength(JSON.stringify(value), 'utf-8');
}

function fitBrokerListResponse(entries: BrokerableEntryInfo[]): Record<string, unknown> {
  const full = { ok: true, entries };
  if (byteSizeOfJson(full) <= MAX_SAFE_IPC_RESPONSE_BYTES) {
    return full;
  }
  let low = 0;
  let high = entries.length;
  let best = 0;
  while (low <= high) {
    const mid = Math.floor((low + high) / 2);
    const candidate = { ok: true, entries: entries.slice(0, mid), truncated: true };
    if (byteSizeOfJson(candidate) <= MAX_SAFE_IPC_RESPONSE_BYTES) {
      best = mid;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return { ok: true, entries: entries.slice(0, best), truncated: true };
}

function fitBrokerHttpResponse(res: BrokerHttpResponseResult): Record<string, unknown> {
  if (byteSizeOfJson(res) <= MAX_SAFE_IPC_RESPONSE_BYTES) {
    return res as unknown as Record<string, unknown>;
  }

  let base: Record<string, unknown> = { ...res, body: '', truncated: true };
  if (byteSizeOfJson(base) > MAX_SAFE_IPC_RESPONSE_BYTES) {
    base = { ...res, headers: {}, body: '', truncated: true };
  }

  const remainingBudget = Math.max(0, MAX_SAFE_IPC_RESPONSE_BYTES - byteSizeOfJson(base));
  const bodyBuf = Buffer.from(res.body || '', 'utf-8');
  const maxBodyBytes = Math.min(bodyBuf.length, remainingBudget);

  let low = 0;
  let high = maxBodyBytes;
  let bestBody = '';
  while (low <= high) {
    const mid = Math.floor((low + high) / 2);
    const truncatedBody = sliceUtf8Bytes(res.body || '', mid);
    const candidate = { ...base, body: truncatedBody };
    if (byteSizeOfJson(candidate) <= MAX_SAFE_IPC_RESPONSE_BYTES) {
      bestBody = truncatedBody;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }

  return { ...base, body: bestBody };
}

function fitBrokerExecResponse(res: BrokerExecResponseResult): Record<string, unknown> {
  if (byteSizeOfJson(res) <= MAX_SAFE_IPC_RESPONSE_BYTES) {
    return res as unknown as Record<string, unknown>;
  }

  const stdoutBufLen = Buffer.byteLength(res.stdout || '', 'utf-8');
  const stderrBufLen = Buffer.byteLength(res.stderr || '', 'utf-8');
  const totalLen = stdoutBufLen + stderrBufLen;
  const base = { ...res, stdout: '', stderr: '', truncated: true };
  const remainingBudget = Math.max(0, MAX_SAFE_IPC_RESPONSE_BYTES - byteSizeOfJson(base));

  if (totalLen === 0 || remainingBudget === 0) {
    return base;
  }

  let low = 0;
  let high = Math.min(totalLen, remainingBudget);
  let bestStdout = '';
  let bestStderr = '';

  while (low <= high) {
    const mid = Math.floor((low + high) / 2);
    const outLimit = Math.floor((mid * stdoutBufLen) / totalLen);
    const errLimit = Math.max(0, mid - outLimit);
    const candidateStdout = sliceUtf8Bytes(res.stdout || '', outLimit);
    const candidateStderr = sliceUtf8Bytes(res.stderr || '', errLimit);
    const candidate = { ...base, stdout: candidateStdout, stderr: candidateStderr };
    if (byteSizeOfJson(candidate) <= MAX_SAFE_IPC_RESPONSE_BYTES) {
      bestStdout = candidateStdout;
      bestStderr = candidateStderr;
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }

  return { ...base, stdout: bestStdout, stderr: bestStderr };
}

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

  let env: Record<string, string> | undefined;
  if (payload.env !== undefined) {
    const validatedEnv = validateStringRecord(payload.env);
    if (!validatedEnv) {
      return '"env" must be an object mapping environment variable names to string values';
    }
    env = validatedEnv;
  }

  if (
    payload.timeoutMs !== undefined &&
    (typeof payload.timeoutMs !== 'number' || !Number.isFinite(payload.timeoutMs) || payload.timeoutMs <= 0)
  ) {
    return '"timeoutMs" must be a positive number';
  }

  return {
    secrets,
    ...(env ? { env } : {}),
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
        return fitBrokerListResponse(entries);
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
        return fitBrokerHttpResponse(res);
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
        return fitBrokerExecResponse(res);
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
