#!/usr/bin/env node
import * as path from 'path';
import * as readline from 'readline';
import {
  brokerExecViaIpc,
  brokerHttpViaIpc,
  brokerListViaIpc,
  BrokerIpcClientOptions,
  BrokerListIpcResponse,
} from '../main/broker/ipcClient';
import type {
  BrokerExecRequestInput,
  BrokerExecResponseResult,
  BrokerHttpRequestInput,
  BrokerHttpResponseResult,
} from '../main/broker/types';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const VOID_MCP_SERVER_NAME = 'void-mcp';
export const VOID_MCP_SERVER_VERSION = '1.7.0';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result: Record<string, unknown>;
}

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  error: {
    code: number;
    message: string;
  };
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export interface VoidMcpDeps {
  listViaIpc?: (options?: BrokerIpcClientOptions) => Promise<BrokerListIpcResponse>;
  httpViaIpc?: (
    req: BrokerHttpRequestInput,
    options?: BrokerIpcClientOptions
  ) => Promise<BrokerHttpResponseResult>;
  execViaIpc?: (
    req: BrokerExecRequestInput,
    options?: BrokerIpcClientOptions
  ) => Promise<BrokerExecResponseResult>;
  endpoint?: string;
}

const ERR_PARSE = -32700;
const ERR_INVALID_REQUEST = -32600;
const ERR_METHOD_NOT_FOUND = -32601;
const ERR_INVALID_PARAMS = -32602;

export const VOID_MCP_TOOLS = [
  {
    name: 'vault_list_brokerable',
    description:
      'List opaque void:// handles and allowed destination hosts for vault entries marked brokerable: true. Never returns raw secret values.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'broker_http_request',
    description:
      'Execute an authenticated HTTP request through Void Agent Broker using an opaque void:// handle. Credentials are injected inside Void and responses are scrubbed before returning.',
    inputSchema: {
      type: 'object',
      properties: {
        handle: {
          type: 'string',
          description: 'Opaque secret handle (void://<vault>/<entry>)',
        },
        method: {
          type: 'string',
          description: 'HTTP method (e.g. GET, POST, PUT, DELETE)',
        },
        url: {
          type: 'string',
          description: 'Destination HTTPS URL (must match the entry allowed_hosts policy)',
        },
        headers: {
          type: 'object',
          additionalProperties: { type: 'string' },
          description: 'Optional extra request headers',
        },
        body: {
          type: 'string',
          description: 'Optional request body string',
        },
      },
      required: ['handle', 'method', 'url'],
      additionalProperties: false,
    },
  },
  {
    name: 'broker_exec',
    description:
      'Execute a subprocess through Void Agent Broker with memory-only secret injection into an isolated child environment and scrubbed stdout/stderr.',
    inputSchema: {
      type: 'object',
      properties: {
        secrets: {
          type: 'object',
          additionalProperties: { type: 'string' },
          description: 'Map of ENV_VAR_NAME to opaque void://<vault>/<entry> handle',
        },
        command: {
          type: 'string',
          description: 'Executable to run (spawned with shell: false)',
        },
        args: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional command arguments',
        },
        cwd: {
          type: 'string',
          description: 'Optional working directory for the subprocess',
        },
      },
      required: ['secrets', 'command'],
      additionalProperties: false,
    },
  },
] as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isStringRecord(value: unknown): value is Record<string, string> {
  if (!isPlainObject(value)) return false;
  return Object.values(value).every((v) => typeof v === 'string');
}

function errorResponse(id: string | number | null, code: number, message: string): JsonRpcErrorResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: { code, message },
  };
}

function okResponse(id: string | number | null, result: Record<string, unknown>): JsonRpcSuccessResponse {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

function toolResult(payload: unknown, isError = false): Record<string, unknown> {
  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify(payload),
      },
    ],
    ...(isError ? { isError: true } : {}),
  };
}

function sanitizeToolErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : 'Broker operation denied or failed';
  return raw.replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 512);
}

function sanitizeBrokerableEntry(raw: unknown): Record<string, unknown> | null {
  if (!isPlainObject(raw)) return null;
  if (typeof raw.handle !== 'string' || !raw.handle.startsWith('void://')) return null;
  return {
    handle: raw.handle,
    ...(typeof raw.vaultId === 'string' ? { vaultId: raw.vaultId } : {}),
    ...(typeof raw.path === 'string' ? { path: raw.path } : {}),
    ...(typeof raw.injectMode === 'string' ? { injectMode: raw.injectMode } : {}),
    allowedHosts: Array.isArray(raw.allowedHosts)
      ? raw.allowedHosts.filter((h): h is string => typeof h === 'string')
      : [],
    requireTouch: Boolean(raw.requireTouch),
    ...(typeof raw.maxLeaseSeconds === 'number' ? { maxLeaseSeconds: raw.maxLeaseSeconds } : {}),
  };
}

export async function handleMcpMessage(
  rawMsg: unknown,
  deps: VoidMcpDeps = {}
): Promise<JsonRpcResponse | null> {
  if (!isPlainObject(rawMsg) || rawMsg.jsonrpc !== '2.0' || typeof rawMsg.method !== 'string') {
    const id =
      isPlainObject(rawMsg) && (typeof rawMsg.id === 'string' || typeof rawMsg.id === 'number')
        ? rawMsg.id
        : null;
    return errorResponse(id, ERR_INVALID_REQUEST, 'Invalid JSON-RPC 2.0 request');
  }

  const hasId = Object.prototype.hasOwnProperty.call(rawMsg, 'id');
  const id: string | number | null =
    typeof rawMsg.id === 'string' || typeof rawMsg.id === 'number' || rawMsg.id === null
      ? rawMsg.id
      : null;
  const method = rawMsg.method;
  const params = rawMsg.params;

  // Notifications carry no id and must not produce a response.
  if (!hasId || method.startsWith('notifications/')) {
    return null;
  }

  if (params !== undefined && !isPlainObject(params)) {
    return errorResponse(id, ERR_INVALID_PARAMS, 'Params must be an object');
  }

  const ipcOpts: BrokerIpcClientOptions | undefined = deps.endpoint
    ? { endpoint: deps.endpoint }
    : undefined;

  if (method === 'initialize') {
    return okResponse(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {
        tools: {},
      },
      serverInfo: {
        name: VOID_MCP_SERVER_NAME,
        version: VOID_MCP_SERVER_VERSION,
      },
    });
  }

  if (method === 'ping') {
    return okResponse(id, {});
  }

  if (method === 'tools/list') {
    return okResponse(id, {
      tools: VOID_MCP_TOOLS,
    });
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments ?? {};

    if (typeof toolName !== 'string' || !toolName) {
      return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: missing tool name');
    }
    if (!isPlainObject(args)) {
      return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: tool arguments must be an object');
    }

    if (toolName === 'vault_list_brokerable') {
      const listFn = deps.listViaIpc ?? brokerListViaIpc;
      try {
        const res = await listFn(ipcOpts);
        if (!res.ok) {
          return okResponse(
            id,
            toolResult({ ok: false, error: res.error || res.errorMessage || 'Access denied' }, true)
          );
        }
        const entries = Array.isArray(res.entries)
          ? res.entries
              .map((item) => sanitizeBrokerableEntry(item))
              .filter((item): item is Record<string, unknown> => item !== null)
          : [];
        return okResponse(id, toolResult({ ok: true, entries }));
      } catch (err) {
        return okResponse(
          id,
          toolResult({ ok: false, error: sanitizeToolErrorMessage(err) }, true)
        );
      }
    }

    if (toolName === 'broker_http_request') {
      const { handle, method: httpMethod, url, headers, body } = args;
      if (typeof handle !== 'string' || !handle.startsWith('void://')) {
        return errorResponse(
          id,
          ERR_INVALID_PARAMS,
          'Invalid params: "handle" must be an opaque void:// URI'
        );
      }
      if (typeof httpMethod !== 'string' || !httpMethod.trim()) {
        return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: "method" must be a non-empty string');
      }
      if (typeof url !== 'string' || !url.trim()) {
        return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: "url" must be a non-empty string');
      }
      if (headers !== undefined && !isStringRecord(headers)) {
        return errorResponse(
          id,
          ERR_INVALID_PARAMS,
          'Invalid params: "headers" must map string keys to string values'
        );
      }
      if (body !== undefined && typeof body !== 'string') {
        return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: "body" must be a string');
      }

      const httpFn = deps.httpViaIpc ?? brokerHttpViaIpc;
      try {
        const res = await httpFn(
          {
            handle,
            method: httpMethod.trim(),
            url: url.trim(),
            ...(headers ? { headers } : {}),
            ...(typeof body === 'string' ? { body } : {}),
          },
          ipcOpts
        );
        return okResponse(id, toolResult(res, !res.ok));
      } catch (err) {
        return okResponse(
          id,
          toolResult({ ok: false, error: sanitizeToolErrorMessage(err) }, true)
        );
      }
    }

    if (toolName === 'broker_exec') {
      const { secrets, command, args: cmdArgs, cwd } = args;
      if (!isStringRecord(secrets)) {
        return errorResponse(
          id,
          ERR_INVALID_PARAMS,
          'Invalid params: "secrets" must map environment variable names to void:// handles'
        );
      }
      for (const [envVar, handle] of Object.entries(secrets)) {
        if (!handle.startsWith('void://')) {
          return errorResponse(
            id,
            ERR_INVALID_PARAMS,
            `Invalid params: secret handle for "${envVar}" must start with void://`
          );
        }
      }
      if (typeof command !== 'string' || !command.trim()) {
        return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: "command" must be a non-empty string');
      }
      if (cmdArgs !== undefined && (!Array.isArray(cmdArgs) || cmdArgs.some((a) => typeof a !== 'string'))) {
        return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: "args" must be an array of strings');
      }
      if (cwd !== undefined && typeof cwd !== 'string') {
        return errorResponse(id, ERR_INVALID_PARAMS, 'Invalid params: "cwd" must be a string');
      }

      const execFn = deps.execViaIpc ?? brokerExecViaIpc;
      try {
        const res = await execFn(
          {
            secrets,
            command: command.trim(),
            ...(Array.isArray(cmdArgs) ? { args: cmdArgs as string[] } : {}),
            ...(typeof cwd === 'string' ? { cwd } : {}),
          },
          ipcOpts
        );
        return okResponse(id, toolResult(res, !res.ok));
      } catch (err) {
        return okResponse(
          id,
          toolResult({ ok: false, error: sanitizeToolErrorMessage(err) }, true)
        );
      }
    }

    return errorResponse(id, ERR_INVALID_PARAMS, `Unknown tool: ${toolName}`);
  }

  return errorResponse(id, ERR_METHOD_NOT_FOUND, `Method not found: ${method}`);
}

export function runVoidMcpStdio(
  deps: VoidMcpDeps = {},
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout
): Promise<void> {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input,
      crlfDelay: Infinity,
    });

    let queue: Promise<void> = Promise.resolve();

    const writeResponse = (res: JsonRpcResponse) => {
      output.write(`${JSON.stringify(res)}\n`);
    };

    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;

      queue = queue.then(async () => {
        let parsed: unknown;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          writeResponse(errorResponse(null, ERR_PARSE, 'Parse error'));
          return;
        }
        const response = await handleMcpMessage(parsed, deps);
        if (response !== null) {
          writeResponse(response);
        }
      });
    });

    rl.on('close', () => {
      queue.then(() => resolve(), () => resolve());
    });
  });
}

if (
  require.main === module &&
  /void[-_]?mcp/i.test(path.basename(process.argv[1] || ''))
) {
  runVoidMcpStdio().catch((err) => {
    process.stderr.write(`void-mcp: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  });
}
