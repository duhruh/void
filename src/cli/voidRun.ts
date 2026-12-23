#!/usr/bin/env node
import { brokerExecViaIpc, BrokerIpcClientOptions } from '../main/broker/ipcClient';
import type { BrokerExecRequestInput, BrokerExecResponseResult } from '../main/broker/types';

export interface ParsedVoidRunArgs {
  help?: boolean;
  secrets: Record<string, string>;
  timeoutMs?: number;
  cwd?: string;
  command: string;
  args: string[];
}

export interface VoidRunDeps {
  execViaIpc?: (
    req: BrokerExecRequestInput,
    options?: BrokerIpcClientOptions
  ) => Promise<BrokerExecResponseResult>;
  writeStdout?: (text: string) => void;
  writeStderr?: (text: string) => void;
  endpoint?: string;
}

const USAGE = [
  'Usage: void run --secret VAR=void://<vault>/<entry> [--secret ...] [--timeout <ms>] [--cwd <dir>] -- <cmd> [args...]',
  '',
  'Options:',
  '  --secret VAR=void://vault/entry   Inject a brokerable secret into child env (repeatable)',
  '  --timeout <ms>                    Maximum subprocess execution time in milliseconds',
  '  --cwd <dir>                       Working directory for the subprocess',
  '  -h, --help                        Show this help message',
].join('\n');

function parseSecretMapping(raw: string): { key: string; handle: string } {
  const eqIdx = raw.indexOf('=');
  if (eqIdx <= 0 || eqIdx >= raw.length - 1) {
    throw new Error('Invalid --secret value: expected VAR=void://<vault>/<entry>');
  }
  const key = raw.slice(0, eqIdx).trim();
  const handle = raw.slice(eqIdx + 1).trim();
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
    throw new Error(`Invalid environment variable name in --secret: "${key}"`);
  }
  if (!handle.startsWith('void://') || handle.slice('void://'.length).indexOf('/') <= 0) {
    throw new Error(`Invalid opaque handle for "${key}": expected void://<vault>/<entry>`);
  }
  return { key, handle };
}

export function parseVoidRunArgs(argv: string[]): ParsedVoidRunArgs {
  const secrets: Record<string, string> = {};
  let timeoutMs: number | undefined;
  let cwd: string | undefined;

  let i = 0;
  // Allow both `void-run ...` and `void run ...`.
  if (argv[0] === 'run') {
    i = 1;
  }

  let dashDashIdx = -1;
  while (i < argv.length) {
    const token = argv[i];
    if (token === '--') {
      dashDashIdx = i;
      break;
    }
    if (token === '-h' || token === '--help') {
      return { help: true, secrets: {}, command: '', args: [] };
    }
    if (token === '--secret') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('Missing value for --secret');
      }
      const { key, handle } = parseSecretMapping(next);
      secrets[key] = handle;
      i += 2;
      continue;
    }
    if (token.startsWith('--secret=')) {
      const { key, handle } = parseSecretMapping(token.slice('--secret='.length));
      secrets[key] = handle;
      i += 1;
      continue;
    }
    if (token === '--timeout') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('Missing value for --timeout');
      }
      const parsed = Number(next);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        throw new Error(`Invalid --timeout value: "${next}" (expected positive integer ms)`);
      }
      timeoutMs = parsed;
      i += 2;
      continue;
    }
    if (token.startsWith('--timeout=')) {
      const rawVal = token.slice('--timeout='.length);
      const parsed = Number(rawVal);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        throw new Error(`Invalid --timeout value: "${rawVal}" (expected positive integer ms)`);
      }
      timeoutMs = parsed;
      i += 1;
      continue;
    }
    if (token === '--cwd') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('Missing value for --cwd');
      }
      cwd = next;
      i += 2;
      continue;
    }
    if (token.startsWith('--cwd=')) {
      const val = token.slice('--cwd='.length);
      if (!val) {
        throw new Error('Missing value for --cwd');
      }
      cwd = val;
      i += 1;
      continue;
    }
    if (token.startsWith('-')) {
      throw new Error(`Unknown option: ${token}`);
    }
    throw new Error('Missing "--" separator before command');
  }

  if (dashDashIdx === -1) {
    throw new Error('Missing "--" separator before command');
  }

  const cmdParts = argv.slice(dashDashIdx + 1);
  if (cmdParts.length === 0 || !cmdParts[0].trim()) {
    throw new Error('Missing command after "--"');
  }

  return {
    secrets,
    command: cmdParts[0],
    args: cmdParts.slice(1),
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(cwd !== undefined ? { cwd } : {}),
  };
}

export async function runVoidRun(argv: string[], deps: VoidRunDeps = {}): Promise<number> {
  const writeStdout = deps.writeStdout ?? ((text) => process.stdout.write(text));
  const writeStderr = deps.writeStderr ?? ((text) => process.stderr.write(text));
  const execViaIpc = deps.execViaIpc ?? brokerExecViaIpc;

  let parsed: ParsedVoidRunArgs;
  try {
    parsed = parseVoidRunArgs(argv);
  } catch (err) {
    writeStderr(`void run: ${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`);
    return 2;
  }

  if (parsed.help) {
    writeStdout(`${USAGE}\n`);
    return 0;
  }

  const req: BrokerExecRequestInput = {
    secrets: parsed.secrets,
    command: parsed.command,
    args: parsed.args,
    ...(parsed.cwd !== undefined ? { cwd: parsed.cwd } : {}),
    ...(parsed.timeoutMs !== undefined ? { timeoutMs: parsed.timeoutMs } : {}),
  };

  let result: BrokerExecResponseResult;
  try {
    result = await execViaIpc(req, {
      ...(deps.endpoint ? { endpoint: deps.endpoint } : {}),
      ...(parsed.timeoutMs ? { timeoutMs: parsed.timeoutMs + 30_000 } : {}),
    });
  } catch (err) {
    writeStderr(`void run: ${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }

  if (result.stdout) {
    writeStdout(result.stdout);
  }
  if (result.stderr) {
    writeStderr(result.stderr);
  }
  if (!result.ok) {
    if (result.error) {
      writeStderr(`void run: ${result.error}\n`);
    }
    return typeof result.exitCode === 'number' && result.exitCode !== 0 ? result.exitCode : 1;
  }

  return typeof result.exitCode === 'number' ? result.exitCode : 1;
}

if (require.main === module) {
  runVoidRun(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`void run: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    }
  );
}
