#!/usr/bin/env node
import * as fs from 'fs';
import * as path from 'path';
import { brokerExecViaIpc, BrokerIpcClientOptions } from '../main/broker/ipcClient';
import { DANGEROUS_ENV_VARS, ENV_VAR_NAME_RE } from '../main/broker/subprocessRunner';
import type { BrokerExecRequestInput, BrokerExecResponseResult } from '../main/broker/types';
import { renderCompactHeader, style, supportsColor, symbols } from './cliTheme';

export const DEFAULT_ENV_VOID_FILENAME = '.env.void';

export interface ParsedEnvVoidFile {
  secrets: Record<string, string>;
  plainEnv: Record<string, string>;
  skipped: string[];
}

export interface ParsedVoidRunArgs {
  help?: boolean;
  secrets: Record<string, string>;
  envFile?: string;
  noEnvFile?: boolean;
  quiet?: boolean;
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
  readFile?: (filePath: string) => string;
  fileExists?: (filePath: string) => boolean;
  cwd?: () => string;
  isStderrTty?: boolean;
  color?: boolean;
  endpoint?: string;
}

const DANGEROUS_UPPER = new Set(Array.from(DANGEROUS_ENV_VARS, (k) => k.toUpperCase()));

const USAGE = [
  'Usage: void run [options] -- <cmd> [args...]',
  '',
  'Automatically loads .env.void from the current directory (if present):',
  '  • void://<vault>/<entry> values are resolved in RAM via Void Broker',
  '  • plain KEY=value entries are passed as normal non-secret env vars',
  '',
  'Options:',
  '  --env-file <path>                 Load a specific .env.void file',
  '  --no-env-file                     Skip automatic .env.void loading',
  '  --secret VAR=void://vault/entry   Inject or override a secret handle (repeatable)',
  '  --timeout <ms>                    Maximum subprocess execution time (ms)',
  '  --cwd <dir>                       Working directory for the subprocess',
  '  -q, --quiet                       Suppress Void status banner on stderr',
  '  -h, --help                        Show this help message',
  '',
  'Examples:',
  '  void run -- npm run dev',
  '  void run -- docker compose up',
  '  void run -- docker run -e STRIPE_KEY -e DATABASE_URL my-image',
  '  void run --secret OPENAI_API_KEY=void://default/api/openai -- node script.js',
].join('\n');

function unquoteEnvValue(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function isVoidHandle(value: string): boolean {
  if (!value.startsWith('void://')) return false;
  const rest = value.slice('void://'.length);
  return rest.indexOf('/') > 0;
}

/**
 * Parses a `.env.void` file into brokerable `void://` secret handles and plain
 * non-secret config environment variables, skipping comments, blank lines, and
 * unsafe env variable names.
 */
export function parseEnvVoidContent(content: string): ParsedEnvVoidFile {
  const secrets: Record<string, string> = {};
  const plainEnv: Record<string, string> = {};
  const skipped: string[] = [];

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const normalized = line.startsWith('export ') ? line.slice('export '.length).trim() : line;
    const eqIdx = normalized.indexOf('=');
    if (eqIdx <= 0) {
      skipped.push(line);
      continue;
    }
    const key = normalized.slice(0, eqIdx).trim();
    const value = unquoteEnvValue(normalized.slice(eqIdx + 1));
    if (!ENV_VAR_NAME_RE.test(key) || DANGEROUS_UPPER.has(key.toUpperCase())) {
      skipped.push(key);
      continue;
    }
    if (isVoidHandle(value)) {
      secrets[key] = value;
    } else {
      plainEnv[key] = value;
    }
  }

  return { secrets, plainEnv, skipped };
}

function parseSecretMapping(raw: string): { key: string; handle: string } {
  const eqIdx = raw.indexOf('=');
  if (eqIdx <= 0 || eqIdx >= raw.length - 1) {
    throw new Error('Invalid --secret value: expected VAR=void://<vault>/<entry>');
  }
  const key = raw.slice(0, eqIdx).trim();
  const handle = raw.slice(eqIdx + 1).trim();
  if (!ENV_VAR_NAME_RE.test(key)) {
    throw new Error(`Invalid environment variable name in --secret: "${key}"`);
  }
  if (!isVoidHandle(handle)) {
    throw new Error(`Invalid opaque handle for "${key}": expected void://<vault>/<entry>`);
  }
  return { key, handle };
}

export function parseVoidRunArgs(argv: string[]): ParsedVoidRunArgs {
  const secrets: Record<string, string> = {};
  let envFile: string | undefined;
  let noEnvFile = false;
  let quiet = false;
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
    if (token === '-q' || token === '--quiet') {
      quiet = true;
      i += 1;
      continue;
    }
    if (token === '--no-env-file') {
      noEnvFile = true;
      i += 1;
      continue;
    }
    if (token === '--env-file') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('Missing value for --env-file');
      }
      envFile = next;
      i += 2;
      continue;
    }
    if (token.startsWith('--env-file=')) {
      const val = token.slice('--env-file='.length);
      if (!val) {
        throw new Error('Missing value for --env-file');
      }
      envFile = val;
      i += 1;
      continue;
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
    ...(envFile !== undefined ? { envFile } : {}),
    ...(noEnvFile ? { noEnvFile } : {}),
    ...(quiet ? { quiet } : {}),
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
  const readFile = deps.readFile ?? ((p: string) => fs.readFileSync(p, 'utf8'));
  const fileExists = deps.fileExists ?? ((p: string) => fs.existsSync(p));
  const getCwd = deps.cwd ?? (() => process.cwd());
  const isInteractive = deps.isStderrTty ?? Boolean(process.stderr?.isTTY);
  const color = deps.color ?? supportsColor({ isTTY: isInteractive });
  const s = style(color);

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

  const mergedSecrets: Record<string, string> = {};
  const plainEnv: Record<string, string> = {};
  let loadedEnvFile: string | null = null;
  let skippedKeys: string[] = [];

  if (!parsed.noEnvFile) {
    const baseDir = parsed.cwd ? path.resolve(getCwd(), parsed.cwd) : getCwd();
    const candidatePath = parsed.envFile
      ? path.resolve(getCwd(), parsed.envFile)
      : path.join(baseDir, DEFAULT_ENV_VOID_FILENAME);

    if (parsed.envFile && !fileExists(candidatePath)) {
      writeStderr(`void run: env file not found: ${candidatePath}\n`);
      return 2;
    }

    if (fileExists(candidatePath)) {
      try {
        const content = readFile(candidatePath);
        const envParsed = parseEnvVoidContent(content);
        Object.assign(mergedSecrets, envParsed.secrets);
        Object.assign(plainEnv, envParsed.plainEnv);
        skippedKeys = envParsed.skipped;
        loadedEnvFile = parsed.envFile || DEFAULT_ENV_VOID_FILENAME;
      } catch (err) {
        writeStderr(
          `void run: failed to read ${candidatePath}: ${err instanceof Error ? err.message : String(err)}\n`
        );
        return 2;
      }
    }
  }

  // CLI --secret overrides always win over .env.void entries.
  Object.assign(mergedSecrets, parsed.secrets);

  const secretCount = Object.keys(mergedSecrets).length;
  const plainEnvCount = Object.keys(plainEnv).length;

  if (secretCount === 0 && plainEnvCount === 0) {
    writeStderr(
      [
        `void run: no secrets or env vars found.`,
        `  Create a ${DEFAULT_ENV_VOID_FILENAME} file (via Void → Repo Onboarding) or pass --secret VAR=void://vault/entry.`,
      ].join('\n') + '\n'
    );
    return 2;
  }

  const cmdPreview = [parsed.command, ...parsed.args].join(' ');
  const sym = symbols(false);
  if (isInteractive && !parsed.quiet) {
    const parts: string[] = [];
    if (loadedEnvFile) parts.push(`env: ${loadedEnvFile}`);
    parts.push(`${secretCount} secret${secretCount === 1 ? '' : 's'} in RAM`);
    if (plainEnvCount > 0) {
      parts.push(`${plainEnvCount} config var${plainEnvCount === 1 ? '' : 's'}`);
    }
    writeStderr(
      `${renderCompactHeader({ title: parts.join(` ${sym.sep} `), color })}\n`
    );
    if (skippedKeys.length > 0) {
      writeStderr(
        `  ${s.amber(sym.warning)} ${s.dim(`Skipped unsafe/invalid entries: ${skippedKeys.join(', ')}`)}\n`
      );
    }
    writeStderr(`  ${s.cyan(sym.pointer)} ${s.silver(cmdPreview)}\n`);
  }

  const req: BrokerExecRequestInput = {
    secrets: mergedSecrets,
    ...(plainEnvCount > 0 ? { env: plainEnv } : {}),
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

  const exitCode = typeof result.exitCode === 'number' ? result.exitCode : result.ok ? 0 : 1;
  if (isInteractive && !parsed.quiet) {
    const statusLabel = exitCode === 0 ? s.emerald(`exit ${exitCode}`) : s.rose(`exit ${exitCode}`);
    const scrubNote =
      result.scrubbedCount > 0
        ? ` ${sym.sep} ${s.amber(`${result.scrubbedCount} secret leak${result.scrubbedCount === 1 ? '' : 's'} scrubbed`)}`
        : ` ${sym.sep} RAM cleared`;
    writeStderr(`  ${s.dim(sym.corner)} ${statusLabel}${s.dim(scrubNote)}\n`);
  }

  if (!result.ok) {
    if (result.error) {
      writeStderr(`void run: ${result.error}\n`);
    }
    return exitCode !== 0 ? exitCode : 1;
  }

  return exitCode;
}

if (
  require.main === module &&
  /void[-_]?run/i.test(path.basename(process.argv[1] || ''))
) {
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
