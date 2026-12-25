#!/usr/bin/env node
import * as fs from 'fs';
import * as path from 'path';
import { brokerListViaIpc, type BrokerIpcClientOptions, type BrokerListIpcResponse } from '../main/broker/ipcClient';
import { getGatekeeperEndpointPath } from '../main/gatekeeper/ipcTransport';
import { renderVoidBanner, style, supportsColor } from './cliTheme';
import { runVoidMcpStdio, type VoidMcpDeps } from './voidMcp';
import { DEFAULT_ENV_VOID_FILENAME, parseEnvVoidContent, runVoidRun, type VoidRunDeps } from './voidRun';

export const VOID_CLI_VERSION = '3.2.0';

export interface VoidCliDeps {
  writeStdout?: (text: string) => void;
  writeStderr?: (text: string) => void;
  listViaIpc?: (options?: BrokerIpcClientOptions) => Promise<BrokerListIpcResponse>;
  runVoidRun?: (argv: string[], deps?: VoidRunDeps) => Promise<number>;
  runVoidMcp?: (deps?: VoidMcpDeps) => Promise<void>;
  readFile?: (filePath: string) => string;
  fileExists?: (filePath: string) => boolean;
  cwd?: () => string;
  color?: boolean;
  ascii?: boolean;
  version?: string;
}

function renderHelp(version: string, color: boolean, ascii: boolean): string {
  const s = style(color);
  const banner = renderVoidBanner({ version, color, ascii });
  const lines = [
    banner,
    `  ${s.bold('COMMANDS')}`,
    `    ${s.cyan('void run')} ${s.dim('[options] -- <cmd>')}   Inject .env.void secrets in RAM into any command`,
    `    ${s.cyan('void mcp')}                       Start MCP server (stdio) for Antigravity / Claude / Cursor`,
    `    ${s.cyan('void status')}                    Check Void Desktop bridge, leases & local .env.void`,
    `    ${s.cyan('void --version')}                 Print CLI version`,
    '',
    `  ${s.bold('EXAMPLES')}`,
    `    ${s.dim('$')} void run -- npm run dev`,
    `    ${s.dim('$')} void run -- docker compose up`,
    `    ${s.dim('$')} void run -- docker run -e STRIPE_KEY -e DATABASE_URL my-image`,
    `    ${s.dim('$')} void status`,
    '',
    `  ${s.dim('Zero plaintext secrets on disk. Every request is approved by Void Gatekeeper.')}`,
    '',
  ];
  return lines.join('\n');
}

export async function runVoidStatus(deps: VoidCliDeps = {}): Promise<number> {
  const writeStdout = deps.writeStdout ?? ((text) => process.stdout.write(text));
  const listViaIpc = deps.listViaIpc ?? brokerListViaIpc;
  const readFile = deps.readFile ?? ((p: string) => fs.readFileSync(p, 'utf8'));
  const fileExists = deps.fileExists ?? ((p: string) => fs.existsSync(p));
  const getCwd = deps.cwd ?? (() => process.cwd());
  const color = deps.color ?? supportsColor(process.stdout);
  const s = style(color);
  const version = deps.version ?? VOID_CLI_VERSION;
  const endpoint = getGatekeeperEndpointPath();

  const lines: string[] = [
    renderVoidBanner({
      version,
      subtitle: 'Runtime & Agent Broker Status',
      color,
      ascii: deps.ascii,
    }),
  ];

  let ipcOk = false;
  let handles: string[] = [];
  let ipcError = '';
  try {
    const res = await listViaIpc({ timeoutMs: 3000 });
    ipcOk = Boolean(res?.ok);
    handles = Array.isArray(res?.entries)
      ? res.entries
          .map((e) => (typeof e?.handle === 'string' ? e.handle : ''))
          .filter((h) => h.startsWith('void://'))
      : [];
    if (!ipcOk && res?.errorMessage) {
      ipcError = res.errorMessage;
    }
  } catch (err) {
    ipcError = err instanceof Error ? err.message : 'Void Desktop is not running';
  }

  lines.push(`  ${s.bold('VOID DESKTOP BRIDGE')}`);
  if (ipcOk) {
    lines.push(`    ${s.emerald('● Connected')}  ${s.dim(endpoint)}`);
    lines.push(
      `    ${s.silver(`${handles.length} brokerable secret${handles.length === 1 ? '' : 's'} authorized`)}`
    );
    for (const h of handles.slice(0, 6)) {
      lines.push(`      ${s.violet('•')} ${s.dim(h)}`);
    }
    if (handles.length > 6) {
      lines.push(`      ${s.dim(`…and ${handles.length - 6} more`)}`);
    }
  } else {
    lines.push(`    ${s.amber('○ Not Connected')}  ${s.dim(ipcError || 'Start Void Desktop to connect')}`);
    lines.push(`    ${s.dim(`IPC endpoint: ${endpoint}`)}`);
  }

  lines.push('');
  lines.push(`  ${s.bold('LOCAL PROJECT (.env.void)')}`);
  const envVoidPath = path.join(getCwd(), DEFAULT_ENV_VOID_FILENAME);
  if (fileExists(envVoidPath)) {
    try {
      const parsed = parseEnvVoidContent(readFile(envVoidPath));
      const secCount = Object.keys(parsed.secrets).length;
      const cfgCount = Object.keys(parsed.plainEnv).length;
      lines.push(
        `    ${s.emerald('● Found')}  ${s.dim(envVoidPath)}`
      );
      lines.push(
        `    ${s.silver(`${secCount} void:// pointer${secCount === 1 ? '' : 's'} · ${cfgCount} config var${cfgCount === 1 ? '' : 's'}`)}`
      );
      lines.push(`    ${s.dim('Run with:')} ${s.cyan('void run -- docker compose up')}`);
    } catch (err) {
      lines.push(
        `    ${s.rose('! Unreadable')}  ${s.dim(err instanceof Error ? err.message : String(err))}`
      );
    }
  } else {
    lines.push(`    ${s.dim(`○ No ${DEFAULT_ENV_VOID_FILENAME} in current directory`)}`);
    lines.push(
      `    ${s.dim('Generate one via Void → Integrations → Repo Onboarding Wizard.')}`
    );
  }
  lines.push('');

  writeStdout(lines.join('\n'));
  return ipcOk ? 0 : 1;
}

export async function runVoidCli(argv: string[], deps: VoidCliDeps = {}): Promise<number> {
  const writeStdout = deps.writeStdout ?? ((text) => process.stdout.write(text));
  const writeStderr = deps.writeStderr ?? ((text) => process.stderr.write(text));
  const color = deps.color ?? supportsColor(process.stdout);
  const ascii = deps.ascii ?? false;
  const version = deps.version ?? VOID_CLI_VERSION;

  const sub = argv[0];
  if (!sub || sub === '-h' || sub === '--help' || sub === 'help') {
    writeStdout(renderHelp(version, color, ascii));
    return 0;
  }

  if (sub === '-v' || sub === '--version' || sub === 'version') {
    writeStdout(`void v${version}\n`);
    return 0;
  }

  if (sub === 'run') {
    const execRun = deps.runVoidRun ?? runVoidRun;
    return execRun(argv.slice(1), { writeStdout, writeStderr, color });
  }

  if (sub === 'mcp') {
    const execMcp = deps.runVoidMcp ?? runVoidMcpStdio;
    await execMcp();
    return 0;
  }

  if (sub === 'status') {
    return runVoidStatus(deps);
  }

  writeStderr(`void: unknown command "${sub}". Run "void --help" for usage.\n`);
  return 2;
}

if (typeof require !== 'undefined' && typeof module !== 'undefined' && require.main === module) {
  runVoidCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`void: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    }
  );
}
