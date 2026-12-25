#!/usr/bin/env node
import * as fs from 'fs';
import * as path from 'path';
import { brokerListViaIpc, type BrokerIpcClientOptions, type BrokerListIpcResponse } from '../main/broker/ipcClient';
import { getGatekeeperEndpointPath } from '../main/gatekeeper/ipcTransport';
import { renderCard, renderVoidBanner, style, supportsColor, symbols } from './cliTheme';
import { runVoidMcpStdio, type VoidMcpDeps } from './voidMcp';
import { DEFAULT_ENV_VOID_FILENAME, parseEnvVoidContent, runVoidRun, type VoidRunDeps } from './voidRun';

function resolvePackageVersion(): string {
  try {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const pkg = require('../../package.json') as { version?: string };
    return typeof pkg?.version === 'string' && pkg.version.trim() ? pkg.version.trim() : '3.2.0';
  } catch {
    return '3.2.0';
  }
}

export const VOID_CLI_VERSION = resolvePackageVersion();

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
  const commandsCard = renderCard(
    'COMMANDS',
    [
      `${s.cyan('void run')} ${s.dim('[opts] -- <cmd>')}   Inject .env.void secrets in RAM`,
      `${s.cyan('void mcp')}                   Start stdio MCP server for AI agents`,
      `${s.cyan('void status')}                Check desktop bridge & .env.void`,
      `${s.cyan('void --version')}             Print CLI version`,
    ],
    { color, ascii, accent: 'violet' }
  );
  const examplesCard = renderCard(
    'EXAMPLES',
    [
      `${s.dim('$')} void run -- npm run dev`,
      `${s.dim('$')} void run -- docker compose up`,
      `${s.dim('$')} void run -- docker run -e STRIPE_KEY -e DATABASE_URL my-image`,
      `${s.dim('$')} void status`,
    ],
    { color, ascii, accent: 'cyan' }
  );
  const lines = [
    banner,
    commandsCard,
    '',
    examplesCard,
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
  const ascii = deps.ascii ?? false;
  const s = style(color);
  const sym = symbols(ascii);
  const version = deps.version ?? VOID_CLI_VERSION;
  const endpoint = getGatekeeperEndpointPath();

  const lines: string[] = [
    renderVoidBanner({
      version,
      subtitle: 'Runtime & Agent Broker Status',
      color,
      ascii,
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

  const bridgeBody: string[] = [];
  if (ipcOk) {
    bridgeBody.push(`${s.emerald(`${sym.online} Connected`)}  ${s.dim(endpoint)}`);
    bridgeBody.push(
      s.silver(`${handles.length} brokerable secret${handles.length === 1 ? '' : 's'} authorized`)
    );
    for (const h of handles.slice(0, 6)) {
      bridgeBody.push(`  ${s.violet(sym.bullet)} ${s.dim(h)}`);
    }
    if (handles.length > 6) {
      bridgeBody.push(`  ${s.dim(`...and ${handles.length - 6} more`)}`);
    }
  } else {
    bridgeBody.push(`${s.amber(`${sym.offline} Not Connected`)}  ${s.dim(ipcError || 'Start Void Desktop to connect')}`);
    bridgeBody.push(s.dim(`IPC endpoint: ${endpoint}`));
  }

  lines.push(
    renderCard('VOID DESKTOP BRIDGE', bridgeBody, {
      color,
      ascii,
      accent: ipcOk ? 'emerald' : 'amber',
    })
  );
  lines.push('');

  const projectBody: string[] = [];
  let projectAccent: 'emerald' | 'violet' | 'amber' = 'violet';
  const envVoidPath = path.join(getCwd(), DEFAULT_ENV_VOID_FILENAME);
  if (fileExists(envVoidPath)) {
    try {
      const parsed = parseEnvVoidContent(readFile(envVoidPath));
      const secCount = Object.keys(parsed.secrets).length;
      const cfgCount = Object.keys(parsed.plainEnv).length;
      projectAccent = 'emerald';
      projectBody.push(`${s.emerald(`${sym.online} Found`)}  ${s.dim(envVoidPath)}`);
      projectBody.push(
        s.silver(`${secCount} void:// pointer${secCount === 1 ? '' : 's'} ${sym.sep} ${cfgCount} config var${cfgCount === 1 ? '' : 's'}`)
      );
      projectBody.push(`${s.dim('Run with:')} ${s.cyan('void run -- docker compose up')}`);
    } catch (err) {
      projectAccent = 'amber';
      projectBody.push(
        `${s.rose(`${sym.warning} Unreadable`)}  ${s.dim(err instanceof Error ? err.message : String(err))}`
      );
    }
  } else {
    projectBody.push(s.dim(`${sym.offline} No ${DEFAULT_ENV_VOID_FILENAME} in current directory`));
    projectBody.push(
      s.dim(`Generate one via Void ${sym.arrowRight} Integrations ${sym.arrowRight} Repo Onboarding Wizard.`)
    );
  }

  lines.push(
    renderCard('LOCAL PROJECT (.env.void)', projectBody, {
      color,
      ascii,
      accent: projectAccent,
    })
  );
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
