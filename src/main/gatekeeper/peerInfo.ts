import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type { CallerAttribution, CallerParentInfo } from './types';

export interface VerifiedPeer {
  pid: number;
  uid?: number;
  gid?: number;
  sid?: string;
  verified: boolean;
  transport: 'named-pipe' | 'unix-socket' | 'internal';
}

export interface ProcFsReader {
  readlinkSync: (p: string) => string;
  readFileSync: (p: string, encoding: BufferEncoding) => string;
}

export type CommandRunner = (
  file: string,
  args: string[]
) => Promise<{ stdout: string; stderr: string }>;

export interface ResolveCallerOptions {
  platform?: NodeJS.Platform;
  maxParentDepth?: number;
  execCommand?: CommandRunner;
  procFs?: ProcFsReader;
}

interface RawProcessInfo {
  pid: number;
  ppid?: number;
  processName?: string;
  executablePath?: string;
  commandLine?: string;
}

const DEFAULT_MAX_PARENT_DEPTH = 4;
const MAX_CMDLINE_LENGTH = 512;

function defaultExec(file: string, args: string[]): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, timeout: 3000, maxBuffer: 64 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        reject(err);
        return;
      }
      resolve({
        stdout: stdout?.toString() || '',
        stderr: stderr?.toString() || '',
      });
    });
  });
}

function isValidPid(pid: number): boolean {
  return Number.isInteger(pid) && pid > 0 && pid <= 0x7fffffff;
}

/**
 * Removes control characters, normalizes whitespace, caps length, and redacts
 * obvious inline secret flag values so audit logs / prompt UI stay safe.
 */
export function sanitizeCommandLine(raw: string | undefined): string | undefined {
  if (!raw || typeof raw !== 'string') {
    return undefined;
  }
  const cleaned = raw
    .replace(/\0/g, ' ')
    .replace(/[\r\n\t]+/g, ' ')
    // eslint-disable-next-line no-control-regex
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) {
    return undefined;
  }
  const redacted = cleaned.replace(
    /(--?(?:token|password|passphrase|secret|api[-_]?key|auth)(?:=|\s+))(?:"[^"]*"|'[^']*'|\S+)/gi,
    '$1[REDACTED]'
  );
  if (redacted.length > MAX_CMDLINE_LENGTH) {
    return `${redacted.slice(0, MAX_CMDLINE_LENGTH)}…`;
  }
  return redacted;
}

function readLinuxProcess(pid: number, procFs: ProcFsReader): RawProcessInfo | null {
  if (!isValidPid(pid)) return null;
  const base = `/proc/${pid}`;
  let executablePath: string | undefined;
  let processName: string | undefined;
  let commandLine: string | undefined;
  let ppid: number | undefined;

  try {
    executablePath = procFs.readlinkSync(`${base}/exe`).trim() || undefined;
  } catch {
    // Permission denied or exited
  }

  try {
    processName = procFs.readFileSync(`${base}/comm`, 'utf-8').trim() || undefined;
  } catch {
    // Ignore
  }

  try {
    const rawCmd = procFs.readFileSync(`${base}/cmdline`, 'utf-8');
    commandLine = sanitizeCommandLine(rawCmd);
  } catch {
    // Ignore
  }

  try {
    const status = procFs.readFileSync(`${base}/status`, 'utf-8');
    const ppidMatch = status.match(/^PPid:\s*(\d+)/m);
    if (ppidMatch) {
      const parsed = Number.parseInt(ppidMatch[1], 10);
      if (isValidPid(parsed)) {
        ppid = parsed;
      }
    }
  } catch {
    // Ignore
  }

  if (!processName && executablePath) {
    processName = path.posix.basename(executablePath);
  }

  if (!executablePath && !processName && !commandLine && ppid === undefined) {
    return null;
  }

  return { pid, ppid, processName, executablePath, commandLine };
}

async function readDarwinProcess(pid: number, execFn: CommandRunner): Promise<RawProcessInfo | null> {
  if (!isValidPid(pid)) return null;
  try {
    const { stdout } = await execFn('ps', ['-p', String(pid), '-o', 'ppid=,comm=,args=']);
    const line = stdout.split(/\r?\n/).map((l) => l.trim()).find(Boolean);
    if (!line) return null;

    const match = line.match(/^(\d+)\s+(\S+)(?:\s+(.*))?$/);
    if (!match) return null;

    const ppidNum = Number.parseInt(match[1], 10);
    const comm = match[2];
    const args = match[3] || '';
    const executablePath = comm.startsWith('/') ? comm : undefined;
    const processName = path.posix.basename(comm);

    return {
      pid,
      ppid: isValidPid(ppidNum) ? ppidNum : undefined,
      processName,
      executablePath,
      commandLine: sanitizeCommandLine(args || comm),
    };
  } catch {
    return null;
  }
}

async function readWindowsProcess(pid: number, execFn: CommandRunner): Promise<RawProcessInfo | null> {
  if (!isValidPid(pid)) return null;
  const safePid = Math.trunc(pid);
  const psScript = `Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=${safePid}" | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress`;
  try {
    const { stdout } = await execFn('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      psScript,
    ]);
    const trimmed = stdout.trim();
    if (!trimmed) return null;
    const parsed = JSON.parse(trimmed) as {
      ProcessId?: number;
      ParentProcessId?: number;
      Name?: string;
      ExecutablePath?: string;
      CommandLine?: string;
    };
    const ppid = typeof parsed.ParentProcessId === 'number' && isValidPid(parsed.ParentProcessId)
      ? parsed.ParentProcessId
      : undefined;
    const executablePath = typeof parsed.ExecutablePath === 'string' && parsed.ExecutablePath.trim()
      ? parsed.ExecutablePath.trim()
      : undefined;
    const processName = typeof parsed.Name === 'string' && parsed.Name.trim()
      ? parsed.Name.trim()
      : executablePath
        ? path.win32.basename(executablePath)
        : undefined;
    const commandLine = sanitizeCommandLine(parsed.CommandLine);
    return {
      pid: safePid,
      ppid,
      processName,
      executablePath,
      commandLine,
    };
  } catch {
    return null;
  }
}

async function readProcessByPlatform(
  pid: number,
  platform: NodeJS.Platform,
  execFn: CommandRunner,
  procFs: ProcFsReader
): Promise<RawProcessInfo | null> {
  if (platform === 'linux') {
    return readLinuxProcess(pid, procFs);
  }
  if (platform === 'darwin') {
    return readDarwinProcess(pid, execFn);
  }
  if (platform === 'win32') {
    return readWindowsProcess(pid, execFn);
  }
  return null;
}

/**
 * Enriches a kernel-verified IPC peer credential with best-effort OS process
 * metadata (executable path, process name, sanitized command line, and parent chain).
 * Never throws on process inspection errors or exited processes.
 */
export async function resolveCallerAttribution(
  peer: VerifiedPeer,
  opts: ResolveCallerOptions = {}
): Promise<CallerAttribution> {
  const base: CallerAttribution = {
    pid: peer.pid,
    ...(typeof peer.uid === 'number' ? { uid: peer.uid } : {}),
    ...(typeof peer.gid === 'number' ? { gid: peer.gid } : {}),
    ...(peer.sid ? { sid: peer.sid } : {}),
    verified: peer.verified,
    transport: peer.transport,
  };

  if (!isValidPid(peer.pid)) {
    return base;
  }

  const platform = opts.platform ?? process.platform;
  const maxDepth = opts.maxParentDepth ?? DEFAULT_MAX_PARENT_DEPTH;
  const execFn = opts.execCommand ?? defaultExec;
  const procFs: ProcFsReader = opts.procFs ?? {
    readlinkSync: (p) => fs.readlinkSync(p),
    readFileSync: (p, enc) => fs.readFileSync(p, enc),
  };

  const self = await readProcessByPlatform(peer.pid, platform, execFn, procFs);
  if (!self) {
    return base;
  }

  if (self.executablePath) base.executablePath = self.executablePath;
  if (self.processName) base.processName = self.processName;
  if (self.commandLine) base.commandLine = self.commandLine;

  const parentChain: CallerParentInfo[] = [];
  const visited = new Set<number>([peer.pid]);
  let nextPid = self.ppid;

  while (nextPid && isValidPid(nextPid) && !visited.has(nextPid) && parentChain.length < maxDepth) {
    visited.add(nextPid);
    const parent = await readProcessByPlatform(nextPid, platform, execFn, procFs);
    if (!parent) break;
    parentChain.push({
      pid: parent.pid,
      ...(parent.processName ? { processName: parent.processName } : {}),
      ...(parent.executablePath ? { executablePath: parent.executablePath } : {}),
    });
    nextPid = parent.ppid;
  }

  if (parentChain.length > 0) {
    base.parentChain = parentChain;
  }

  return base;
}
