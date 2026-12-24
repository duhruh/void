import { execFile, spawn, type ChildProcessWithoutNullStreams } from 'child_process';
import * as path from 'path';
import { StringDecoder } from 'string_decoder';
import type { YubiKeyAgeSlotInfo, YubiKeyProvisionEvent } from '../core/types';
import { writeKeyFileAtomic } from './ageKeygen';

export const DEFAULT_YUBIKEY_COMMAND_TIMEOUT_MS = 15_000;
const CONTROL_CHARS_RE = /[\r\n\0]/;
// Strip ANSI CSI/OSC escape sequences emitted by ConPTY/Unix PTYs.
const ANSI_ESCAPE_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])/g;
const RECIPIENT_RE = /\b(age1(?:tagpq|tag|yubikey)1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+)\b/i;
const IDENTITY_STUB_RE = /(AGE-PLUGIN-YUBIKEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]+)/i;

export interface YubiKeyExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  error?: NodeJS.ErrnoException;
}

export type YubiKeyCommandRunner = (
  binary: string,
  args: string[],
  options?: { timeoutMs?: number }
) => Promise<YubiKeyExecResult>;

export interface YubiKeyProvisionDeps {
  runner?: YubiKeyCommandRunner;
  timeoutMs?: number;
}

function defaultExecRunner(
  binary: string,
  args: string[],
  options: { timeoutMs?: number } = {}
): Promise<YubiKeyExecResult> {
  return new Promise((resolve) => {
    execFile(
      binary,
      args,
      {
        timeout: options.timeoutMs ?? DEFAULT_YUBIKEY_COMMAND_TIMEOUT_MS,
        windowsHide: true,
        encoding: 'utf8',
      },
      (error, stdout, stderr) => {
        if (error) {
          const errno = error as NodeJS.ErrnoException & { status?: number };
          resolve({
            exitCode: typeof errno.code === 'number' ? errno.code : (errno.status ?? 1),
            stdout: typeof stdout === 'string' ? stdout : '',
            stderr: typeof stderr === 'string' ? stderr : '',
            error: errno,
          });
          return;
        }
        resolve({
          exitCode: 0,
          stdout: typeof stdout === 'string' ? stdout : '',
          stderr: typeof stderr === 'string' ? stderr : '',
        });
      }
    );
  });
}

export function stripAnsi(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, '').replace(/\r/g, '');
}

export function sanitizeYubiKeySlotName(raw: string | undefined): string {
  const cleaned = (raw ?? '')
    .replace(/[^a-zA-Z0-9 _.-]+/g, '')
    .trim()
    .slice(0, 40);
  return cleaned || 'Void PQ';
}

export function buildYubiKeyFallbackCommand(name?: string): string {
  const safeName = sanitizeYubiKeySlotName(name);
  return `age-plugin-yubikey --generate --type tagpq --pin-policy once --touch-policy always --name "${safeName}"`;
}

/**
 * Parses `age-plugin-yubikey --list` output (supporting both classical `age1yubikey1...`,
 * tagged classical `age1tag1...`, and hybrid post-quantum `age1tagpq1...`).
 */
export function parseYubiKeyListOutput(stdout: string): YubiKeyAgeSlotInfo[] {
  if (!stdout || !stdout.trim()) {
    return [];
  }

  const slots: YubiKeyAgeSlotInfo[] = [];
  const lines = stripAnsi(stdout).split('\n');

  let current: Partial<YubiKeyAgeSlotInfo> = {};

  const flushCurrent = (): void => {
    if (current.recipient) {
      const rec = current.recipient.toLowerCase();
      slots.push({
        serial: current.serial ?? '',
        slot: current.slot ?? '',
        name: current.name ?? '',
        recipient: rec,
        isPostQuantum: rec.startsWith('age1tagpq1'),
        ...(current.pinPolicy ? { pinPolicy: current.pinPolicy } : {}),
        ...(current.touchPolicy ? { touchPolicy: current.touchPolicy } : {}),
        ...(current.createdAt ? { createdAt: current.createdAt } : {}),
      });
    }
    current = {};
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }

    if (line.startsWith('#')) {
      const comment = line.slice(1).trim();

      const serialSlotMatch = comment.match(/Serial:\s*(\d+)\s*,\s*Slot:\s*(\d+)/i);
      if (serialSlotMatch) {
        if (current.recipient) {
          flushCurrent();
        }
        current.serial = serialSlotMatch[1];
        current.slot = serialSlotMatch[2];
        continue;
      }

      const serialMatch = comment.match(/^Serial:\s*(\d+)/i);
      if (serialMatch) {
        if (current.recipient) {
          flushCurrent();
        }
        current.serial = serialMatch[1];
        continue;
      }

      const slotMatch = comment.match(/^Slot:\s*(\d+)/i);
      if (slotMatch) {
        current.slot = slotMatch[1];
        continue;
      }

      const nameMatch = comment.match(/^Name:\s*(.+)$/i);
      if (nameMatch) {
        current.name = nameMatch[1].trim();
        continue;
      }

      const createdMatch = comment.match(/^Created:\s*(.+)$/i);
      if (createdMatch) {
        current.createdAt = createdMatch[1].trim();
        continue;
      }

      const pinPolicyMatch = comment.match(/PIN\s*policy:\s*([a-z]+)/i);
      if (pinPolicyMatch) {
        current.pinPolicy = pinPolicyMatch[1].toLowerCase();
      }
      const touchPolicyMatch = comment.match(/Touch\s*policy:\s*([a-z]+)/i);
      if (touchPolicyMatch) {
        current.touchPolicy = touchPolicyMatch[1].toLowerCase();
      }
      continue;
    }

    const recMatch = line.match(RECIPIENT_RE);
    if (recMatch) {
      current.recipient = recMatch[1].toLowerCase();
      flushCurrent();
    }
  }

  flushCurrent();
  return slots;
}

export interface ListYubiKeySlotsResult {
  available: boolean;
  connected: boolean;
  slots: YubiKeyAgeSlotInfo[];
  error?: string;
}

export async function listYubiKeyAgeSlots(
  deps: YubiKeyProvisionDeps = {}
): Promise<ListYubiKeySlotsResult> {
  const runner = deps.runner ?? defaultExecRunner;
  const timeoutMs = deps.timeoutMs ?? DEFAULT_YUBIKEY_COMMAND_TIMEOUT_MS;

  const res = await runner('age-plugin-yubikey', ['--list'], { timeoutMs });
  if (res.error?.code === 'ENOENT') {
    return {
      available: false,
      connected: false,
      slots: [],
      error: 'age-plugin-yubikey is not installed.',
    };
  }

  const combined = `${res.stdout}\n${res.stderr}`.trim();
  if (res.exitCode !== 0 && res.error) {
    if (/no yubikey|could not find|no smart card|no readers|not connected|no matching/i.test(combined)) {
      return {
        available: true,
        connected: false,
        slots: [],
      };
    }
    return {
      available: true,
      connected: false,
      slots: [],
      error: stripAnsi(res.stderr || res.error.message || 'Failed to inspect YubiKey slots.').trim(),
    };
  }

  const slots = parseYubiKeyListOutput(res.stdout);
  if (slots.length === 0 && /no yubikey|could not find|no smart card|no readers/i.test(combined)) {
    return {
      available: true,
      connected: false,
      slots: [],
    };
  }

  return {
    available: true,
    connected: true,
    slots,
  };
}

/**
 * Extracts the matching `AGE-PLUGIN-YUBIKEY-...` identity stub block from
 * `age-plugin-yubikey --identity` output.
 */
export function extractYubiKeyIdentityStub(
  identityOutput: string,
  targetRecipient?: string
): { stubContent: string; stubLine: string; recipient?: string } | null {
  const lines = stripAnsi(identityOutput).split('\n');
  const blocks: Array<{ comments: string[]; stubLine: string; recipient?: string }> = [];
  let comments: string[] = [];

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      continue;
    }
    if (trimmed.startsWith('#')) {
      comments.push(trimmed);
      continue;
    }
    const match = trimmed.match(IDENTITY_STUB_RE);
    if (match) {
      const recipientComment = comments.find((c) => RECIPIENT_RE.test(c));
      const recMatch = recipientComment?.match(RECIPIENT_RE);
      blocks.push({
        comments,
        stubLine: match[1],
        recipient: recMatch ? recMatch[1].toLowerCase() : undefined,
      });
      comments = [];
    }
  }

  if (blocks.length === 0) {
    return null;
  }

  const normalizedTarget = targetRecipient?.trim().toLowerCase();
  const chosen = normalizedTarget
    ? blocks.find((b) => b.recipient === normalizedTarget) ?? blocks[blocks.length - 1]
    : blocks[blocks.length - 1];

  const stubContent = [...chosen.comments, chosen.stubLine, ''].join('\n');
  return {
    stubContent,
    stubLine: chosen.stubLine,
    recipient: chosen.recipient,
  };
}

export interface ExportYubiKeyStubOptions {
  outputDir: string;
  serial?: string;
  slot?: string;
  recipient?: string;
  deps?: YubiKeyProvisionDeps;
}

export interface ExportYubiKeyStubResult {
  filePath: string;
  fileName: string;
  recipient: string;
}

export async function exportYubiKeyIdentityStub(
  options: ExportYubiKeyStubOptions
): Promise<ExportYubiKeyStubResult> {
  const runner = options.deps?.runner ?? defaultExecRunner;
  const timeoutMs = options.deps?.timeoutMs ?? DEFAULT_YUBIKEY_COMMAND_TIMEOUT_MS;

  const args = ['--identity'];
  if (options.serial && /^\d+$/.test(options.serial)) {
    args.push('--serial', options.serial);
  }
  if (options.slot && /^\d+$/.test(options.slot)) {
    args.push('--slot', options.slot);
  }

  const res = await runner('age-plugin-yubikey', args, { timeoutMs });
  if (res.error || res.exitCode !== 0) {
    const detail = stripAnsi(res.stderr || res.error?.message || 'Failed to read YubiKey identity stub.').trim();
    throw new Error(detail);
  }

  const extracted = extractYubiKeyIdentityStub(res.stdout, options.recipient);
  if (!extracted) {
    throw new Error('Could not find an AGE-PLUGIN-YUBIKEY identity stub in plugin output.');
  }

  const recipient = (options.recipient || extracted.recipient || '').trim().toLowerCase();
  if (!recipient) {
    throw new Error('Could not determine the public recipient for this YubiKey slot.');
  }

  const safeSerial = options.serial && /^\d+$/.test(options.serial) ? options.serial : 'default';
  const safeSlot = options.slot && /^\d+$/.test(options.slot) ? options.slot : 'pq';
  const fileName = `yubikey-${safeSerial}-slot-${safeSlot}.agekey`;
  const filePath = path.join(options.outputDir, fileName);

  await writeKeyFileAtomic(filePath, extracted.stubContent);
  return { filePath, fileName, recipient };
}

export type ClassifiedPtyPrompt =
  | { kind: 'prompt-pin'; message: string; mentionsDefaultPin: boolean; detail?: string }
  | { kind: 'prompt-new-pin'; message: string; detail?: string }
  | { kind: 'prompt-repeat-pin'; message: string; detail?: string }
  | { kind: 'prompt-puk'; message: string; mentionsDefaultPuk: boolean; detail?: string }
  | { kind: 'prompt-confirm'; message: string }
  | { kind: 'prompt-touch'; message: string };

/**
 * Classifies stripped terminal output from `age-plugin-yubikey --generate`
 * into calm, Void-authored UI prompts (never passing raw CLI warning emojis through).
 */
export function classifyYubiKeyProvisionPrompt(rawText: string): ClassifiedPtyPrompt | null {
  const cleaned = stripAnsi(rawText).trim();
  if (!cleaned) {
    return null;
  }

  // Use the last non-empty line for prompt detection so earlier status text doesn't misclassify.
  const lines = cleaned.split('\n').map((l) => l.trim()).filter(Boolean);
  const tail = lines[lines.length - 1] ?? cleaned;

  if (/\b(touch|tap)\b.*\b(yubikey|sensor|button|key|device)\b|\bplease touch\b/i.test(tail)) {
    return {
      kind: 'prompt-touch',
      message: 'Touch the gold contact on your YubiKey now…',
    };
  }

  if (/\b(repeat|confirm|re-?enter)\b.*\b(new\s+)?pin\b/i.test(tail)) {
    return {
      kind: 'prompt-repeat-pin',
      message: 'Confirm your new YubiKey PIV PIN',
      detail: 'Re-enter the exact same 6–8 character PIN to confirm.',
    };
  }

  if (/\bnew\s+pin\b|\bchoose\s+(a\s+)?pin\b|\bset\s+(a\s+)?pin\b/i.test(tail)) {
    return {
      kind: 'prompt-new-pin',
      message: 'Choose a new YubiKey PIV PIN (6–8 characters)',
      detail:
        'Numbers, letters, or symbols are allowed. age-plugin-yubikey sets both your PIV PIN and PUK to this value so you only need to remember one.',
    };
  }

  if (/\bpuk\b/i.test(tail) && /\b(enter|repeat|confirm|new|puk\s*:)\b/i.test(tail)) {
    const mentionsDefaultPuk = /12345678/.test(cleaned);
    return {
      kind: 'prompt-puk',
      message: 'Verify your YubiKey PIV PUK',
      mentionsDefaultPuk,
      detail: mentionsDefaultPuk
        ? 'Your default PIN (123456) was accepted. Because it is still the factory default, enter the factory PUK (12345678) next so you can choose a new PIN. (Separate from your GPG Admin PIN.)'
        : 'Enter your YubiKey PIV PUK (separate from your GPG Admin PIN). You get 3 tries before PIV locks.',
    };
  }

  if (/\b(enter|input|current)\b.*\bpin\b|\bpin\s*(?:\([^)]*\))?\s*:/i.test(tail)) {
    const mentionsDefaultPin = /123456/.test(cleaned);
    return {
      kind: 'prompt-pin',
      message: 'Enter your YubiKey PIV PIN',
      mentionsDefaultPin,
      detail: mentionsDefaultPin
        ? 'Your PIV PIN is separate from your GPG PIN. A YubiKey that has not used PIV before defaults to 123456.'
        : 'Enter your YubiKey PIV PIN (separate from your GPG PIN).',
    };
  }

  if (/\(\s*y\s*\/\s*n\s*\)|\[\s*y\s*\/\s*n\s*\]|continue\?|proceed\?/i.test(tail)) {
    return {
      kind: 'prompt-confirm',
      message: tail.replace(/[❌✨⚠]/g, '').trim(),
    };
  }

  return null;
}

export interface YubiKeyProvisionSessionOptions {
  gatekeeperIpcPath: string;
  outputDir: string;
  name?: string;
  onEvent: (event: YubiKeyProvisionEvent) => void;
  onStubCreated?: (filePath: string, fileName: string, recipient: string) => Promise<string | undefined>;
  deps?: YubiKeyProvisionDeps;
  spawner?: (
    binary: string,
    args: string[],
    options: { stdio: ['pipe', 'pipe', 'pipe']; windowsHide: boolean }
  ) => ChildProcessWithoutNullStreams;
}

/**
 * Runs `age-plugin-yubikey --generate --type tagpq --pin-policy once --touch-policy always`
 * inside the hidden `void-gatekeeper-ipc --pty` bridge so no terminal window ever opens.
 */
export class YubiKeyProvisionSession {
  private child: ChildProcessWithoutNullStreams | null = null;
  private finished = false;
  private cancelled = false;
  private pendingPromptKey = '';
  private recentOutput = '';
  private readonly fallbackCommand: string;
  private readonly safeName: string;

  constructor(private readonly options: YubiKeyProvisionSessionOptions) {
    this.safeName = sanitizeYubiKeySlotName(options.name);
    this.fallbackCommand = buildYubiKeyFallbackCommand(this.safeName);
  }

  start(): void {
    const spawnFn =
      this.options.spawner ??
      ((binary, args, opts) => spawn(binary, args, opts) as ChildProcessWithoutNullStreams);

    const ptyArgs = [
      '--pty',
      '--',
      'age-plugin-yubikey',
      '--generate',
      '--type',
      'tagpq',
      '--pin-policy',
      'once',
      '--touch-policy',
      'always',
      '--name',
      this.safeName,
    ];

    this.options.onEvent({
      type: 'status',
      message: 'Starting YubiKey PQ key setup…',
    });

    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawnFn(this.options.gatekeeperIpcPath, ptyArgs, {
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      });
    } catch (err) {
      this.finished = true;
      this.options.onEvent({
        type: 'error',
        message: `Could not start hidden YubiKey helper: ${err instanceof Error ? err.message : String(err)}`,
        fallbackCommand: this.fallbackCommand,
      });
      return;
    }

    this.child = child;
    const stdoutDecoder = new StringDecoder('utf8');
    let lineRemainder = '';

    child.stdout.on('data', (chunk: Buffer) => {
      if (this.finished) return;
      lineRemainder += stdoutDecoder.write(chunk);
      const lines = lineRemainder.split('\n');
      lineRemainder = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const msg = JSON.parse(trimmed) as { type: string; data?: string; code?: number; error?: string };
          if (msg.type === 'output' && typeof msg.data === 'string') {
            this.handlePtyOutput(msg.data);
          } else if (msg.type === 'exit') {
            void this.handlePtyExit(msg.code ?? 1, msg.error);
          }
        } catch {
          // Ignore malformed framing lines.
        }
      }
    });

    child.on('error', (err: NodeJS.ErrnoException) => {
      if (this.finished) return;
      this.finished = true;
      this.options.onEvent({
        type: 'error',
        message:
          err.code === 'ENOENT'
            ? 'Hidden PTY helper (void-gatekeeper-ipc) was not found. Rebuild helpers or use the Terminal fallback.'
            : `Failed to launch YubiKey setup: ${err.message}`,
        fallbackCommand: this.fallbackCommand,
      });
    });

    child.on('close', (code) => {
      if (!this.finished) {
        void this.handlePtyExit(code ?? 1);
      }
    });
  }

  private handlePtyOutput(rawChunk: string): void {
    const cleaned = stripAnsi(rawChunk);
    if (!cleaned) return;

    this.recentOutput = (this.recentOutput + cleaned).slice(-2048);
    const classified = classifyYubiKeyProvisionPrompt(this.recentOutput);
    if (!classified) {
      return;
    }

    const promptKey = `${classified.kind}:${classified.message}`;
    if (promptKey === this.pendingPromptKey) {
      return;
    }
    this.pendingPromptKey = promptKey;

    if (classified.kind === 'prompt-touch') {
      this.options.onEvent({
        type: 'prompt-touch',
        message: classified.message,
      });
    } else if (classified.kind === 'prompt-pin') {
      this.options.onEvent({
        type: 'prompt-pin',
        message: classified.message,
        mentionsDefaultPin: classified.mentionsDefaultPin,
        ...(classified.detail ? { detail: classified.detail } : {}),
      });
    } else if (classified.kind === 'prompt-puk') {
      this.options.onEvent({
        type: 'prompt-puk',
        message: classified.message,
        mentionsDefaultPuk: classified.mentionsDefaultPuk,
        ...(classified.detail ? { detail: classified.detail } : {}),
      });
    } else if (classified.kind === 'prompt-new-pin' || classified.kind === 'prompt-repeat-pin') {
      this.options.onEvent({
        type: classified.kind,
        message: classified.message,
        ...(classified.detail ? { detail: classified.detail } : {}),
      });
    } else {
      this.options.onEvent({
        type: classified.kind,
        message: classified.message,
      });
    }
  }

  private async handlePtyExit(code: number, exitError?: string): Promise<void> {
    if (this.finished) return;
    this.finished = true;

    if (this.cancelled) {
      this.options.onEvent({
        type: 'cancelled',
        message: 'YubiKey setup cancelled.',
      });
      return;
    }

    if (code !== 0) {
      const cleanedTail = stripAnsi(this.recentOutput).trim();
      let friendly = exitError || 'YubiKey setup did not complete.';
      if (/custom management key|management key/i.test(cleanedTail)) {
        friendly =
          'Your YubiKey has a custom PIV management key, which age-plugin-yubikey does not support automatically. Reset PIV or use the Terminal fallback.';
      } else if (/no yubikey|could not find|no smart card/i.test(cleanedTail)) {
        friendly = 'No YubiKey was detected. Plug it in and try again.';
      } else if (/wrong pin|incorrect pin/i.test(cleanedTail)) {
        friendly = 'Incorrect YubiKey PIV PIN. Wait a moment and try again (mind your remaining retries).';
      } else if (/no empty slots|all slots/i.test(cleanedTail)) {
        friendly = 'All age PIV slots on this YubiKey are already in use.';
      } else if (cleanedTail) {
        const lastLine = cleanedTail.split('\n').map((l) => l.trim()).filter(Boolean).slice(-1)[0];
        if (lastLine) {
          friendly = lastLine.slice(0, 240);
        }
      }

      this.options.onEvent({
        type: 'error',
        message: friendly,
        fallbackCommand: this.fallbackCommand,
      });
      return;
    }

    // Success — discover the newly created PQ slot and export its identity stub.
    try {
      const listResult = await listYubiKeyAgeSlots(this.options.deps);
      const outputRecipientMatch = this.recentOutput.match(RECIPIENT_RE);
      const outputRecipient = outputRecipientMatch ? outputRecipientMatch[1].toLowerCase() : undefined;

      const matchingSlot =
        (outputRecipient ? listResult.slots.find((s) => s.recipient === outputRecipient) : undefined) ??
        listResult.slots.filter((s) => s.isPostQuantum).slice(-1)[0] ??
        listResult.slots.slice(-1)[0];

      const exported = await exportYubiKeyIdentityStub({
        outputDir: this.options.outputDir,
        serial: matchingSlot?.serial,
        slot: matchingSlot?.slot,
        recipient: outputRecipient || matchingSlot?.recipient,
        deps: this.options.deps,
      });

      const fileToken = this.options.onStubCreated
        ? await this.options.onStubCreated(exported.filePath, exported.fileName, exported.recipient)
        : undefined;

      this.options.onEvent({
        type: 'completed',
        message: 'YubiKey PQ key created and connected!',
        recipient: exported.recipient,
        fileName: exported.fileName,
        ...(fileToken ? { fileToken } : {}),
        ...(matchingSlot ? { slot: matchingSlot } : {}),
      });
    } catch (err) {
      this.options.onEvent({
        type: 'error',
        message: `Key was generated on your YubiKey, but Void could not export the identity stub: ${err instanceof Error ? err.message : String(err)}. Click Refresh to detect the new slot.`,
        fallbackCommand: this.fallbackCommand,
      });
    }
  }

  respond(value: string): boolean {
    if (this.finished || !this.child || typeof value !== 'string') {
      return false;
    }
    if (CONTROL_CHARS_RE.test(value)) {
      return false;
    }
    // Reset output buffer & prompt deduplication so the next prompt is emitted cleanly.
    this.pendingPromptKey = '';
    this.recentOutput = '';

    // Single `\r` matches a terminal Enter keypress on both Windows ConPTY and Unix PTYs (`\r\n` can double-submit).
    const payloadBuf = Buffer.from(`${JSON.stringify({ type: 'input', data: `${value}\r` })}\n`, 'utf8');
    try {
      this.child.stdin.write(payloadBuf);
      return true;
    } catch {
      return false;
    } finally {
      payloadBuf.fill(0);
    }
  }

  cancel(): void {
    if (this.finished) return;
    this.cancelled = true;
    try {
      this.child?.stdin.write(`${JSON.stringify({ type: 'kill' })}\n`);
    } catch {
      // Ignore write errors during shutdown.
    }
    setTimeout(() => {
      if (!this.finished) {
        try {
          this.child?.kill('SIGTERM');
        } catch {
          // Already exited.
        }
      }
    }, 500).unref?.();
  }
}

/**
 * Fallback helper strictly used when the user explicitly requests running provisioning
 * in their OS terminal after an in-app failure.
 */
export function launchYubiKeyTerminalFallback(
  options: { name?: string; platform?: NodeJS.Platform } = {}
): { ok: boolean; command: string; error?: string } {
  const command = buildYubiKeyFallbackCommand(options.name);
  const platform = options.platform ?? process.platform;

  try {
    if (platform === 'win32') {
      const child = spawn('cmd.exe', ['/c', 'start', 'powershell.exe', '-NoExit', '-Command', command], {
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
      });
      child.unref();
      return { ok: true, command };
    }
    if (platform === 'darwin') {
      const escaped = command.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      const child = spawn(
        'osascript',
        ['-e', `tell application "Terminal" to do script "${escaped}"`, '-e', 'tell application "Terminal" to activate'],
        { detached: true, stdio: 'ignore' }
      );
      child.unref();
      return { ok: true, command };
    }
    const child = spawn('x-terminal-emulator', ['-e', 'sh', '-c', `${command}; echo ""; read -p "Press Enter to close..." _`], {
      detached: true,
      stdio: 'ignore',
    });
    child.unref();
    return { ok: true, command };
  } catch (err) {
    return {
      ok: false,
      command,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
