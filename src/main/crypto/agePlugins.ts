import { execFile } from 'child_process';

export type AgePluginName = 'yubikey' | 'fido2-hmac' | 'tpm' | 'se';

export const YUBIKEY_PQ_CAVEAT =
  'Current YubiKey silicon lacks native ML-KEM support. Tagged hybrid post-quantum ' +
  '(age1tagpq1...) recipients with age-plugin-yubikey use a PIN-protected software ML-KEM ' +
  'seed rather than hardware-bound ML-KEM: an attacker with physical access and the PIN can ' +
  'bypass the touch policy for the ML-KEM share until native ML-KEM YubiKey silicon ships.';

export interface AgePluginSpec {
  readonly name: AgePluginName;
  readonly binary: string;
  readonly recipientPrefix: string;
  readonly identityPrefix: string;
  readonly platforms: readonly NodeJS.Platform[];
  readonly setupGuide: string;
  readonly downloadUrl: string;
  readonly pqCaveat?: string;
}

export const AGE_PLUGIN_SPECS: readonly AgePluginSpec[] = [
  {
    name: 'yubikey',
    binary: 'age-plugin-yubikey',
    recipientPrefix: 'age1yubikey1',
    identityPrefix: 'AGE-PLUGIN-YUBIKEY-',
    platforms: ['darwin', 'linux', 'win32'],
    setupGuide:
      'Install age-plugin-yubikey (e.g., `brew install age-plugin-yubikey`, `cargo install age-plugin-yubikey`, ' +
      'or GitHub Releases), insert your YubiKey, and run `age-plugin-yubikey --generate`.',
    downloadUrl: 'https://github.com/str4d/age-plugin-yubikey/releases/latest',
    pqCaveat: YUBIKEY_PQ_CAVEAT,
  },
  {
    name: 'fido2-hmac',
    binary: 'age-plugin-fido2-hmac',
    recipientPrefix: 'age1fido2hmac1',
    identityPrefix: 'AGE-PLUGIN-FIDO2HMAC-',
    platforms: ['darwin', 'linux', 'win32'],
    setupGuide:
      'Install age-plugin-fido2-hmac (from GitHub Releases or your package manager), ' +
      'insert a FIDO2 authenticator supporting hmac-secret, and run `age-plugin-fido2-hmac -g`.',
    downloadUrl: 'https://github.com/olastor/age-plugin-fido2-hmac/releases/latest',
  },
  {
    name: 'tpm',
    binary: 'age-plugin-tpm',
    recipientPrefix: 'age1tpm1',
    identityPrefix: 'AGE-PLUGIN-TPM-',
    platforms: ['linux', 'win32'],
    setupGuide:
      'Install age-plugin-tpm (requires a TPM 2.0 device and appropriate user permissions), ' +
      'then run `age-plugin-tpm --generate --output identity.txt`.',
    downloadUrl: 'https://github.com/Foxboron/age-plugin-tpm/releases/latest',
  },
  {
    name: 'se',
    binary: 'age-plugin-se',
    recipientPrefix: 'age1se1',
    identityPrefix: 'AGE-PLUGIN-SE-',
    platforms: ['darwin'],
    setupGuide:
      'Install age-plugin-se on a Mac with a Secure Enclave (`brew install age-plugin-se`), ' +
      'then run `age-plugin-se keygen --access-control=any-biometry-or-passcode -o identity.txt`.',
    downloadUrl: 'https://github.com/remko/age-plugin-se/releases/latest',
  },
];

export interface AgePluginInfo {
  name: AgePluginName;
  binary: string;
  available: boolean;
  version?: string;
  recipientPrefix: string;
  setupGuide: string;
  downloadUrl: string;
  platformSupported: boolean;
  pqCaveat?: string;
}

export interface AgePluginRunnerResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  error?: NodeJS.ErrnoException;
}

export type AgePluginCommandRunner = (
  binary: string,
  args: string[],
  options?: { timeoutMs?: number; signal?: AbortSignal }
) => Promise<AgePluginRunnerResult>;

export interface DetectAgePluginsDeps {
  runner?: AgePluginCommandRunner;
  platform?: NodeJS.Platform;
  timeoutMs?: number;
}

export type AgePromptKind = 'request-secret' | 'msg' | 'confirm' | 'touch';

export interface AgePromptRequest {
  kind: AgePromptKind;
  message: string;
  plugin?: AgePluginName | string;
  confirmLabel?: string;
  rejectLabel?: string;
  secretLabel?: string;
  rawLine?: string;
  afterPinAccepted?: boolean;
  onTouchCancelled?: () => void;
}

export interface AgePromptResponse {
  accepted?: boolean;
  secret?: string;
}

/**
 * Callback interface for routing interactive age-plugin PIN, confirmation,
 * and hardware touch prompts into Void Gatekeeper without hanging a headless TTY.
 */
export type AgePromptHandler = (
  request: AgePromptRequest,
  signal?: AbortSignal
) => Promise<AgePromptResponse>;

const DEFAULT_PROBE_TIMEOUT_MS = 5000;

function defaultPluginCommandRunner(
  binary: string,
  args: string[],
  options: { timeoutMs?: number; signal?: AbortSignal } = {}
): Promise<AgePluginRunnerResult> {
  return new Promise((resolve) => {
    execFile(
      binary,
      args,
      {
        timeout: options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS,
        signal: options.signal,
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

function parseVersionString(output: string): string | undefined {
  const trimmed = output.trim();
  if (!trimmed) {
    return undefined;
  }
  const semverMatch = trimmed.match(/v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)/);
  if (semverMatch) {
    return semverMatch[1];
  }
  const firstLine = trimmed.split(/\r?\n/, 1)[0]?.trim();
  return firstLine || undefined;
}

export function getAgePluginSpec(name: AgePluginName): AgePluginSpec {
  const spec = AGE_PLUGIN_SPECS.find((entry) => entry.name === name);
  if (!spec) {
    throw new Error(`Unknown age plugin: ${String(name)}`);
  }
  return spec;
}

export function identifyRecipientPlugin(recipient: string): AgePluginName | null {
  if (typeof recipient !== 'string') {
    return null;
  }
  const normalized = recipient.trim().toLowerCase();
  for (const spec of AGE_PLUGIN_SPECS) {
    if (normalized.startsWith(spec.recipientPrefix)) {
      return spec.name;
    }
  }
  return null;
}

export function identifyIdentityPlugin(identity: string): AgePluginName | null {
  if (typeof identity !== 'string') {
    return null;
  }
  const normalized = identity.trim().toUpperCase();
  for (const spec of AGE_PLUGIN_SPECS) {
    if (normalized.startsWith(spec.identityPrefix)) {
      return spec.name;
    }
  }
  return null;
}

export async function detectAgePlugins(deps: DetectAgePluginsDeps = {}): Promise<AgePluginInfo[]> {
  const runner = deps.runner ?? defaultPluginCommandRunner;
  const platform = deps.platform ?? process.platform;
  const timeoutMs = deps.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;

  const results = await Promise.all(
    AGE_PLUGIN_SPECS.map(async (spec): Promise<AgePluginInfo> => {
      const platformSupported = spec.platforms.includes(platform);
      const base: AgePluginInfo = {
        name: spec.name,
        binary: spec.binary,
        available: false,
        recipientPrefix: spec.recipientPrefix,
        setupGuide: spec.setupGuide,
        downloadUrl: spec.downloadUrl,
        platformSupported,
        ...(spec.pqCaveat ? { pqCaveat: spec.pqCaveat } : {}),
      };

      const versionAttempt = await runner(spec.binary, ['--version'], { timeoutMs });
      if (versionAttempt.error?.code === 'ENOENT') {
        return base;
      }

      if (versionAttempt.exitCode === 0 && !versionAttempt.error) {
        const version = parseVersionString(versionAttempt.stdout || versionAttempt.stderr);
        return {
          ...base,
          available: true,
          ...(version ? { version } : {}),
        };
      }

      // Some plugins reject --version or exit non-zero without --help; retry with --help.
      const helpAttempt = await runner(spec.binary, ['--help'], { timeoutMs });
      if (helpAttempt.error?.code === 'ENOENT') {
        return base;
      }
      if (helpAttempt.exitCode === 0 && !helpAttempt.error) {
        const version = parseVersionString(helpAttempt.stdout || helpAttempt.stderr);
        return {
          ...base,
          available: true,
          ...(version ? { version } : {}),
        };
      }

      return base;
    })
  );

  return results;
}

const TOUCH_PROMPT_PATTERN =
  /\b(touch your|please touch|tap your|please tap|waiting for touch|waiting (?:for|on) (?:your |the )?(?:yubikey|security key|hardware key|authenticator|device|token)|press the button|touch id|authenticate with touch|insert your yubikey|(?:touch|tap) (?:the |your )?(?:yubikey|authenticator|security key|hardware key|device|token))\b/i;

const SECRET_PROMPT_PATTERN =
  /\b(enter|input|provide|request)\b.*\b(pin|passphrase|password|secret)\b|\b(pin|passphrase)\s*:/i;

const CONFIRM_PROMPT_PATTERN = /\((y\/n|yes\/no)\)|\[y\/n\]/i;

function inferPluginFromText(text: string): AgePluginName | undefined {
  const lower = text.toLowerCase();
  if (lower.includes('yubikey')) return 'yubikey';
  if (lower.includes('fido2') || lower.includes('hmac-secret') || lower.includes('fido2-hmac')) {
    return 'fido2-hmac';
  }
  if (lower.includes('age-plugin-tpm') || lower.includes('tpm')) return 'tpm';
  if (lower.includes('age-plugin-se') || lower.includes('secure enclave') || lower.includes('touch id')) {
    return 'se';
  }
  return undefined;
}

function decodeBase64Argument(token: string): string {
  const trimmed = token.trim();
  if (!trimmed) return '';
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed) && trimmed.length >= 4 && trimmed.length % 4 === 0) {
    try {
      const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
      if (decoded && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]+$/.test(decoded)) {
        return decoded;
      }
    } catch {
      // Fall back to literal text.
    }
  }
  return trimmed;
}

export function isTouchPrompt(message: string): boolean {
  return TOUCH_PROMPT_PATTERN.test(message);
}

export interface C2spStanza {
  tag: string;
  args: string[];
  body: Uint8Array;
  text: string;
  prompt?: AgePromptRequest;
}

export interface C2spParseResult {
  stanzas: C2spStanza[];
  remainder: string;
}

export type C2spResponse =
  | { kind: 'ok'; args?: string[]; body?: string | Uint8Array }
  | { kind: 'fail' };

const C2SP_BASE64_LINE_RE = /^[A-Za-z0-9+/]*$/;
const C2SP_ARG_RE = /^[\x21-\x7e]+$/;
const C2SP_COLUMN_WIDTH = 64;

function encodeC2spBase64Unpadded(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) {
    return '';
  }
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    .toString('base64')
    .replace(/=+$/, '');
}

function decodeC2spBase64Arg(token: string): string {
  const trimmed = token.trim();
  if (!trimmed) {
    return '';
  }
  const unpadded = trimmed.replace(/=+$/, '');
  if (/^[A-Za-z0-9+/]+$/.test(unpadded)) {
    try {
      const buf = Buffer.from(unpadded, 'base64');
      const reencoded = buf.toString('base64').replace(/=+$/, '');
      if (reencoded === unpadded) {
        return buf.toString('utf8');
      }
    } catch {
      // Fall back to literal token.
    }
  }
  return trimmed;
}

function decodeC2spBodyLines(lines: string[]): Uint8Array {
  if (lines.length === 0) {
    return new Uint8Array(0);
  }
  const joined = lines.join('');
  if (joined.length === 0) {
    return new Uint8Array(0);
  }
  if (!C2SP_BASE64_LINE_RE.test(joined)) {
    throw new Error('Malformed C2SP age-plugin stanza body: non-base64 characters detected.');
  }
  if (joined.length % 4 === 1) {
    throw new Error('Malformed C2SP age-plugin stanza body: invalid base64 length.');
  }
  const buf = Buffer.from(joined, 'base64');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

/**
 * Formats a C2SP `age-plugin` stanza with canonical unpadded RFC 4648 base64 body
 * wrapped at 64 columns and terminated by a short (< 64 char) or blank line.
 */
export function formatC2spStanza(
  tag: string,
  args: string[] = [],
  body: string | Uint8Array = new Uint8Array(0)
): string {
  if (!tag || !C2SP_ARG_RE.test(tag)) {
    throw new Error(`Invalid C2SP stanza tag: ${String(tag)}`);
  }
  for (const arg of args) {
    if (!arg || !C2SP_ARG_RE.test(arg)) {
      throw new Error(`Invalid C2SP stanza argument: ${String(arg)}`);
    }
  }

  const header = args.length > 0 ? `-> ${tag} ${args.join(' ')}` : `-> ${tag}`;
  const bodyBytes =
    typeof body === 'string'
      ? (() => {
          const buf = Buffer.from(body, 'utf8');
          return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
        })()
      : body;

  const encoded = encodeC2spBase64Unpadded(bodyBytes);
  const bodyLines: string[] = [];
  for (let i = 0; i < encoded.length; i += C2SP_COLUMN_WIDTH) {
    bodyLines.push(encoded.slice(i, i + C2SP_COLUMN_WIDTH));
  }
  // C2SP stanza bodies must end with a line strictly shorter than 64 chars (empty line if empty or exact multiple of 64).
  if (bodyLines.length === 0 || bodyLines[bodyLines.length - 1].length === C2SP_COLUMN_WIDTH) {
    bodyLines.push('');
  }

  return `${header}\n${bodyLines.join('\n')}\n`;
}

/**
 * Formats a C2SP `age-plugin` client response stanza (`-> ok` or `-> fail`).
 */
export function formatC2spResponse(response: C2spResponse): string {
  if (response.kind === 'fail') {
    return formatC2spStanza('fail');
  }
  return formatC2spStanza('ok', response.args ?? [], response.body ?? new Uint8Array(0));
}

/**
 * Parses one or more multi-line C2SP `age-plugin` stanzas from a plugin stdio stream.
 * Returns completed stanzas plus any trailing incomplete chunk as `remainder`.
 *
 * Designed for M3 Gatekeeper to attach directly to `age-plugin` stdin/stdout without
 * routing interactive secrets over stderr.
 */
export function parseC2spStanzas(
  input: string,
  explicitPlugin?: AgePluginName | string
): C2spParseResult {
  if (typeof input !== 'string' || input.length === 0) {
    return { stanzas: [], remainder: '' };
  }

  // Normalize CRLF to LF for line scanning while preserving trailing incomplete line boundaries.
  const normalized = input.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const hasTrailingNewline = normalized.endsWith('\n');
  const completeLineCount = hasTrailingNewline ? lines.length - 1 : lines.length - 1;

  const stanzas: C2spStanza[] = [];
  let i = 0;

  while (i < completeLineCount) {
    const headerLine = lines[i];
    if (headerLine.length === 0) {
      i += 1;
      continue;
    }
    if (!headerLine.startsWith('-> ')) {
      throw new Error(`Malformed C2SP age-plugin stanza header: ${headerLine.slice(0, 80)}`);
    }

    const parts = headerLine.slice(3).split(' ');
    const tag = parts[0];
    if (!tag || !C2SP_ARG_RE.test(tag)) {
      throw new Error(`Invalid C2SP age-plugin stanza tag: ${headerLine.slice(0, 80)}`);
    }
    const args = parts.slice(1).filter((a) => a.length > 0);

    const bodyLines: string[] = [];
    let j = i + 1;
    let terminated = false;
    while (j < completeLineCount) {
      const line = lines[j];
      if (line.length < C2SP_COLUMN_WIDTH) {
        if (line.length > 0) {
          bodyLines.push(line);
        }
        j += 1;
        terminated = true;
        break;
      }
      if (line.length > C2SP_COLUMN_WIDTH) {
        throw new Error(`Malformed C2SP age-plugin stanza body line exceeds ${C2SP_COLUMN_WIDTH} chars.`);
      }
      bodyLines.push(line);
      j += 1;
    }

    if (!terminated) {
      // Wait for more bytes from the plugin stdio stream.
      const remainder = lines.slice(i).join('\n');
      return { stanzas, remainder };
    }

    const body = decodeC2spBodyLines(bodyLines);
    const text = Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString('utf8');
    const lowerTag = tag.toLowerCase();
    const resolvedPlugin = explicitPlugin ?? inferPluginFromText(text);

    let prompt: AgePromptRequest | undefined;
    if (lowerTag === 'request-secret') {
      prompt = {
        kind: 'request-secret',
        message: text || 'Secret required by age plugin',
        secretLabel: text || 'PIN / Passphrase',
        ...(resolvedPlugin ? { plugin: resolvedPlugin } : {}),
        rawLine: headerLine,
      };
    } else if (lowerTag === 'confirm') {
      prompt = {
        kind: 'confirm',
        message: text || 'Confirmation required by age plugin',
        confirmLabel: args.length >= 1 ? decodeC2spBase64Arg(args[0]) : 'Confirm',
        rejectLabel: args.length >= 2 ? decodeC2spBase64Arg(args[1]) : 'Cancel',
        ...(resolvedPlugin ? { plugin: resolvedPlugin } : {}),
        rawLine: headerLine,
      };
    } else if (lowerTag === 'msg') {
      prompt = {
        kind: isTouchPrompt(text) ? 'touch' : 'msg',
        message: text || 'Message from age plugin',
        ...(resolvedPlugin ? { plugin: resolvedPlugin } : {}),
        rawLine: headerLine,
      };
    }

    stanzas.push({
      tag,
      args,
      body,
      text,
      ...(prompt ? { prompt } : {}),
    });

    i = j;
  }

  const remainder = hasTrailingNewline ? '' : lines[lines.length - 1];
  return { stanzas, remainder };
}

/**
 * Parses informational human-readable stderr lines emitted by `age` / `age-plugin-*`
 * into structured prompt descriptors.
 *
 * NOTE: This helper is for informational stderr inspection and UI notifications only.
 * It is NOT a C2SP `age-plugin` stdio protocol transport — interactive `request-secret`
 * and `confirm` exchanges require {@link parseC2spStanzas} / {@link formatC2spResponse}
 * connected to plugin stdio (handled by Void Gatekeeper in M3).
 */
export function parseAgePluginPromptLine(
  line: string,
  explicitPlugin?: AgePluginName | string
): AgePromptRequest | null {
  if (typeof line !== 'string') {
    return null;
  }
  const trimmed = line.trim();
  if (!trimmed) {
    return null;
  }

  const inferredPlugin = explicitPlugin ?? inferPluginFromText(trimmed);
  const pluginProp = inferredPlugin ? { plugin: inferredPlugin } : {};

  // Structured age-plugin protocol commands (`-> <command> [args...]`)
  if (trimmed.startsWith('->')) {
    const body = trimmed.slice(2).trim();
    if (!body) {
      return null;
    }
    const parts = body.split(/\s+/);
    const command = parts[0].toLowerCase();
    const args = parts.slice(1);

    if (command === 'request-secret') {
      const decoded = args.length > 0 ? decodeBase64Argument(args.join(' ')) : '';
      const message = decoded || 'Secret required by age plugin';
      const resolvedPlugin = explicitPlugin ?? inferPluginFromText(message) ?? inferredPlugin;
      return {
        kind: 'request-secret',
        message,
        secretLabel: decoded || 'PIN / Passphrase',
        ...(resolvedPlugin ? { plugin: resolvedPlugin } : {}),
        rawLine: line,
      };
    }

    if (command === 'confirm') {
      const confirmLabel = args.length >= 1 ? decodeBase64Argument(args[0]) : 'Confirm';
      const rejectLabel = args.length >= 2 ? decodeBase64Argument(args[1]) : 'Cancel';
      const message =
        args.length >= 3 ? decodeBase64Argument(args.slice(2).join(' ')) : 'Confirmation required by age plugin';
      const resolvedPlugin = explicitPlugin ?? inferPluginFromText(message) ?? inferredPlugin;
      return {
        kind: 'confirm',
        message,
        confirmLabel,
        rejectLabel,
        ...(resolvedPlugin ? { plugin: resolvedPlugin } : {}),
        rawLine: line,
      };
    }

    if (command === 'msg') {
      const decoded = args.length > 0 ? decodeBase64Argument(args.join(' ')) : '';
      const message = decoded || 'Message from age plugin';
      const resolvedPlugin = explicitPlugin ?? inferPluginFromText(message) ?? inferredPlugin;
      return {
        kind: isTouchPrompt(message) ? 'touch' : 'msg',
        message,
        ...(resolvedPlugin ? { plugin: resolvedPlugin } : {}),
        rawLine: line,
      };
    }

    return {
      kind: 'msg',
      message: body,
      ...pluginProp,
      rawLine: line,
    };
  }

  // Strip optional leading `age-plugin-*: ` or `age: ` prefix for cleaner UI copy.
  const prefixMatch = trimmed.match(/^(age-plugin-[a-z0-9-]+|age):\s*(.*)$/i);
  const hasPluginPrefix = Boolean(prefixMatch);
  const cleanedMessage = prefixMatch ? prefixMatch[2].trim() : trimmed;

  if (!cleanedMessage) {
    return null;
  }

  if (TOUCH_PROMPT_PATTERN.test(cleanedMessage)) {
    return {
      kind: 'touch',
      message: cleanedMessage,
      ...pluginProp,
      rawLine: line,
    };
  }

  if (SECRET_PROMPT_PATTERN.test(cleanedMessage)) {
    return {
      kind: 'request-secret',
      message: cleanedMessage,
      secretLabel: cleanedMessage,
      ...pluginProp,
      rawLine: line,
    };
  }

  if (CONFIRM_PROMPT_PATTERN.test(cleanedMessage)) {
    return {
      kind: 'confirm',
      message: cleanedMessage,
      confirmLabel: 'Yes',
      rejectLabel: 'No',
      ...pluginProp,
      rawLine: line,
    };
  }

  if (hasPluginPrefix) {
    return {
      kind: 'msg',
      message: cleanedMessage,
      ...pluginProp,
      rawLine: line,
    };
  }

  return null;
}
