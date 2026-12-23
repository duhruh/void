import { execFile } from 'child_process';

export type AgePluginName = 'yubikey' | 'fido2-hmac' | 'tpm' | 'se';

export const YUBIKEY_PQ_CAVEAT =
  'Current YubiKey silicon lacks native ML-KEM support. Hybrid post-quantum (age1pq1...) ' +
  'recipients with age-plugin-yubikey use a PIN-protected software-hybrid secret until ' +
  'native ML-KEM YubiKey silicon ships.';

export interface AgePluginSpec {
  readonly name: AgePluginName;
  readonly binary: string;
  readonly recipientPrefix: string;
  readonly identityPrefix: string;
  readonly platforms: readonly NodeJS.Platform[];
  readonly setupGuide: string;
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
  },
];

export interface AgePluginInfo {
  name: AgePluginName;
  binary: string;
  available: boolean;
  version?: string;
  recipientPrefix: string;
  setupGuide: string;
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
  /\b(touch your|please touch|tap your|waiting for touch|press the button|touch id|authenticate with touch|insert your yubikey|touch (the )?(yubikey|authenticator|security key|device|token))\b/i;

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

/**
 * Parses interactive stderr lines and age-plugin protocol stanzas (`-> request-secret`,
 * `-> confirm`, `-> msg`) into structured prompt requests suitable for Void Gatekeeper.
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
