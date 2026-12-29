import { spawn, type ChildProcessWithoutNullStreams } from 'child_process';
import { createHmac, hkdfSync, timingSafeEqual } from 'crypto';
import * as fs from 'fs/promises';
import { StringDecoder } from 'string_decoder';
import { CryptoProviderError } from '../core/errors';
import { decryptChaCha20Poly1305 } from './chacha20Poly1305';
import {
  formatC2spResponse,
  formatC2spStanza,
  identifyIdentityPlugin,
  isTouchPrompt,
  parseC2spStanzas,
  type AgePromptHandler,
} from './agePlugins';

const AGE_HEADER_VERSION = 'age-encryption.org/v1';
const AGE_STREAM_CHUNK_SIZE = 65_536;
const AGE_STREAM_TAG_SIZE = 16;
const AGE_STREAM_NONCE_SIZE = 16;
const AGE_FILE_KEY_SIZE = 16;
const AGE_HEADER_MAC_SIZE = 32;
const MAX_IDENTITY_FILE_BYTES = 1 * 1024 * 1024;
const DEFAULT_C2SP_TIMEOUT_MS = 120_000;
const DEFAULT_POST_PIN_TOUCH_DELAY_MS = 350;
const DEFAULT_PRE_PIN_TOUCH_DELAY_MS = 850;
const BASE64_UNPADDED_RE = /^[A-Za-z0-9+/]*$/;
const PLUGIN_IDENTITY_LINE_RE = /^AGE-PLUGIN-([A-Z0-9-]+)-/i;

function isHardwareTouchPlugin(pluginName: string): boolean {
  const normalized = pluginName.trim().toLowerCase();
  return (
    normalized === 'yubikey' ||
    normalized === 'age-plugin-yubikey' ||
    normalized === 'fido2-hmac' ||
    normalized === 'age-plugin-fido2-hmac' ||
    normalized === 'se' ||
    normalized === 'age-plugin-se'
  );
}

function buildFallbackTouchMessage(pluginName: string): string {
  const normalized = pluginName.trim().toLowerCase();
  if (normalized === 'yubikey' || normalized === 'age-plugin-yubikey') {
    return 'Touch your YubiKey to confirm decryption…';
  }
  if (normalized === 'fido2-hmac' || normalized === 'age-plugin-fido2-hmac') {
    return 'Touch your security key to confirm decryption…';
  }
  if (normalized === 'se' || normalized === 'age-plugin-se') {
    return 'Confirm with Touch ID to continue decryption…';
  }
  return 'Touch your hardware key to confirm decryption…';
}

export interface ParsedAgeStanza {
  type: string;
  args: string[];
  body: Uint8Array;
}

export interface ParsedAgeFile {
  stanzas: ParsedAgeStanza[];
  headerForMac: Uint8Array;
  mac: Uint8Array;
  payload: Uint8Array;
}

export interface AgePluginProcess {
  stdin: NodeJS.WritableStream;
  stdout: NodeJS.ReadableStream;
  stderr: NodeJS.ReadableStream;
  kill: (signal?: NodeJS.Signals) => boolean;
  on: (event: string, listener: (...args: any[]) => void) => unknown;
}

export type AgePluginSpawner = (
  binary: string,
  args: string[],
  options: { stdio: ['pipe', 'pipe', 'pipe']; windowsHide: boolean; env: NodeJS.ProcessEnv }
) => AgePluginProcess;

export interface DecryptWithAgePluginOptions {
  ciphertext: Uint8Array;
  identityFilePath: string;
  promptHandler?: AgePromptHandler;
  signal?: AbortSignal;
  timeoutMs?: number;
  postPinTouchDelayMs?: number;
  prePinTouchDelayMs?: number;
  readFile?: (filePath: string) => Promise<Buffer>;
  spawnPlugin?: AgePluginSpawner;
  pluginBinaryResolver?: (pluginName: string) => string;
}

function zeroize(buf: Uint8Array | Buffer | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

function decodeUnpaddedBase64Strict(encoded: string): Uint8Array {
  if (encoded.length === 0) {
    return new Uint8Array(0);
  }
  if (!BASE64_UNPADDED_RE.test(encoded)) {
    throw new CryptoProviderError('Malformed age ciphertext: invalid base64 characters in stanza or MAC.');
  }
  if (encoded.length % 4 === 1) {
    throw new CryptoProviderError('Malformed age ciphertext: invalid base64 length.');
  }
  const buf = Buffer.from(encoded, 'base64');
  const reencoded = buf.toString('base64').replace(/=+$/, '');
  if (reencoded !== encoded) {
    throw new CryptoProviderError('Malformed age ciphertext: non-canonical base64 encoding.');
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

/**
 * Checks whether an identity file text contains `AGE-PLUGIN-*` identity lines
 * and no local `AGE-SECRET-KEY-*` lines (so C2SP plugin decryption should be used).
 */
export function isPluginOnlyIdentityContent(content: string): boolean {
  let hasPluginLine = false;
  let hasSecretKeyLine = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const upper = trimmed.toUpperCase();
    if (upper.startsWith('AGE-SECRET-KEY-')) {
      hasSecretKeyLine = true;
    } else if (upper.startsWith('AGE-PLUGIN-')) {
      hasPluginLine = true;
    }
  }

  return hasPluginLine && !hasSecretKeyLine;
}

export function extractPluginIdentities(content: string): Array<{ line: string; pluginName: string }> {
  const result: Array<{ line: string; pluginName: string }> = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    if (!trimmed.toUpperCase().startsWith('AGE-PLUGIN-')) {
      continue;
    }
    const known = identifyIdentityPlugin(trimmed);
    let pluginName = known;
    if (!pluginName) {
      const m = trimmed.match(PLUGIN_IDENTITY_LINE_RE);
      pluginName = m ? (m[1].toLowerCase() as any) : null;
    }
    if (!pluginName) {
      throw new CryptoProviderError(`Unrecognized age plugin identity prefix: ${trimmed.slice(0, 32)}`);
    }
    result.push({ line: trimmed, pluginName });
  }
  return result;
}

function readLineFromBytes(
  data: Uint8Array,
  offset: number
): { line: string; lineStart: number; lineEnd: number; nextOffset: number } | null {
  if (offset >= data.byteLength) {
    return null;
  }
  let end = offset;
  while (end < data.byteLength && data[end] !== 0x0a) {
    end += 1;
  }
  if (end >= data.byteLength) {
    return null;
  }
  const line = Buffer.from(data.buffer, data.byteOffset + offset, end - offset).toString('utf8');
  return {
    line,
    lineStart: offset,
    lineEnd: end,
    nextOffset: end + 1,
  };
}

/**
 * Parses an `age-encryption.org/v1` binary file into header stanzas, MAC input bytes,
 * header MAC, and raw STREAM ciphertext payload.
 */
export function parseAgeFileV1(data: Uint8Array): ParsedAgeFile {
  const versionLine = readLineFromBytes(data, 0);
  if (!versionLine || versionLine.line !== AGE_HEADER_VERSION) {
    throw new CryptoProviderError('Invalid age file: missing age-encryption.org/v1 header.');
  }

  const stanzas: ParsedAgeStanza[] = [];
  let offset = versionLine.nextOffset;

  while (true) {
    const headerLine = readLineFromBytes(data, offset);
    if (!headerLine) {
      throw new CryptoProviderError('Invalid age file: truncated header.');
    }

    if (headerLine.line.startsWith('--- ')) {
      const macB64 = headerLine.line.slice(4);
      const mac = decodeUnpaddedBase64Strict(macB64);
      if (mac.byteLength !== AGE_HEADER_MAC_SIZE) {
        throw new CryptoProviderError('Invalid age file: header MAC must be 32 bytes.');
      }
      // Header bytes authenticated by HMAC end immediately after `---` (no space, no MAC, no newline).
      const headerForMac = data.subarray(0, headerLine.lineStart + 3);
      const payload = data.subarray(headerLine.nextOffset);
      return { stanzas, headerForMac, mac, payload };
    }

    if (!headerLine.line.startsWith('-> ')) {
      throw new CryptoProviderError('Invalid age file: malformed stanza header.');
    }

    const parts = headerLine.line.slice(3).split(' ');
    const type = parts[0];
    const args = parts.slice(1);
    if (!type || args.some((a) => a.length === 0)) {
      throw new CryptoProviderError('Invalid age file: empty stanza type or argument.');
    }

    offset = headerLine.nextOffset;
    const bodyLines: string[] = [];
    while (true) {
      const bodyLine = readLineFromBytes(data, offset);
      if (!bodyLine) {
        throw new CryptoProviderError('Invalid age file: truncated stanza body.');
      }
      offset = bodyLine.nextOffset;
      if (bodyLine.line.length > 64) {
        throw new CryptoProviderError('Invalid age file: stanza body line exceeds 64 characters.');
      }
      if (bodyLine.line.length > 0) {
        bodyLines.push(bodyLine.line);
      }
      if (bodyLine.line.length < 64) {
        break;
      }
    }

    const body = decodeUnpaddedBase64Strict(bodyLines.join(''));
    stanzas.push({ type, args, body });
  }
}

export function verifyAgeHeaderMac(
  fileKey: Uint8Array,
  headerForMac: Uint8Array,
  expectedHeaderMac: Uint8Array
): void {
  const macKey = Buffer.from(
    hkdfSync('sha256', fileKey, Buffer.alloc(0), Buffer.from('header', 'utf8'), 32)
  );
  let computedMac: Buffer | null = null;
  try {
    computedMac = createHmac('sha256', macKey).update(headerForMac).digest();
    if (
      computedMac.byteLength !== expectedHeaderMac.byteLength ||
      !timingSafeEqual(computedMac, expectedHeaderMac)
    ) {
      throw new CryptoProviderError('age header MAC verification failed (corrupted or tampered file).');
    }
  } finally {
    zeroize(macKey);
    zeroize(computedMac);
  }
}

function buildStreamNonce(chunkIndex: bigint, isFinal: boolean): Buffer {
  const nonce = Buffer.alloc(12, 0);
  // Bytes 0..10: 11-byte big-endian unsigned chunk counter.
  let counter = chunkIndex;
  for (let i = 10; i >= 0; i -= 1) {
    nonce[i] = Number(counter & 0xffn);
    counter >>= 8n;
  }
  if (counter !== 0n) {
    throw new CryptoProviderError('age STREAM chunk counter overflow.');
  }
  nonce[11] = isFinal ? 0x01 : 0x00;
  return nonce;
}

/**
 * Decrypts an `age` v1 STREAM payload strictly in RAM using HKDF-SHA256 + ChaCha20-Poly1305.
 */
export function decryptAgeStreamPayload(fileKey: Uint8Array, payload: Uint8Array): Uint8Array {
  if (payload.byteLength < AGE_STREAM_NONCE_SIZE + AGE_STREAM_TAG_SIZE) {
    throw new CryptoProviderError('Invalid age STREAM payload: too short.');
  }

  const streamNonce = payload.subarray(0, AGE_STREAM_NONCE_SIZE);
  const ciphertext = payload.subarray(AGE_STREAM_NONCE_SIZE);
  const payloadKey = Buffer.from(
    hkdfSync('sha256', fileKey, streamNonce, Buffer.from('payload', 'utf8'), 32)
  );

  const plaintextChunks: Buffer[] = [];
  let totalPlaintextBytes = 0;
  const maxChunkCiphertextSize = AGE_STREAM_CHUNK_SIZE + AGE_STREAM_TAG_SIZE;

  try {
    let offset = 0;
    let chunkIndex = 0n;

    while (offset < ciphertext.byteLength) {
      const remaining = ciphertext.byteLength - offset;
      const chunkLen = Math.min(remaining, maxChunkCiphertextSize);
      const isLastChunk = offset + chunkLen >= ciphertext.byteLength;

      if (chunkLen < AGE_STREAM_TAG_SIZE) {
        throw new CryptoProviderError('Invalid age STREAM payload: truncated authentication tag.');
      }

      const chunk = ciphertext.subarray(offset, offset + chunkLen);
      const chunkBody = chunk.subarray(0, chunkLen - AGE_STREAM_TAG_SIZE);
      const chunkTag = chunk.subarray(chunkLen - AGE_STREAM_TAG_SIZE);

      const nonce = buildStreamNonce(chunkIndex, isLastChunk);
      let plaintextChunk: Buffer;
      try {
        // Use pure-TS RFC 8439 ChaCha20-Poly1305 because Electron's BoringSSL omits it from crypto.createDecipheriv.
        plaintextChunk = decryptChaCha20Poly1305(payloadKey, nonce, chunkBody, chunkTag);
      } catch (err) {
        throw new CryptoProviderError(
          'age STREAM decryption failed (authentication tag mismatch or corrupted ciphertext).',
          err
        );
      }

      if (isLastChunk && chunkIndex > 0n && plaintextChunk.byteLength === 0) {
        zeroize(plaintextChunk);
        throw new CryptoProviderError('Invalid age STREAM payload: empty non-initial final chunk.');
      }

      plaintextChunks.push(plaintextChunk);
      totalPlaintextBytes += plaintextChunk.byteLength;
      offset += chunkLen;
      chunkIndex += 1n;
    }

    const result = new Uint8Array(totalPlaintextBytes);
    let writeOffset = 0;
    for (const part of plaintextChunks) {
      result.set(part, writeOffset);
      writeOffset += part.byteLength;
    }
    return result;
  } finally {
    zeroize(payloadKey);
    for (const part of plaintextChunks) {
      zeroize(part);
    }
    plaintextChunks.length = 0;
  }
}

function defaultSpawnPlugin(
  binary: string,
  args: string[],
  options: { stdio: ['pipe', 'pipe', 'pipe']; windowsHide: boolean; env: NodeJS.ProcessEnv }
): AgePluginProcess {
  return spawn(binary, args, options) as ChildProcessWithoutNullStreams;
}

function writeStanza(stream: NodeJS.WritableStream, content: string): Promise<void> {
  return new Promise((resolve, reject) => {
    try {
      const ok = stream.write(content, 'utf8', (err) => {
        if (err) reject(err);
        else resolve();
      });
      if (!ok) {
        stream.once('drain', resolve);
      }
    } catch (err) {
      reject(err);
    }
  });
}

/**
 * Unwraps the 16-byte age `file-key` via a single C2SP `age-plugin` binary speaking
 * `identity-v1` over stdin/stdout, routing interactive PIN, Touch, and Confirm prompts
 * to `promptHandler` (Void Gatekeeper).
 */
async function unwrapFileKeyWithPlugin(options: {
  pluginName: string;
  pluginBinary: string;
  identities: string[];
  stanzas: ParsedAgeStanza[];
  promptHandler?: AgePromptHandler;
  signal?: AbortSignal;
  timeoutMs: number;
  postPinTouchDelayMs?: number;
  prePinTouchDelayMs?: number;
  spawnPlugin: AgePluginSpawner;
}): Promise<Uint8Array> {
  const {
    pluginName,
    pluginBinary,
    identities,
    stanzas,
    promptHandler,
    signal,
    timeoutMs,
    postPinTouchDelayMs = DEFAULT_POST_PIN_TOUCH_DELAY_MS,
    prePinTouchDelayMs = DEFAULT_PRE_PIN_TOUCH_DELAY_MS,
    spawnPlugin,
  } = options;

  if (signal?.aborted) {
    throw new CryptoProviderError('age plugin decryption was aborted before starting.');
  }

  let child: AgePluginProcess;
  try {
    child = spawnPlugin(pluginBinary, ['--age-plugin=identity-v1'], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      env: process.env,
    });
  } catch (err) {
    throw new CryptoProviderError(`Failed to spawn ${pluginBinary}.`, err);
  }

  let fileKey: Uint8Array | null = null;
  const pluginErrors: string[] = [];
  let stderrText = '';
  let remainder = '';
  const stdoutDecoder = new StringDecoder('utf8');
  let settled = false;
  let activeTouchAbort: AbortController | null = null;
  let activeTouchPromise: Promise<unknown> | null = null;
  let activeTouchSource: 'plugin' | 'synthetic' | null = null;
  let touchFallbackTimer: ReturnType<typeof setTimeout> | null = null;
  let pinAcceptedRecently = false;
  let handlingChain: Promise<void> = Promise.resolve();
  let timedOut = false;

  const clearTouchFallbackTimer = (): void => {
    if (touchFallbackTimer) {
      clearTimeout(touchFallbackTimer);
      touchFallbackTimer = null;
    }
  };

  const dismissActiveTouch = (): void => {
    clearTouchFallbackTimer();
    if (activeTouchAbort) {
      const controller = activeTouchAbort;
      activeTouchAbort = null;
      activeTouchPromise = null;
      activeTouchSource = null;
      controller.abort();
    } else {
      activeTouchPromise = null;
      activeTouchSource = null;
    }
  };

  const killChild = (): void => {
    try {
      child.kill('SIGTERM');
    } catch {
      // Already exited.
    }
  };

  let timer: ReturnType<typeof setTimeout> | undefined;
  let rejectRun: ((err: Error) => void) | undefined;

  const dispatchTouchPrompt = (
    message: string,
    source: 'plugin' | 'synthetic',
    afterPinAccepted: boolean,
    kind: 'touch' | 'msg' = 'touch'
  ): void => {
    if (!promptHandler || settled || signal?.aborted) {
      return;
    }
    const touchController = new AbortController();
    activeTouchAbort = touchController;
    activeTouchSource = source;
    const linkAbort = (): void => touchController.abort();
    signal?.addEventListener('abort', linkAbort, { once: true });
    const onTouchCancelled =
      kind === 'touch'
        ? (): void => {
            if (settled) return;
            settled = true;
            clearTouchFallbackTimer();
            dismissActiveTouch();
            killChild();
            if (rejectRun) {
              rejectRun(new CryptoProviderError('Decryption cancelled while waiting for hardware touch.'));
            }
          }
        : undefined;
    const touchPromise = Promise.resolve()
      .then(() =>
        promptHandler(
          {
            kind,
            plugin: pluginName,
            message,
            ...(afterPinAccepted ? { afterPinAccepted: true } : {}),
            ...(onTouchCancelled ? { onTouchCancelled } : {}),
          },
          touchController.signal
        )
      )
      .catch(() => {
        // Do not crash decryption if touch notification dismissal throws.
      })
      .finally(() => {
        signal?.removeEventListener('abort', linkAbort);
        if (activeTouchPromise === touchPromise) {
          activeTouchPromise = null;
        }
      });
    activeTouchPromise = touchPromise;
  };

  const scheduleTouchFallback = (delayMs: number, afterPinAccepted: boolean): void => {
    if (!promptHandler || !isHardwareTouchPlugin(pluginName) || delayMs <= 0 || settled || signal?.aborted) {
      return;
    }
    clearTouchFallbackTimer();
    touchFallbackTimer = setTimeout(() => {
      touchFallbackTimer = null;
      if (settled || signal?.aborted || activeTouchAbort) {
        return;
      }
      dispatchTouchPrompt(buildFallbackTouchMessage(pluginName), 'synthetic', afterPinAccepted, 'touch');
    }, delayMs);
    if (typeof touchFallbackTimer.unref === 'function') {
      touchFallbackTimer.unref();
    }
  };

  const onAbort = (): void => {
    clearTouchFallbackTimer();
    dismissActiveTouch();
    killChild();
    if (!settled && rejectRun) {
      settled = true;
      rejectRun(new CryptoProviderError('age plugin decryption was aborted.'));
    }
  };

  if (signal) {
    signal.addEventListener('abort', onAbort, { once: true });
  }

  if (timeoutMs > 0) {
    timer = setTimeout(() => {
      timedOut = true;
      clearTouchFallbackTimer();
      dismissActiveTouch();
      killChild();
      if (!settled && rejectRun) {
        settled = true;
        rejectRun(
          new CryptoProviderError(
            `${pluginBinary} decryption timed out after ${timeoutMs}ms (hardware touch or PIN may have timed out).`
          )
        );
      }
    }, timeoutMs);
  }

  const processStanza = async (stanza: ReturnType<typeof parseC2spStanzas>['stanzas'][number]): Promise<void> => {
    const tag = stanza.tag.toLowerCase();

    clearTouchFallbackTimer();

    if (tag === 'msg') {
      const text = stanza.text || 'Hardware key prompt';
      const kind = isTouchPrompt(text) ? 'touch' : 'msg';

      // CRITICAL C2SP protocol requirement: reply `-> ok` immediately so the plugin
      // proceeds to wait for physical hardware touch instead of deadlocking.
      await writeStanza(child.stdin, formatC2spResponse({ kind: 'ok' }));

      if (kind === 'touch' && activeTouchSource === 'synthetic') {
        activeTouchSource = 'plugin';
        return;
      }

      dismissActiveTouch();
      dispatchTouchPrompt(text, 'plugin', kind === 'touch' ? pinAcceptedRecently : false, kind);
      return;
    }

    // Any non-`msg` stanza ends the active touch wait.
    dismissActiveTouch();

    if (tag === 'request-secret') {
      pinAcceptedRecently = false;
      if (!promptHandler) {
        await writeStanza(child.stdin, formatC2spResponse({ kind: 'fail' }));
        pluginErrors.push(
          `PIN/secret prompt required by ${pluginBinary}, but no Void Gatekeeper prompt handler is active.`
        );
        return;
      }
      const message = stanza.text || `Enter PIN or passphrase for ${pluginName}`;
      const response = await promptHandler(
        {
          kind: 'request-secret',
          plugin: pluginName,
          message,
          secretLabel: message,
        },
        signal
      );
      if (!response || response.accepted === false || typeof response.secret !== 'string' || response.secret.length === 0) {
        await writeStanza(child.stdin, formatC2spResponse({ kind: 'fail' }));
        pluginErrors.push('Decryption cancelled: PIN/passphrase prompt was dismissed.');
        return;
      }
      const secretBuf = Buffer.from(response.secret, 'utf8');
      try {
        await writeStanza(
          child.stdin,
          formatC2spResponse({ kind: 'ok', body: new Uint8Array(secretBuf.buffer, secretBuf.byteOffset, secretBuf.byteLength) })
        );
      } finally {
        zeroize(secretBuf);
      }
      pinAcceptedRecently = true;
      scheduleTouchFallback(postPinTouchDelayMs, true);
      return;
    }

    if (tag === 'confirm') {
      if (!promptHandler) {
        await writeStanza(child.stdin, formatC2spResponse({ kind: 'fail' }));
        pluginErrors.push(`Confirmation required by ${pluginBinary}, but no prompt handler is active.`);
        return;
      }
      const prompt = stanza.prompt ?? {
        kind: 'confirm' as const,
        plugin: pluginName,
        message: stanza.text || `Confirm operation for ${pluginName}`,
        confirmLabel: 'Confirm',
        rejectLabel: 'Cancel',
      };
      const response = await promptHandler(prompt, signal);
      if (response?.accepted) {
        await writeStanza(child.stdin, formatC2spResponse({ kind: 'ok' }));
        scheduleTouchFallback(postPinTouchDelayMs, pinAcceptedRecently);
      } else {
        await writeStanza(child.stdin, formatC2spResponse({ kind: 'fail' }));
        pluginErrors.push('Decryption cancelled: confirmation rejected.');
      }
      return;
    }

    if (tag === 'file-key') {
      pinAcceptedRecently = false;
      if (stanza.args[0] === '0' && stanza.body.byteLength === AGE_FILE_KEY_SIZE) {
        const keyCopy = new Uint8Array(AGE_FILE_KEY_SIZE);
        keyCopy.set(stanza.body);
        fileKey = keyCopy;
      }
      await writeStanza(child.stdin, formatC2spResponse({ kind: 'ok' }));
      return;
    }

    if (tag === 'error') {
      pinAcceptedRecently = false;
      const detail = stanza.text.trim() || `${pluginBinary} reported an error.`;
      pluginErrors.push(detail);
      await writeStanza(child.stdin, formatC2spResponse({ kind: 'ok' }));
      return;
    }

    if (tag === 'done') {
      pinAcceptedRecently = false;
      return;
    }

    // Unknown/optional command — respond `unsupported` per C2SP spec.
    await writeStanza(child.stdin, formatC2spStanza('unsupported'));
  };

  try {
    await new Promise<void>((resolve, reject) => {
      rejectRun = reject;

      child.on('error', (err: NodeJS.ErrnoException) => {
        if (settled) return;
        settled = true;
        dismissActiveTouch();
        if (err.code === 'ENOENT') {
          reject(
            new CryptoProviderError(
              `${pluginBinary} was not found on PATH. Install ${pluginBinary} to decrypt with this hardware identity.`,
              err
            )
          );
        } else {
          reject(new CryptoProviderError(`Failed to run ${pluginBinary}: ${err.message}`, err));
        }
      });

      child.stderr.on('data', (chunk: Buffer) => {
        if (stderrText.length < 4096) {
          stderrText += chunk.toString('utf8').slice(0, 4096 - stderrText.length);
        }
      });

      child.stdout.on('data', (chunk: Buffer) => {
        if (settled) return;
        remainder += stdoutDecoder.write(chunk);
        let parsed: ReturnType<typeof parseC2spStanzas>;
        try {
          parsed = parseC2spStanzas(remainder, pluginName);
        } catch (err) {
          settled = true;
          dismissActiveTouch();
          killChild();
          reject(
            new CryptoProviderError(
              `Malformed C2SP response from ${pluginBinary}: ${err instanceof Error ? err.message : String(err)}`,
              err
            )
          );
          return;
        }
        remainder = parsed.remainder;
        for (const stanza of parsed.stanzas) {
          handlingChain = handlingChain
            .then(() => processStanza(stanza))
            .catch((err) => {
              if (!settled) {
                settled = true;
                dismissActiveTouch();
                killChild();
                reject(
                  err instanceof CryptoProviderError
                    ? err
                    : new CryptoProviderError(`Error handling ${pluginBinary} prompt: ${err instanceof Error ? err.message : String(err)}`, err)
                );
              }
            });
        }
      });

      child.on('close', (code: number | null) => {
        handlingChain
          .then(() => {
            if (settled) return;
            settled = true;
            dismissActiveTouch();
            if (timedOut) {
              reject(new CryptoProviderError(`${pluginBinary} decryption timed out.`));
              return;
            }
            if (code !== 0 && !fileKey) {
              const detail = pluginErrors.join('; ') || stderrText.trim();
              reject(
                new CryptoProviderError(
                  `${pluginBinary} failed${detail ? `: ${detail}` : ` (exit code ${code ?? 'unknown'}).`}`
                )
              );
              return;
            }
            resolve();
          })
          .catch((err) => {
            if (settled) return;
            settled = true;
            dismissActiveTouch();
            reject(err);
          });
      });

      // Phase 1: send identities and all file stanzas, then `-> done`.
      (async () => {
        for (const idLine of identities) {
          await writeStanza(child.stdin, formatC2spStanza('add-identity', [idLine]));
        }
        for (const stanza of stanzas) {
          await writeStanza(child.stdin, formatC2spStanza('recipient-stanza', ['0', stanza.type, ...stanza.args], stanza.body));
        }
        await writeStanza(child.stdin, formatC2spStanza('done'));
        scheduleTouchFallback(prePinTouchDelayMs, false);
      })().catch((err) => {
        if (!settled) {
          // Ignore EPIPE if plugin already exited and emitted error on close.
          if ((err as NodeJS.ErrnoException)?.code !== 'EPIPE') {
            settled = true;
            dismissActiveTouch();
            killChild();
            reject(new CryptoProviderError(`Failed to write to ${pluginBinary}: ${err instanceof Error ? err.message : String(err)}`, err));
          }
        }
      });
    });

    if (activeTouchPromise) {
      dismissActiveTouch();
    }

    if (!fileKey) {
      const detail = pluginErrors.join('; ') || stderrText.trim();
      throw new CryptoProviderError(
        detail
          ? `Hardware key decryption failed: ${detail}`
          : `No matching identity in ${pluginBinary} could decrypt this entry.`
      );
    }

    return fileKey;
  } finally {
    if (timer) clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
    dismissActiveTouch();
  }
}

/**
 * Decrypts an `age` v1 ciphertext using a plugin identity stub file (`AGE-PLUGIN-*`)
 * via the C2SP `identity-v1` protocol directly in RAM, with interactive PIN, Touch,
 * and Confirm prompts routed through `promptHandler` (Void Gatekeeper).
 */
export async function decryptWithAgePluginC2sp(
  options: DecryptWithAgePluginOptions
): Promise<Uint8Array> {
  const readFile = options.readFile ?? ((filePath: string) => fs.readFile(filePath));
  const spawnPlugin = options.spawnPlugin ?? defaultSpawnPlugin;
  const resolveBinary = options.pluginBinaryResolver ?? ((name: string) => `age-plugin-${name}`);
  const timeoutMs = options.timeoutMs ?? DEFAULT_C2SP_TIMEOUT_MS;

  const parsedFile = parseAgeFileV1(options.ciphertext);

  let identityBuf: Buffer | null = null;
  let identities: Array<{ line: string; pluginName: string }> = [];
  try {
    identityBuf = await readFile(options.identityFilePath);
    if (identityBuf.byteLength > MAX_IDENTITY_FILE_BYTES) {
      throw new CryptoProviderError('Identity file exceeds maximum allowed size (1 MiB).');
    }
    identities = extractPluginIdentities(identityBuf.toString('utf8'));
  } finally {
    zeroize(identityBuf);
  }

  if (identities.length === 0) {
    throw new CryptoProviderError('No valid AGE-PLUGIN-* identity found in identity file.');
  }

  // Group identity stubs by plugin binary while preserving order.
  const byPlugin = new Map<string, string[]>();
  for (const entry of identities) {
    const list = byPlugin.get(entry.pluginName) ?? [];
    list.push(entry.line);
    byPlugin.set(entry.pluginName, list);
  }

  let lastError: unknown;
  for (const [pluginName, lines] of byPlugin.entries()) {
    const pluginBinary = resolveBinary(pluginName);
    let fileKey: Uint8Array | null = null;
    try {
      fileKey = await unwrapFileKeyWithPlugin({
        pluginName,
        pluginBinary,
        identities: lines,
        stanzas: parsedFile.stanzas,
        promptHandler: options.promptHandler,
        signal: options.signal,
        timeoutMs,
        postPinTouchDelayMs: options.postPinTouchDelayMs,
        prePinTouchDelayMs: options.prePinTouchDelayMs,
        spawnPlugin,
      });

      verifyAgeHeaderMac(fileKey, parsedFile.headerForMac, parsedFile.mac);
      return decryptAgeStreamPayload(fileKey, parsedFile.payload);
    } catch (err) {
      lastError = err;
      // If user explicitly cancelled or aborted, do not retry other plugins.
      if (
        options.signal?.aborted ||
        (err instanceof Error && /cancel|abort|timeout|timed out|MAC verification|STREAM/i.test(err.message))
      ) {
        throw err;
      }
    } finally {
      zeroize(fileKey);
    }
  }

  throw lastError instanceof Error
    ? lastError
    : new CryptoProviderError('Failed to decrypt with age hardware plugin.');
}
