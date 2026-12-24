import * as crypto from 'crypto';

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512' | 'MD5';
export type TotpEncoder = 'default' | 'steam';

export interface TotpConfig {
  secret: string; // Normalized uppercase Base32 without spaces/hyphens/padding
  issuer?: string;
  account?: string;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
  encoder: TotpEncoder;
}

export interface TotpCodeResult {
  code: string;
  formattedCode: string;
  nextCode: string;
  remainingSeconds: number;
  period: number;
  config: TotpConfig;
  isWeakAlgorithm: boolean;
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM_CHARS = '23456789BCDFGHJKMNPQRTVWXY';
const SUPPORTED_ALGORITHMS = new Set<TotpAlgorithm>(['SHA1', 'SHA256', 'SHA512', 'MD5']);

function normalizeBase32(input: string): string {
  return input.replace(/[\s\-]+/g, '').replace(/=+$/g, '').toUpperCase();
}

/**
 * Decodes an RFC 4648 Base32 string (case-insensitive, ignores spaces/hyphens/padding).
 */
export function base32Decode(input: string): Buffer {
  const cleaned = normalizeBase32(input);
  if (!cleaned) {
    throw new Error('Base32 secret is empty.');
  }

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character "${ch}" in secret.`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }

  if (bytes.length === 0) {
    throw new Error('Base32 secret is too short.');
  }

  return Buffer.from(bytes);
}

/**
 * Encodes a Buffer into an unpadded uppercase RFC 4648 Base32 string.
 */
export function base32Encode(buf: Buffer): string {
  if (!buf || buf.length === 0) {
    return '';
  }

  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32_ALPHABET[(value >>> bits) & 0x1f];
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }

  return output;
}

function normalizeAlgorithm(raw?: string | null): TotpAlgorithm {
  if (!raw) return 'SHA1';
  const upper = raw.toUpperCase().replace(/[^A-Z0-9]/g, '') as TotpAlgorithm;
  if (!SUPPORTED_ALGORITHMS.has(upper)) {
    throw new Error(`Unsupported TOTP algorithm "${raw}". Supported: SHA1, SHA256, SHA512, MD5.`);
  }
  return upper;
}

function parseLabel(rawLabel: string): { issuer?: string; account?: string } {
  const decoded = decodeURIComponent(rawLabel.replace(/^\/+/, ''));
  if (!decoded) return {};

  const colonIdx = decoded.indexOf(':');
  if (colonIdx !== -1) {
    const issuer = decoded.slice(0, colonIdx).trim();
    const account = decoded.slice(colonIdx + 1).trim();
    return {
      issuer: issuer || undefined,
      account: account || undefined,
    };
  }

  return { account: decoded.trim() || undefined };
}

/**
 * Parses an `otpauth://totp/...` URI, `steam://...` URI, or raw Base32 secret into a TotpConfig.
 * Explicitly rejects legacy counter-based `otpauth://hotp/...`.
 */
export function parseTotpInput(
  input: string,
  defaults?: { issuer?: string; account?: string }
): TotpConfig {
  const trimmed = (input || '').trim();
  if (!trimmed) {
    throw new Error('TOTP secret or URI is empty.');
  }

  const lower = trimmed.toLowerCase();

  if (lower.startsWith('otpauth-migration://')) {
    throw new Error('Use the Google Authenticator Transfer (Import) dialog for otpauth-migration:// URIs.');
  }

  if (lower.startsWith('otpauth://hotp/') || lower.startsWith('otpauth://hotp?')) {
    throw new Error('Counter-based HOTP is not supported; only TOTP is supported.');
  }

  // Handle steam:// URIs (e.g. steam://SECRET or steam://totp/...?secret=...)
  if (lower.startsWith('steam://')) {
    const rest = trimmed.slice('steam://'.length);
    if (rest.includes('?')) {
      const url = new URL(`otpauth://totp/${rest}`);
      const secretParam = url.searchParams.get('secret') || '';
      const normalizedSecret = normalizeBase32(secretParam);
      base32Decode(normalizedSecret);
      const label = parseLabel(url.pathname);
      const issuer = url.searchParams.get('issuer')?.trim() || label.issuer || defaults?.issuer || 'Steam';
      const account = label.account || defaults?.account;
      return {
        secret: normalizedSecret,
        issuer,
        account,
        algorithm: 'SHA1',
        digits: 5,
        period: 30,
        encoder: 'steam',
      };
    }

    const normalizedSecret = normalizeBase32(rest);
    base32Decode(normalizedSecret);
    return {
      secret: normalizedSecret,
      issuer: defaults?.issuer || 'Steam',
      account: defaults?.account,
      algorithm: 'SHA1',
      digits: 5,
      period: 30,
      encoder: 'steam',
    };
  }

  // Handle standard otpauth://totp/... URIs
  if (lower.startsWith('otpauth://')) {
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      throw new Error('Invalid otpauth:// URI format.');
    }

    const type = url.host.toLowerCase();
    if (type === 'hotp') {
      throw new Error('Counter-based HOTP is not supported; only TOTP is supported.');
    }
    if (type !== 'totp') {
      throw new Error(`Unsupported otpauth:// type "${type}". Only totp is supported.`);
    }

    const rawSecret = url.searchParams.get('secret');
    if (!rawSecret) {
      throw new Error('otpauth:// URI is missing the required "secret" parameter.');
    }

    const normalizedSecret = normalizeBase32(rawSecret);
    base32Decode(normalizedSecret);

    const label = parseLabel(url.pathname);
    const issuerParam = url.searchParams.get('issuer')?.trim();
    const issuer = issuerParam || label.issuer || defaults?.issuer || undefined;
    const account = label.account || defaults?.account || undefined;

    const encoderParam = url.searchParams.get('encoder')?.trim().toLowerCase();
    const isSteam = encoderParam === 'steam' || issuer?.toLowerCase() === 'steam' && url.searchParams.get('digits') === '5';

    if (isSteam) {
      return {
        secret: normalizedSecret,
        issuer: issuer || 'Steam',
        account,
        algorithm: 'SHA1',
        digits: 5,
        period: 30,
        encoder: 'steam',
      };
    }

    const algorithm = normalizeAlgorithm(url.searchParams.get('algorithm'));

    const rawDigits = url.searchParams.get('digits');
    let digits = 6;
    if (rawDigits !== null && rawDigits !== '') {
      const parsedDigits = Number(rawDigits);
      if (!Number.isInteger(parsedDigits) || parsedDigits < 4 || parsedDigits > 10) {
        throw new Error(`Invalid TOTP digits "${rawDigits}". Expected an integer between 4 and 10.`);
      }
      digits = parsedDigits;
    }

    const rawPeriod = url.searchParams.get('period');
    let period = 30;
    if (rawPeriod !== null && rawPeriod !== '') {
      const parsedPeriod = Number(rawPeriod);
      if (!Number.isInteger(parsedPeriod) || parsedPeriod < 1 || parsedPeriod > 3600) {
        throw new Error(`Invalid TOTP period "${rawPeriod}". Expected an integer between 1 and 3600 seconds.`);
      }
      period = parsedPeriod;
    }

    return {
      secret: normalizedSecret,
      issuer,
      account,
      algorithm,
      digits,
      period,
      encoder: 'default',
    };
  }

  // Raw Base32 secret
  const normalizedSecret = normalizeBase32(trimmed);
  base32Decode(normalizedSecret);
  return {
    secret: normalizedSecret,
    issuer: defaults?.issuer || undefined,
    account: defaults?.account || undefined,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    encoder: 'default',
  };
}

/**
 * Builds a canonical `otpauth://totp/...` URI from a TotpConfig.
 */
export function buildTotpUri(config: TotpConfig): string {
  const normalizedSecret = normalizeBase32(config.secret);
  base32Decode(normalizedSecret);

  const isSteam = config.encoder === 'steam';
  const issuer = config.issuer?.trim() || (isSteam ? 'Steam' : undefined);
  const account = config.account?.trim() || undefined;
  const algorithm = isSteam ? 'SHA1' : normalizeAlgorithm(config.algorithm);
  const digits = isSteam ? 5 : config.digits;
  const period = isSteam ? 30 : config.period;

  if (!isSteam && (!Number.isInteger(digits) || digits < 4 || digits > 10)) {
    throw new Error(`Invalid TOTP digits "${digits}". Expected an integer between 4 and 10.`);
  }
  if (!isSteam && (!Number.isInteger(period) || period < 1 || period > 3600)) {
    throw new Error(`Invalid TOTP period "${period}". Expected an integer between 1 and 3600 seconds.`);
  }

  let label = '';
  if (issuer && account) {
    label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  } else if (issuer) {
    label = encodeURIComponent(issuer);
  } else if (account) {
    label = encodeURIComponent(account);
  } else {
    label = 'Account';
  }

  const params = new URLSearchParams();
  params.set('secret', normalizedSecret);
  if (issuer) {
    params.set('issuer', issuer);
  }
  params.set('algorithm', algorithm);
  params.set('digits', String(digits));
  params.set('period', String(period));
  if (isSteam) {
    params.set('encoder', 'steam');
  }

  return `otpauth://totp/${label}?${params.toString()}`;
}

export function formatTotpCode(code: string, encoder: TotpEncoder): string {
  if (encoder === 'steam') {
    return code;
  }
  if (code.length === 6) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  if (code.length === 8) {
    return `${code.slice(0, 4)} ${code.slice(4)}`;
  }
  if (code.length === 7) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  return code;
}

function computeCodeForCounter(config: TotpConfig, keyBuf: Buffer, counter: bigint): string {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter);

  const algoLower = config.algorithm.toLowerCase();
  const hmac = crypto.createHmac(algoLower, keyBuf).update(counterBuf).digest();

  const offset = hmac[hmac.length - 1] & 0x0f;
  let codeInt =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  if (config.encoder === 'steam') {
    let steamCode = '';
    for (let i = 0; i < 5; i++) {
      steamCode += STEAM_CHARS[codeInt % 26];
      codeInt = Math.floor(codeInt / 26);
    }
    return steamCode;
  }

  const modulus = 10 ** config.digits;
  return String(codeInt % modulus).padStart(config.digits, '0');
}

/**
 * Generates the current and next TOTP code for a config or URI.
 */
export function generateTotpCode(configOrUri: TotpConfig | string, nowMs = Date.now()): TotpCodeResult {
  const config = typeof configOrUri === 'string' ? parseTotpInput(configOrUri) : configOrUri;
  const keyBuf = base32Decode(config.secret);

  const nowSeconds = Math.floor(nowMs / 1000);
  const period = config.encoder === 'steam' ? 30 : config.period;
  const counter = BigInt(Math.floor(nowSeconds / period));
  const code = computeCodeForCounter(config, keyBuf, counter);
  const nextCode = computeCodeForCounter(config, keyBuf, counter + 1n);
  const remainingSeconds = period - (nowSeconds % period);

  return {
    code,
    formattedCode: formatTotpCode(code, config.encoder),
    nextCode,
    remainingSeconds,
    period,
    config,
    isWeakAlgorithm: config.algorithm === 'MD5',
  };
}

/**
 * Extracts a canonical TOTP URI from a parsed or legacy secret structure.
 * Ignores counter-based HOTP URIs.
 */
export function extractTotpFromSecret(secret: {
  metadata?: Record<string, string>;
  rawBody?: string;
  totpUri?: string;
}): string | undefined {
  if (secret.totpUri?.trim()) {
    try {
      const cfg = parseTotpInput(secret.totpUri);
      return buildTotpUri(cfg);
    } catch {
      return undefined;
    }
  }

  if (secret.rawBody) {
    const lines = secret.rawBody.split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      const lower = line.toLowerCase();
      if (lower.startsWith('otpauth://totp/') || lower.startsWith('steam://')) {
        try {
          return buildTotpUri(parseTotpInput(line));
        } catch {
          // keep looking
        }
      }
    }
  }

  if (secret.metadata) {
    const entries = Object.entries(secret.metadata);
    for (const [k, v] of entries) {
      const keyLower = k.toLowerCase();
      const val = (v || '').trim();
      if (!val) continue;

      // Recover previously mangled "otpauth: //totp/..." lines
      if (keyLower === 'otpauth' && val.toLowerCase().startsWith('//totp/')) {
        try {
          return buildTotpUri(parseTotpInput(`otpauth:${val}`));
        } catch {
          continue;
        }
      }

      if (keyLower === 'totp' || keyLower === 'otp' || keyLower === 'otpauth') {
        if (val.toLowerCase().startsWith('otpauth://hotp/')) continue;
        try {
          return buildTotpUri(parseTotpInput(val));
        } catch {
          continue;
        }
      }
    }
  }

  return undefined;
}
