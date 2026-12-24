export const ORIGIN_BRIDGE_HOST_NAME = 'com.duhruh.void.origin_bridge';
export const DEFAULT_ORIGIN_TTL_MS = 10_000;
export const MAX_ORIGIN_FUTURE_SKEW_MS = 5_000;
export const MAX_NATIVE_MESSAGE_BYTES = 4 * 1024;

export interface BrowserOriginReport {
  origin: string;
  hostname?: string;
  updatedAt?: number;
}

export interface NormalizedOriginSnapshot {
  origin: string;
  hostname: string;
  updatedAt: number;
  receivedAt: number;
}

export interface OriginBridgeOptions {
  ttlMs?: number;
  maxFutureSkewMs?: number;
  now?: () => number;
}

/**
 * Strictly validates and normalizes a browser origin string.
 * Accepts only `http:` and `https:` origins without embedded credentials,
 * paths (other than empty), query strings, or fragments.
 */
export function normalizeOrigin(
  rawOrigin: string
): { origin: string; hostname: string } | null {
  if (typeof rawOrigin !== 'string') {
    return null;
  }
  const trimmed = rawOrigin.trim();
  if (!trimmed) {
    return null;
  }

  // Reject query strings and fragments immediately (including bare `?` or `#`).
  if (trimmed.includes('?') || trimmed.includes('#')) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return null;
  }

  if (parsed.username !== '' || parsed.password !== '') {
    return null;
  }

  if (!parsed.hostname) {
    return null;
  }

  // Reject any path component (e.g., https://example.com/login or https://example.com/a).
  if (parsed.pathname !== '/') {
    return null;
  }

  // Reject trailing slash if caller passed a path delimiter on the raw string.
  const schemeSepIdx = trimmed.indexOf('://');
  if (schemeSepIdx === -1) {
    return null;
  }
  const afterScheme = trimmed.slice(schemeSepIdx + 3);
  if (afterScheme.includes('/')) {
    return null;
  }

  if (parsed.origin === 'null') {
    return null;
  }

  return {
    origin: parsed.origin.toLowerCase(),
    hostname: parsed.hostname.toLowerCase(),
  };
}

function parseAllowedHostRule(rule: string): { host: string; port?: string; wildcard: boolean } | null {
  if (typeof rule !== 'string') return null;
  const trimmed = rule.trim().toLowerCase();
  if (!trimmed) return null;

  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    const normalized = normalizeOrigin(trimmed);
    if (!normalized) return null;
    const parsed = new URL(normalized.origin);
    return {
      host: parsed.hostname.toLowerCase(),
      ...(parsed.port ? { port: parsed.port } : {}),
      wildcard: false,
    };
  }

  const wildcard = trimmed.startsWith('*.');
  const hostPort = wildcard ? trimmed.slice(2) : trimmed;
  if (!hostPort || hostPort.includes('/') || hostPort.includes('?') || hostPort.includes('#')) {
    return null;
  }

  const colonIdx = hostPort.lastIndexOf(':');
  if (colonIdx > 0 && /^\d+$/.test(hostPort.slice(colonIdx + 1)) && !hostPort.startsWith('[')) {
    return {
      host: hostPort.slice(0, colonIdx),
      port: hostPort.slice(colonIdx + 1),
      wildcard,
    };
  }

  return { host: hostPort, wildcard };
}

/**
 * Checks whether `targetOrigin` mismatches a secret's `allowedHosts`.
 * Returns `false` when `allowedHosts` is empty or `targetOrigin` is absent/invalid
 * (since no host mismatch can be proven without both sides).
 * Prevents suffix spoofing (e.g., `github.com.evil.com` mismatches `github.com`).
 */
export function isOriginMismatch(
  allowedHosts: readonly string[] | undefined,
  targetOrigin: string | undefined
): boolean {
  if (!allowedHosts || allowedHosts.length === 0 || !targetOrigin) {
    return false;
  }

  const normalizedTarget = normalizeOrigin(targetOrigin);
  if (!normalizedTarget) {
    return true;
  }

  const targetUrl = new URL(normalizedTarget.origin);
  const targetHost = targetUrl.hostname.toLowerCase();
  const targetPort = targetUrl.port;

  let hasValidRule = false;
  for (const rawRule of allowedHosts) {
    const rule = parseAllowedHostRule(rawRule);
    if (!rule) continue;
    hasValidRule = true;

    if (rule.port && rule.port !== targetPort) {
      continue;
    }

    if (rule.wildcard) {
      if (targetHost.endsWith(`.${rule.host}`) && targetHost.length > rule.host.length + 1) {
        return false;
      }
    } else if (targetHost === rule.host) {
      return false;
    }
  }

  return hasValidRule;
}

/**
 * Encodes a JSON message using the OS browser Native Messaging wire format
 * (4-byte little-endian uint32 byte length prefix followed by UTF-8 JSON).
 */
export function encodeNativeMessage(payload: Record<string, unknown>): Buffer {
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  if (body.length > MAX_NATIVE_MESSAGE_BYTES) {
    throw new Error(`Native message exceeds maximum size (${MAX_NATIVE_MESSAGE_BYTES} bytes)`);
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32LE(body.length, 0);
  return Buffer.concat([header, body]);
}

/**
 * Decodes a single OS browser Native Messaging frame from a buffer.
 * Returns null if the buffer is incomplete. Throws on oversized or malformed frames.
 */
export function decodeNativeMessage(
  buffer: Buffer
): { message: unknown; remaining: Buffer } | null {
  if (buffer.length < 4) {
    return null;
  }
  const length = buffer.readUInt32LE(0);
  if (length > MAX_NATIVE_MESSAGE_BYTES) {
    throw new Error(`Native message frame too large (${length} bytes)`);
  }
  if (buffer.length < 4 + length) {
    return null;
  }
  const body = buffer.subarray(4, 4 + length).toString('utf8');
  const remaining = buffer.subarray(4 + length);
  return {
    message: JSON.parse(body),
    remaining,
  };
}

/**
 * Local-only browser origin bridge (RFC 0002 §4.2, #86).
 *
 * Accepts `{ origin, hostname, updatedAt }` reports strictly from local
 * authenticated IPC / browser native messaging (`com.duhruh.void.origin_bridge`).
 * Enforces strict origin normalization and a short staleness TTL.
 * Zero external network egress.
 */
export class OriginBridge {
  private readonly ttlMs: number;
  private readonly maxFutureSkewMs: number;
  private readonly now: () => number;
  private current: NormalizedOriginSnapshot | null = null;

  constructor(options: OriginBridgeOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_ORIGIN_TTL_MS;
    this.maxFutureSkewMs = options.maxFutureSkewMs ?? MAX_ORIGIN_FUTURE_SKEW_MS;
    this.now = options.now ?? (() => Date.now());
  }

  reportOrigin(report: BrowserOriginReport): NormalizedOriginSnapshot | null {
    if (!report || typeof report !== 'object') {
      return null;
    }

    const normalized = normalizeOrigin(report.origin);
    if (!normalized) {
      return null;
    }

    if (report.hostname !== undefined) {
      if (typeof report.hostname !== 'string') {
        return null;
      }
      const providedHost = report.hostname.trim().toLowerCase();
      if (providedHost && providedHost !== normalized.hostname) {
        return null;
      }
    }

    const nowMs = this.now();
    const updatedAt = report.updatedAt ?? nowMs;
    if (typeof updatedAt !== 'number' || !Number.isFinite(updatedAt)) {
      return null;
    }

    // Reject already-stale reports and excessive future clock skew.
    if (nowMs - updatedAt > this.ttlMs) {
      return null;
    }
    if (updatedAt - nowMs > this.maxFutureSkewMs) {
      return null;
    }

    const snapshot: NormalizedOriginSnapshot = {
      origin: normalized.origin,
      hostname: normalized.hostname,
      updatedAt,
      receivedAt: nowMs,
    };
    this.current = snapshot;
    return { ...snapshot };
  }

  getCurrentOrigin(): NormalizedOriginSnapshot | null {
    if (!this.current) {
      return null;
    }
    const nowMs = this.now();
    const age = nowMs - Math.min(this.current.updatedAt, this.current.receivedAt);
    if (age > this.ttlMs) {
      this.current = null;
      return null;
    }
    return { ...this.current };
  }

  hasFreshOrigin(): boolean {
    return this.getCurrentOrigin() !== null;
  }

  clear(): void {
    this.current = null;
  }
}
