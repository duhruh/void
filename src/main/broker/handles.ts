import { VaultError } from '../core/errors';
import type { ParsedOpaqueHandle } from './types';

export const BROKER_HANDLE_SCHEME = 'void://';

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const MAX_URI_DECODE_PASSES = 3;

function decodeIteratively(
  value: string,
  contextLabel: string,
  onDecoded: (decoded: string) => void
): void {
  let current = value;
  for (let pass = 0; pass < MAX_URI_DECODE_PASSES; pass += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch (err) {
      throw new VaultError(
        `Malformed URI encoding in ${contextLabel}: ${value}`,
        'INVALID_HANDLE',
        err
      );
    }
    if (next === current) {
      return;
    }
    onDecoded(next);
    current = next;
  }
  try {
    if (decodeURIComponent(current) !== current) {
      throw new VaultError(
        `Excessive URI encoding in ${contextLabel}: ${value}`,
        'INVALID_HANDLE'
      );
    }
  } catch (err) {
    if (err instanceof VaultError) {
      throw err;
    }
    throw new VaultError(
      `Malformed URI encoding in ${contextLabel}: ${value}`,
      'INVALID_HANDLE',
      err
    );
  }
}

function isInvalidVaultIdValue(value: string): boolean {
  return (
    value.length === 0 ||
    value === '.' ||
    value === '..' ||
    /[\s/\\:?#@]/.test(value) ||
    CONTROL_CHAR_RE.test(value)
  );
}

function isInvalidEntrySegmentValue(segment: string): boolean {
  return (
    segment.length === 0 ||
    segment === '.' ||
    segment === '..' ||
    /[\s/\\:?#@]/.test(segment) ||
    CONTROL_CHAR_RE.test(segment)
  );
}

/**
 * Strictly parses an opaque `void://<vault>/<entry>` handle.
 * Rejects path traversal (including double/triple URI-encoded `..`), control
 * characters, whitespace, backslashes, queries, fragments, userinfo, and empty segments.
 */
export function parseOpaqueHandle(raw: string): ParsedOpaqueHandle {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new VaultError('Opaque handle must be a non-empty string.', 'INVALID_HANDLE');
  }
  if (!raw.startsWith(BROKER_HANDLE_SCHEME)) {
    throw new VaultError(
      `Opaque handle must start with '${BROKER_HANDLE_SCHEME}': ${raw}`,
      'INVALID_HANDLE'
    );
  }
  if (CONTROL_CHAR_RE.test(raw) || /[\s\\?#]/.test(raw)) {
    throw new VaultError(`Invalid characters in opaque handle: ${raw}`, 'INVALID_HANDLE');
  }

  const remainder = raw.slice(BROKER_HANDLE_SCHEME.length);
  const slashIndex = remainder.indexOf('/');
  if (slashIndex === -1) {
    throw new VaultError(
      `Opaque handle must include both vault and entry segments: ${raw}`,
      'INVALID_HANDLE'
    );
  }

  const vaultId = remainder.slice(0, slashIndex);
  const entryId = remainder.slice(slashIndex + 1);

  if (isInvalidVaultIdValue(vaultId)) {
    throw new VaultError(`Invalid vault segment in opaque handle: ${raw}`, 'INVALID_HANDLE');
  }
  decodeIteratively(vaultId, 'handle vault segment', (decoded) => {
    if (isInvalidVaultIdValue(decoded)) {
      throw new VaultError(
        `Invalid encoded vault segment in opaque handle: ${raw}`,
        'INVALID_HANDLE'
      );
    }
  });

  if (entryId.length === 0 || entryId.startsWith('/') || entryId.endsWith('/')) {
    throw new VaultError(`Invalid entry path in opaque handle: ${raw}`, 'INVALID_HANDLE');
  }
  if (/[:\\?#@]/.test(entryId) || CONTROL_CHAR_RE.test(entryId)) {
    throw new VaultError(`Invalid characters in handle entry path: ${raw}`, 'INVALID_HANDLE');
  }

  const segments = entryId.split('/');
  for (const segment of segments) {
    if (isInvalidEntrySegmentValue(segment)) {
      throw new VaultError(
        `Invalid path segment in opaque handle: ${raw}`,
        'INVALID_HANDLE'
      );
    }
    decodeIteratively(segment, 'handle entry segment', (decoded) => {
      if (isInvalidEntrySegmentValue(decoded)) {
        throw new VaultError(
          `Path traversal or invalid segment detected in opaque handle: ${raw}`,
          'INVALID_HANDLE'
        );
      }
    });
  }

  return {
    raw,
    canonical: `${BROKER_HANDLE_SCHEME}${vaultId}/${entryId}`,
    vaultId,
    entryId,
  };
}

/**
 * Formats and validates a canonical `void://<vault>/<entry>` handle.
 */
export function formatOpaqueHandle(vaultId: string, entryId: string): string {
  if (typeof vaultId !== 'string' || typeof entryId !== 'string') {
    throw new VaultError('vaultId and entryId must be strings.', 'INVALID_HANDLE');
  }
  return parseOpaqueHandle(`${BROKER_HANDLE_SCHEME}${vaultId}/${entryId}`).canonical;
}

/**
 * Returns true if `raw` is a valid opaque `void://<vault>/<entry>` handle.
 */
export function isValidOpaqueHandle(raw: string): boolean {
  try {
    parseOpaqueHandle(raw);
    return true;
  } catch {
    return false;
  }
}
