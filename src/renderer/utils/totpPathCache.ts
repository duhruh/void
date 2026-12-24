export const KNOWN_TOTP_PATHS_STORAGE_KEY = 'void.totp.knownPaths';

const MAX_CACHED_PATHS_PER_BUCKET = 2000;
const HEURISTIC_SEGMENTS = new Set(['totp', '2fa', 'otp']);

export type TotpPathStatus = 'known' | 'absent' | 'unknown';

export interface TotpPathCacheSnapshot {
  known: Set<string>;
  absent: Set<string>;
}

interface PersistedTotpPathCache {
  known?: unknown;
  absent?: unknown;
}

function emptySnapshot(): TotpPathCacheSnapshot {
  return { known: new Set<string>(), absent: new Set<string>() };
}

function toStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
}

/**
 * Returns true if any slash-delimited segment of `secretPath` strongly suggests a TOTP entry.
 */
export function isTotpPathHeuristic(secretPath: string): boolean {
  if (!secretPath) return false;
  return secretPath
    .split('/')
    .some((segment) => HEURISTIC_SEGMENTS.has(segment.trim().toLowerCase()));
}

/**
 * Loads the path-only TOTP presence cache from localStorage.
 * Never stores seeds, URIs, or codes — only secret path strings.
 */
export function loadTotpPathCache(): TotpPathCacheSnapshot {
  try {
    if (typeof window === 'undefined' || !window.localStorage?.getItem) {
      return emptySnapshot();
    }
    const raw = window.localStorage.getItem(KNOWN_TOTP_PATHS_STORAGE_KEY);
    if (!raw) return emptySnapshot();
    const parsed = JSON.parse(raw) as PersistedTotpPathCache | null;
    if (!parsed || typeof parsed !== 'object') return emptySnapshot();

    const known = new Set<string>(toStringArray(parsed.known));
    const absent = new Set<string>(toStringArray(parsed.absent).filter((p) => !known.has(p)));
    return { known, absent };
  } catch {
    return emptySnapshot();
  }
}

function trimToMax(set: Set<string>, max: number): string[] {
  const arr = Array.from(set);
  return arr.length > max ? arr.slice(arr.length - max) : arr;
}

/**
 * Records whether `secretPath` is known to contain (or not contain) a TOTP entry.
 * Only path strings are persisted; no secrets or OTP values are ever stored.
 */
export function recordKnownTotpPath(secretPath: string, hasTotp: boolean): TotpPathCacheSnapshot {
  const trimmed = secretPath.trim();
  const snapshot = loadTotpPathCache();
  if (!trimmed) return snapshot;

  if (hasTotp) {
    snapshot.absent.delete(trimmed);
    snapshot.known.delete(trimmed);
    snapshot.known.add(trimmed);
  } else {
    snapshot.known.delete(trimmed);
    snapshot.absent.delete(trimmed);
    snapshot.absent.add(trimmed);
  }

  const trimmedKnown = trimToMax(snapshot.known, MAX_CACHED_PATHS_PER_BUCKET);
  const trimmedAbsent = trimToMax(snapshot.absent, MAX_CACHED_PATHS_PER_BUCKET);
  const next: TotpPathCacheSnapshot = {
    known: new Set(trimmedKnown),
    absent: new Set(trimmedAbsent),
  };

  try {
    if (typeof window !== 'undefined' && window.localStorage?.setItem) {
      window.localStorage.setItem(
        KNOWN_TOTP_PATHS_STORAGE_KEY,
        JSON.stringify({ known: trimmedKnown, absent: trimmedAbsent })
      );
    }
  } catch {
    // Ignore storage failures (e.g., restricted environments)
  }

  return next;
}

/**
 * Returns the cached TOTP status for `secretPath`, falling back to path heuristics
 * when no explicit status has been recorded yet.
 */
export function getTotpPathStatus(
  secretPath: string,
  snapshot: TotpPathCacheSnapshot
): TotpPathStatus {
  if (snapshot.known.has(secretPath)) return 'known';
  if (snapshot.absent.has(secretPath)) return 'absent';
  if (isTotpPathHeuristic(secretPath)) return 'known';
  return 'unknown';
}
