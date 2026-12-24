// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  KNOWN_TOTP_PATHS_STORAGE_KEY,
  getTotpPathStatus,
  isTotpPathHeuristic,
  loadTotpPathCache,
  recordKnownTotpPath,
} from './totpPathCache';

describe('totpPathCache', () => {
  let store: Record<string, string>;

  beforeEach(() => {
    store = {};
    Object.defineProperty(window, 'localStorage', {
      configurable: true,
      writable: true,
      value: {
        getItem: vi.fn((key: string) => store[key] ?? null),
        setItem: vi.fn((key: string, value: string) => {
          store[key] = String(value);
        }),
        removeItem: vi.fn((key: string) => {
          delete store[key];
        }),
        clear: vi.fn(() => {
          for (const k of Object.keys(store)) delete store[k];
        }),
        length: 0,
        key: vi.fn((idx: number) => Object.keys(store)[idx] ?? null),
      },
    });
  });

  it('detects TOTP-like path segments heuristically', () => {
    expect(isTotpPathHeuristic('totp/github')).toBe(true);
    expect(isTotpPathHeuristic('work/2fa/aws')).toBe(true);
    expect(isTotpPathHeuristic('OTP/stripe')).toBe(true);
    expect(isTotpPathHeuristic('websites/github.com')).toBe(false);
    expect(isTotpPathHeuristic('personal/hotpizza')).toBe(false);
  });

  it('records known paths persistently and returns known status', () => {
    recordKnownTotpPath('websites/github.com/me', true);
    const reloaded = loadTotpPathCache();
    expect(getTotpPathStatus('websites/github.com/me', reloaded)).toBe('known');
    expect(getTotpPathStatus('websites/unknown.com', reloaded)).toBe('unknown');
    expect(store[KNOWN_TOTP_PATHS_STORAGE_KEY]).toContain('websites/github.com/me');
  });

  it('overrides previously known and heuristic paths when recorded as absent', () => {
    recordKnownTotpPath('totp/legacy-app', false);
    recordKnownTotpPath('websites/github.com/me', true);
    recordKnownTotpPath('websites/github.com/me', false);

    const reloaded = loadTotpPathCache();
    expect(getTotpPathStatus('totp/legacy-app', reloaded)).toBe('absent');
    expect(getTotpPathStatus('websites/github.com/me', reloaded)).toBe('absent');
  });

  it('handles corrupt or missing localStorage safely', () => {
    expect(loadTotpPathCache().known.size).toBe(0);
    store[KNOWN_TOTP_PATHS_STORAGE_KEY] = '{not-valid-json';
    const snapshot = loadTotpPathCache();
    expect(snapshot.known.size).toBe(0);
    expect(snapshot.absent.size).toBe(0);
  });
});
