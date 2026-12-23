import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  BIOMETRIC_FALLBACK_MARKER,
  BiometricGatekeeperBridge,
  createElectronBiometricProvider,
} from './biometricBridge';
import type { GatekeeperPromptRequest, GatekeeperPromptResponse } from './types';

describe('BiometricGatekeeperBridge', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('detects platform mechanisms across macOS, Windows, and WebAuthn PRF', async () => {
    const macBridge = new BiometricGatekeeperBridge({
      requestPrompt: vi.fn(),
      osProvider: { platform: 'darwin', canPromptTouchID: () => true },
    });
    expect(await macBridge.detectMechanism()).toBe('touch-id');
    expect(await macBridge.isAvailable()).toEqual({ available: true, mechanism: 'touch-id' });

    const winBridge = new BiometricGatekeeperBridge({
      requestPrompt: vi.fn(),
      osProvider: { platform: 'win32', canPromptWindowsHello: async () => true },
    });
    expect(await winBridge.detectMechanism()).toBe('windows-hello');
    expect(await winBridge.isAvailable()).toEqual({ available: true, mechanism: 'windows-hello' });

    const webauthnBridge = new BiometricGatekeeperBridge({
      requestPrompt: vi.fn(),
      osProvider: { platform: 'linux', canPromptWebAuthnPrf: () => true },
    });
    expect(await webauthnBridge.detectMechanism()).toBe('webauthn-prf');
    expect(await webauthnBridge.isAvailable()).toEqual({ available: true, mechanism: 'webauthn-prf' });

    const genericBridge = new BiometricGatekeeperBridge({
      requestPrompt: vi.fn(),
      osProvider: { platform: 'linux' },
    });
    expect(await genericBridge.detectMechanism()).toBe('platform');
    expect(await genericBridge.isAvailable()).toEqual({ available: false, mechanism: 'platform' });
  });

  it('succeeds end-to-end with Touch ID via Electron systemPreferences helper', async () => {
    const promptTouchID = vi.fn().mockResolvedValue(undefined);
    let capturedReq: GatekeeperPromptRequest | undefined;

    const bridge = new BiometricGatekeeperBridge({
      idGenerator: () => 'bio-1',
      osProvider: {
        ...createElectronBiometricProvider({
          canPromptTouchID: () => true,
          promptTouchID,
        }),
        platform: 'darwin',
      },
      requestPrompt: async (req) => {
        capturedReq = req;
        return { id: req.id, ok: true, decision: 'approved' };
      },
    });

    const result = await bridge.verify({
      reason: 'Unlock personal vault',
      vaultAlias: 'personal',
      fallbackAvailable: true,
    });

    expect(result).toEqual({ ok: true, decision: 'approved', mechanism: 'touch-id' });
    expect(capturedReq).toMatchObject({
      id: 'bio-1',
      mode: 'biometric',
      payload: {
        reason: 'Unlock personal vault',
        vaultAlias: 'personal',
        mechanism: 'touch-id',
        fallbackAvailable: true,
      },
    });
    expect(promptTouchID).toHaveBeenCalledWith('Unlock personal vault');
  });

  it('handles Windows Hello success and cancellation', async () => {
    const promptWindowsHello = vi.fn().mockResolvedValueOnce(true).mockResolvedValueOnce(false);
    const bridge = new BiometricGatekeeperBridge({
      osProvider: {
        platform: 'win32',
        canPromptWindowsHello: () => true,
        promptWindowsHello,
      },
      requestPrompt: async (req) => ({ id: req.id, ok: true, decision: 'approved' }),
    });

    expect(await bridge.verify({ reason: 'Unlock work vault' })).toEqual({
      ok: true,
      decision: 'approved',
      mechanism: 'windows-hello',
    });

    expect(await bridge.verify({ reason: 'Unlock work vault' })).toMatchObject({
      ok: false,
      decision: 'cancelled',
      mechanism: 'windows-hello',
    });
  });

  it('returns usedFallback when user selects passphrase fallback in UI', async () => {
    const promptTouchID = vi.fn();
    const bridge = new BiometricGatekeeperBridge({
      osProvider: { platform: 'darwin', canPromptTouchID: () => true, promptTouchID },
      requestPrompt: async (req) => ({
        id: req.id,
        ok: false,
        decision: 'denied',
        errorMessage: BIOMETRIC_FALLBACK_MARKER,
      }),
    });

    const result = await bridge.verify({ reason: 'Unlock vault', fallbackAvailable: true });
    expect(result).toMatchObject({
      ok: false,
      decision: 'denied',
      mechanism: 'touch-id',
      usedFallback: true,
    });
    expect(promptTouchID).not.toHaveBeenCalled();
  });

  it('falls back cleanly when OS biometric verifier is unavailable', async () => {
    const bridge = new BiometricGatekeeperBridge({
      osProvider: { platform: 'win32', canPromptWindowsHello: () => false },
      requestPrompt: async (req) => ({ id: req.id, ok: true, decision: 'approved' }),
    });

    const withFallback = await bridge.verify({
      reason: 'Unlock convenience vault',
      fallbackAvailable: true,
    });
    expect(withFallback).toMatchObject({
      ok: false,
      decision: 'denied',
      mechanism: 'windows-hello',
      usedFallback: true,
    });

    const withoutFallback = await bridge.verify({
      reason: 'Unlock convenience vault',
      fallbackAvailable: false,
    });
    expect(withoutFallback).toMatchObject({
      ok: false,
      decision: 'error',
      mechanism: 'windows-hello',
    });
    expect(withoutFallback.usedFallback).toBeUndefined();
  });

  it('handles timeout and AbortSignal deterministically', async () => {
    const onDismiss = vi.fn();
    const bridge = new BiometricGatekeeperBridge({
      idGenerator: () => 'bio-timeout',
      onDismiss,
      defaultTimeoutMs: 150,
      osProvider: { platform: 'win32', canPromptWindowsHello: () => true, promptWindowsHello: () => new Promise(() => {}) },
      requestPrompt: () => new Promise<GatekeeperPromptResponse>(() => {}),
    });

    const timeoutPromise = bridge.verify({ reason: 'Unlock' });
    await vi.advanceTimersByTimeAsync(150);
    expect(await timeoutPromise).toMatchObject({ ok: false, decision: 'timeout' });
    expect(onDismiss).toHaveBeenCalledWith('bio-timeout');

    const controller = new AbortController();
    const abortPromise = bridge.verify({ reason: 'Unlock', timeoutMs: 5000 }, controller.signal);
    controller.abort();
    expect(await abortPromise).toMatchObject({ ok: false, decision: 'cancelled' });
  });

  it('maps OS biometric cancel errors to decision=cancelled', async () => {
    const bridge = new BiometricGatekeeperBridge({
      osProvider: {
        platform: 'darwin',
        canPromptTouchID: () => true,
        promptTouchID: async () => {
          throw new Error('User cancelled Touch ID');
        },
      },
      requestPrompt: async (req) => ({ id: req.id, ok: true, decision: 'approved' }),
    });

    const result = await bridge.verify({ reason: 'Unlock' });
    expect(result).toMatchObject({
      ok: false,
      decision: 'cancelled',
      mechanism: 'touch-id',
    });
  });
});
