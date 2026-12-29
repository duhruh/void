import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { AgePluginGatekeeperBridge } from './agePluginBridge';
import type { GatekeeperPromptRequest, GatekeeperPromptResponse } from './types';

describe('AgePluginGatekeeperBridge', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('dispatches touch prompts non-blockingly and auto-dismisses on AbortSignal', async () => {
    let capturedReq: GatekeeperPromptRequest | undefined;
    let capturedSignal: AbortSignal | undefined;
    const onDismiss = vi.fn();

    const bridge = new AgePluginGatekeeperBridge({
      idGenerator: () => 'touch-1',
      onDismiss,
      requestPrompt: (req, signal) => {
        capturedReq = req;
        capturedSignal = signal;
        return new Promise<GatekeeperPromptResponse>(() => {
          // Simulates waiting indefinitely for UI dismissal / hardware touch
        });
      },
    });

    const controller = new AbortController();
    const handler = bridge.createHandler();
    const result = await handler(
      { kind: 'touch', plugin: 'yubikey', message: 'Touch your YubiKey…' },
      controller.signal
    );

    expect(result).toEqual({ accepted: true });
    expect(bridge.getActiveTouchPromptIds()).toEqual(['touch-1']);

    // Flush microtask so requestPrompt runs
    await Promise.resolve();
    expect(capturedReq).toMatchObject({
      id: 'touch-1',
      mode: 'age-plugin',
      payload: {
        kind: 'touch',
        plugin: 'yubikey',
        message: 'Touch your YubiKey…',
        allowDismiss: true,
      },
    });
    expect(capturedSignal?.aborted).toBe(false);

    // When decrypt finishes/aborts, active touch prompt is auto-dismissed
    controller.abort();
    expect(capturedSignal?.aborted).toBe(true);
    expect(onDismiss).toHaveBeenCalledWith('touch-1');
    expect(bridge.getActiveTouchPromptIds()).toEqual([]);
  });

  it('notifies onTouchCancelled when user cancels an active touch prompt', async () => {
    let resolvePrompt!: (res: GatekeeperPromptResponse) => void;
    const onTouchCancelled = vi.fn();
    const reqOnTouchCancelled = vi.fn();

    const bridge = new AgePluginGatekeeperBridge({
      idGenerator: () => 'touch-cancel',
      onTouchCancelled,
      requestPrompt: () =>
        new Promise<GatekeeperPromptResponse>((resolve) => {
          resolvePrompt = resolve;
        }),
    });

    const result = await bridge.handlePrompt({
      kind: 'touch',
      plugin: 'fido2-hmac',
      message: 'Tap your security key',
      onTouchCancelled: reqOnTouchCancelled,
    });
    expect(result).toEqual({ accepted: true });

    await Promise.resolve();
    resolvePrompt({ id: 'touch-cancel', ok: false, decision: 'cancelled' });
    await Promise.resolve();
    await Promise.resolve();

    expect(onTouchCancelled).toHaveBeenCalledWith('touch-cancel', {
      id: 'touch-cancel',
      ok: false,
      decision: 'cancelled',
    });
    expect(reqOnTouchCancelled).toHaveBeenCalledTimes(1);
  });

  it('forwards afterPinAccepted and skips request.onTouchCancelled on caller abort', async () => {
    let capturedReq: GatekeeperPromptRequest | undefined;
    let resolvePrompt!: (res: GatekeeperPromptResponse) => void;
    const onTouchCancelled = vi.fn();
    const reqOnTouchCancelled = vi.fn();
    const controller = new AbortController();

    const bridge = new AgePluginGatekeeperBridge({
      idGenerator: () => 'touch-after-pin',
      onTouchCancelled,
      requestPrompt: (req) => {
        capturedReq = req;
        return new Promise<GatekeeperPromptResponse>((resolve) => {
          resolvePrompt = resolve;
        });
      },
    });

    await bridge.handlePrompt(
      {
        kind: 'touch',
        plugin: 'yubikey',
        message: 'Touch your YubiKey to confirm decryption…',
        afterPinAccepted: true,
        onTouchCancelled: reqOnTouchCancelled,
      },
      controller.signal
    );

    await Promise.resolve();
    expect(capturedReq).toMatchObject({
      id: 'touch-after-pin',
      mode: 'age-plugin',
      payload: {
        kind: 'touch',
        plugin: 'yubikey',
        afterPinAccepted: true,
      },
    });

    controller.abort();
    resolvePrompt({ id: 'touch-after-pin', ok: false, decision: 'cancelled' });
    await Promise.resolve();
    await Promise.resolve();

    expect(onTouchCancelled).not.toHaveBeenCalled();
    expect(reqOnTouchCancelled).not.toHaveBeenCalled();
  });

  it('handles request-secret approval and scrubs secret from response object', async () => {
    const responseObj: GatekeeperPromptResponse = {
      id: 'sec-1',
      ok: true,
      decision: 'approved',
      secret: '123456',
    };
    const bridge = new AgePluginGatekeeperBridge({
      idGenerator: () => 'sec-1',
      requestPrompt: vi.fn().mockResolvedValue(responseObj),
    });

    const result = await bridge.handlePrompt({
      kind: 'request-secret',
      plugin: 'yubikey',
      message: 'Enter PIN for YubiKey',
      secretLabel: 'YubiKey PIN',
    });

    expect(result).toEqual({ accepted: true, secret: '123456' });
    expect(responseObj.secret).toBeUndefined();
    expect(responseObj.pin).toBeUndefined();
  });

  it('handles confirm approve, reject, and AbortSignal cancellation', async () => {
    const approveBridge = new AgePluginGatekeeperBridge({
      requestPrompt: vi.fn().mockResolvedValue({ ok: true, decision: 'approved' }),
    });
    expect(
      await approveBridge.handlePrompt({ kind: 'confirm', plugin: 'tpm', message: 'Proceed?' })
    ).toEqual({ accepted: true });

    const denyBridge = new AgePluginGatekeeperBridge({
      requestPrompt: vi.fn().mockResolvedValue({ ok: false, decision: 'denied' }),
    });
    expect(
      await denyBridge.handlePrompt({ kind: 'confirm', plugin: 'tpm', message: 'Proceed?' })
    ).toEqual({ accepted: false });

    const onDismiss = vi.fn();
    const abortBridge = new AgePluginGatekeeperBridge({
      idGenerator: () => 'cfm-abort',
      onDismiss,
      requestPrompt: () => new Promise<GatekeeperPromptResponse>(() => {}),
    });
    const controller = new AbortController();
    const promise = abortBridge.handlePrompt(
      { kind: 'confirm', plugin: 'se', message: 'Use Secure Enclave?' },
      controller.signal
    );
    controller.abort();
    expect(await promise).toEqual({ accepted: false });
    expect(onDismiss).toHaveBeenCalledWith('cfm-abort');
  });

  it('times out interactive prompts instead of hanging', async () => {
    const onDismiss = vi.fn();
    const bridge = new AgePluginGatekeeperBridge({
      idGenerator: () => 'sec-timeout',
      defaultTimeoutMs: 200,
      onDismiss,
      requestPrompt: () => new Promise<GatekeeperPromptResponse>(() => {}),
    });

    const promise = bridge.handlePrompt({
      kind: 'request-secret',
      plugin: 'yubikey',
      message: 'PIN?',
    });

    await vi.advanceTimersByTimeAsync(200);
    expect(await promise).toEqual({ accepted: false });
    expect(onDismiss).toHaveBeenCalledWith('sec-timeout');
  });

  it('respects headless safeguard without hanging', async () => {
    const requestPrompt = vi.fn();
    const onLog = vi.fn();
    const bridge = new AgePluginGatekeeperBridge({
      headless: true,
      requestPrompt,
      onLog,
    });

    expect(
      await bridge.handlePrompt({ kind: 'touch', plugin: 'yubikey', message: 'Touch YubiKey' })
    ).toEqual({ accepted: true });
    expect(
      await bridge.handlePrompt({ kind: 'msg', plugin: 'yubikey', message: 'Info notice' })
    ).toEqual({ accepted: true });
    expect(
      await bridge.handlePrompt({ kind: 'confirm', plugin: 'yubikey', message: 'Confirm?' })
    ).toEqual({ accepted: false });
    await expect(
      bridge.handlePrompt({ kind: 'request-secret', plugin: 'yubikey', message: 'PIN?' })
    ).rejects.toThrow(/headless/i);
    expect(requestPrompt).not.toHaveBeenCalled();
    expect(onLog).toHaveBeenCalledTimes(2);
  });

  it('returns { accepted: false } immediately when caller signal is already aborted', async () => {
    const requestPrompt = vi.fn();
    const bridge = new AgePluginGatekeeperBridge({ requestPrompt });
    const controller = new AbortController();
    controller.abort();

    expect(
      await bridge.handlePrompt({ kind: 'request-secret', plugin: 'yubikey', message: 'PIN?' }, controller.signal)
    ).toEqual({ accepted: false });
    expect(requestPrompt).not.toHaveBeenCalled();
  });

  it('handles dismissAllTouchPrompts cleanly', async () => {
    const onDismiss = vi.fn();
    let seq = 0;
    const bridge = new AgePluginGatekeeperBridge({
      idGenerator: () => `t-${++seq}`,
      onDismiss,
      requestPrompt: () => new Promise<GatekeeperPromptResponse>(() => {}),
    });

    await bridge.handlePrompt({ kind: 'touch', plugin: 'yubikey', message: 'Touch 1' });
    await bridge.handlePrompt({ kind: 'touch', plugin: 'fido2-hmac', message: 'Touch 2' });
    expect(bridge.getActiveTouchPromptIds()).toEqual(['t-1', 't-2']);

    expect(bridge.dismissAllTouchPrompts()).toBe(2);
    expect(bridge.getActiveTouchPromptIds()).toEqual([]);
    expect(onDismiss).toHaveBeenCalledWith('t-1');
    expect(onDismiss).toHaveBeenCalledWith('t-2');
  });
});
