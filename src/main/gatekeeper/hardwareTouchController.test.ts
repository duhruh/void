import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  HardwareTouchHintController,
  isHardwareTouchPolicyActive,
  PIN_SESSION_TRUST_WINDOW_MS,
  POST_PIN_KNOWN_ACTIVE_DELAY_MS,
  POST_PIN_UNKNOWN_DELAY_MS,
  PRE_PIN_COLD_DELAY_MS,
  PRE_PIN_UNKNOWN_DELAY_MS,
  PRE_PIN_WARM_DELAY_MS,
} from './hardwareTouchController';

describe('HardwareTouchHintController', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('identifies active hardware touch policies accurately', () => {
    expect(isHardwareTouchPolicyActive('on')).toBe(true);
    expect(isHardwareTouchPolicyActive('fixed')).toBe(true);
    expect(isHardwareTouchPolicyActive('cached')).toBe(true);
    expect(isHardwareTouchPolicyActive('cached-fixed')).toBe(true);
    expect(isHardwareTouchPolicyActive('off')).toBe(false);
    expect(isHardwareTouchPolicyActive('unknown')).toBe(false);
  });

  it('never shows touch hint before PIN input on cold decrypt when getpin arrives at 900ms', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('work/prod-token');
    vi.advanceTimersByTime(900);
    expect(onShowHint).not.toHaveBeenCalled();

    const release = ctrl.onIncomingPrompt('getpin');
    vi.advanceTimersByTime(PRE_PIN_COLD_DELAY_MS + 1000);
    expect(onShowHint).not.toHaveBeenCalled();

    release();
    ctrl.endDecrypt(false);
  });

  it('keeps touch hint suppressed for entire duration of async caller attribution', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('work/db');
    const release = ctrl.onIncomingPrompt('getpin');
    vi.advanceTimersByTime(1500);
    expect(onShowHint).not.toHaveBeenCalled();
    expect(ctrl.canShowHint()).toBe(false);

    ctrl.onInteractivePromptStart();
    release();
    vi.advanceTimersByTime(5000);
    expect(onShowHint).not.toHaveBeenCalled();
  });

  it('delays post-PIN touch hint until settle window passes and reports afterPinAccepted=true', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('work/ssh');
    const release = ctrl.onIncomingPrompt('getpin');
    ctrl.onInteractivePromptStart();
    release();
    ctrl.onInteractivePromptEnd({ mode: 'legacy-pin', legacyAction: 'getpin', ok: true });

    vi.advanceTimersByTime(0);
    expect(onShowHint).not.toHaveBeenCalled();
    vi.advanceTimersByTime(100);
    expect(onShowHint).not.toHaveBeenCalled();

    vi.advanceTimersByTime(POST_PIN_KNOWN_ACTIVE_DELAY_MS - 100);
    expect(onShowHint).toHaveBeenCalledTimes(1);
    expect(onShowHint).toHaveBeenCalledWith('work/ssh', true);
    expect(ctrl.isHintVisible()).toBe(true);

    const res = ctrl.endDecrypt(true);
    expect(res).toEqual({ hardwareTouchVerified: true, touchPolicy: 'on' });
    expect(onHideHint).toHaveBeenCalledTimes(1);
    expect(ctrl.isHintVisible()).toBe(false);
  });

  it('uses POST_PIN_UNKNOWN_DELAY_MS when touch policy is unknown', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const onRefreshUnknownPolicy = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'unknown',
      onShowHint,
      onHideHint,
      onRefreshUnknownPolicy,
    });

    ctrl.beginDecrypt('personal/email');
    expect(onRefreshUnknownPolicy).toHaveBeenCalledWith(false);
    ctrl.onInteractivePromptStart();
    ctrl.onInteractivePromptEnd({ mode: 'legacy-pin', legacyAction: 'getpin', ok: true });

    vi.advanceTimersByTime(POST_PIN_UNKNOWN_DELAY_MS - 1);
    expect(onShowHint).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(onShowHint).toHaveBeenCalledWith('personal/email', true);

    const res = ctrl.endDecrypt(true);
    expect(res).toEqual({ hardwareTouchVerified: false });
    expect(onRefreshUnknownPolicy).toHaveBeenCalledWith(true);
  });

  it('cancels post-PIN touch hint on wrong-PIN retry getpin arrival', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('work/api');
    ctrl.onInteractivePromptStart();
    ctrl.onInteractivePromptEnd({ mode: 'legacy-pin', legacyAction: 'getpin', ok: true });

    vi.advanceTimersByTime(200);
    const releaseRetry = ctrl.onIncomingPrompt('getpin');
    vi.advanceTimersByTime(2000);
    expect(onShowHint).not.toHaveBeenCalled();
    releaseRetry();
  });

  it('does not flash post-PIN touch hint when cached-touch decrypt completes quickly', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'cached',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('work/fast');
    ctrl.onInteractivePromptStart();
    ctrl.onInteractivePromptEnd({ mode: 'legacy-pin', legacyAction: 'getpin', ok: true });

    vi.advanceTimersByTime(200);
    ctrl.endDecrypt(true);
    vi.advanceTimersByTime(2000);
    expect(onShowHint).not.toHaveBeenCalled();
    expect(onHideHint).not.toHaveBeenCalled();
  });

  it('uses warm pre-PIN delay after recent successful decrypt within trust window', () => {
    let clock = 1_000_000;
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
      now: () => clock,
    });

    ctrl.beginDecrypt('first');
    ctrl.endDecrypt(true);

    clock += 10_000;
    ctrl.beginDecrypt('second');
    vi.advanceTimersByTime(250);
    expect(onShowHint).not.toHaveBeenCalled();
    vi.advanceTimersByTime(PRE_PIN_WARM_DELAY_MS - 250);
    expect(onShowHint).toHaveBeenCalledTimes(1);
    expect(onShowHint).toHaveBeenCalledWith('second', false);
    ctrl.endDecrypt(true);

    // After trust window expires, revert to cold delay
    clock += PIN_SESSION_TRUST_WINDOW_MS + 1;
    onShowHint.mockClear();
    ctrl.beginDecrypt('third');
    vi.advanceTimersByTime(PRE_PIN_WARM_DELAY_MS);
    expect(onShowHint).not.toHaveBeenCalled();
    vi.advanceTimersByTime(PRE_PIN_COLD_DELAY_MS - PRE_PIN_WARM_DELAY_MS);
    expect(onShowHint).toHaveBeenCalledTimes(1);
    expect(onShowHint).toHaveBeenCalledWith('third', false);
    ctrl.endDecrypt(true);
  });

  it('cancels warm pre-PIN timer cleanly when PIN cache expires and getpin arrives at 400ms', () => {
    let clock = 1_000_000;
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
      now: () => clock,
    });

    ctrl.beginDecrypt('warm-1');
    ctrl.endDecrypt(true);

    clock += 5_000;
    ctrl.beginDecrypt('warm-replugged');
    vi.advanceTimersByTime(400);
    const release = ctrl.onIncomingPrompt('getpin');
    vi.advanceTimersByTime(3000);
    expect(onShowHint).not.toHaveBeenCalled();
    release();
    ctrl.endDecrypt(false);
  });

  it('resets warm state after a failed or cancelled decrypt', () => {
    let clock = 1_000_000;
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
      now: () => clock,
    });

    ctrl.beginDecrypt('ok-1');
    ctrl.endDecrypt(true);

    clock += 1_000;
    ctrl.beginDecrypt('fail-1');
    ctrl.endDecrypt(false);

    clock += 1_000;
    ctrl.beginDecrypt('cold-again');
    vi.advanceTimersByTime(PRE_PIN_WARM_DELAY_MS);
    expect(onShowHint).not.toHaveBeenCalled();
    vi.advanceTimersByTime(PRE_PIN_COLD_DELAY_MS - PRE_PIN_WARM_DELAY_MS);
    expect(onShowHint).toHaveBeenCalledWith('cold-again', false);
  });

  it('never shows touch hint when policy is off', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'off',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('secret');
    vi.advanceTimersByTime(PRE_PIN_UNKNOWN_DELAY_MS + 1000);
    expect(onShowHint).not.toHaveBeenCalled();

    ctrl.onInteractivePromptStart();
    ctrl.onInteractivePromptEnd({ mode: 'legacy-pin', legacyAction: 'getpin', ok: true });
    vi.advanceTimersByTime(2000);
    expect(onShowHint).not.toHaveBeenCalled();
  });

  it('does not trigger post-PIN touch hint for confirm or message actions', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('secret');
    ctrl.onInteractivePromptStart();
    ctrl.onInteractivePromptEnd({ mode: 'legacy-pin', legacyAction: 'confirm', ok: true });
    vi.advanceTimersByTime(2000);
    expect(onShowHint).not.toHaveBeenCalled();

    ctrl.onInteractivePromptStart();
    ctrl.onInteractivePromptEnd({ mode: 'legacy-pin', legacyAction: 'message', ok: true });
    vi.advanceTimersByTime(2000);
    expect(onShowHint).not.toHaveBeenCalled();
  });

  it('immediately hides a visible touch hint when a late onIncomingPrompt arrives', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('slow-cold');
    vi.advanceTimersByTime(PRE_PIN_COLD_DELAY_MS);
    expect(onShowHint).toHaveBeenCalledTimes(1);
    expect(ctrl.isHintVisible()).toBe(true);

    const release = ctrl.onIncomingPrompt('getpin');
    expect(onHideHint).toHaveBeenCalledTimes(1);
    expect(ctrl.isHintVisible()).toBe(false);
    release();
    // Second call to release is idempotent
    release();
  });

  it('dismisses visible hint immediately if policy changes to off', () => {
    const onShowHint = vi.fn();
    const onHideHint = vi.fn();
    const ctrl = new HardwareTouchHintController({
      initialPolicy: 'on',
      onShowHint,
      onHideHint,
    });

    ctrl.beginDecrypt('secret');
    vi.advanceTimersByTime(PRE_PIN_COLD_DELAY_MS);
    expect(ctrl.isHintVisible()).toBe(true);

    ctrl.setPolicy('off');
    expect(onHideHint).toHaveBeenCalledTimes(1);
    expect(ctrl.isHintVisible()).toBe(false);
  });
});
