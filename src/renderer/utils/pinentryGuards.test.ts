import { describe, expect, it } from 'vitest';
import { isLikelyYubicoOtpInput } from './pinentryGuards';

describe('isLikelyYubicoOtpInput', () => {
  const FACTORY_OTP = 'ccccccbcdefghijklnrtuvcbdefghijklnrtuvcbdefg'; // 44 ModHex chars starting with cc
  const CUSTOM_OTP = 'vvbbbbbcdefghijklnrtuvcbdefghijklnrtuvcbdefg'; // 44 ModHex chars starting with vv

  it('flags standard 44-char cc-prefixed Yubico OTP even without keystroke timing', () => {
    expect(isLikelyYubicoOtpInput(FACTORY_OTP)).toBe(true);
    expect(isLikelyYubicoOtpInput(FACTORY_OTP.toUpperCase())).toBe(true);
    expect(isLikelyYubicoOtpInput(FACTORY_OTP, { keyCount: 44, durationMs: 4000, hadPaste: true })).toBe(true);
  });

  it('flags rapid non-pasted ModHex HID bursts', () => {
    expect(isLikelyYubicoOtpInput(CUSTOM_OTP, { keyCount: 44, durationMs: 650, hadPaste: false })).toBe(true);
    expect(
      isLikelyYubicoOtpInput('cbdefghijklnrtuvcbdefghijklnrtuv', {
        keyCount: 32,
        durationMs: 1500,
        hadPaste: false,
      })
    ).toBe(true);
  });

  it('allows pasted or slowly typed non-cc ModHex passphrases', () => {
    expect(isLikelyYubicoOtpInput(CUSTOM_OTP, { keyCount: 0, durationMs: 0, hadPaste: true })).toBe(false);
    expect(isLikelyYubicoOtpInput(CUSTOM_OTP, { keyCount: 44, durationMs: 5000, hadPaste: false })).toBe(false);
  });

  it('allows normal PINs and passphrases', () => {
    expect(isLikelyYubicoOtpInput('123456')).toBe(false);
    expect(isLikelyYubicoOtpInput('123456', { keyCount: 6, durationMs: 200, hadPaste: false })).toBe(false);
    expect(isLikelyYubicoOtpInput('my-super-secret-passphrase-with-44-chars-ok!')).toBe(false);
    expect(isLikelyYubicoOtpInput('')).toBe(false);
  });
});
