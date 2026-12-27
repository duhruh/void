export interface PinKeystrokeStats {
  keyCount: number;
  durationMs: number;
  hadPaste: boolean;
}

const MODHEX_OTP_PATTERN = /^[cbdefghijklnrtuv]{32,48}$/i;
const STANDARD_YUBICO_OTP_PREFIX = /^cc/i;
const RAPID_HID_BURST_MIN_KEYS = 32;
const RAPID_HID_BURST_MAX_DURATION_MS = 1500;

/**
 * Detects accidental Yubico OTP (Slot 1 HID keyboard) output entered into a
 * smartcard PIN input when the user touches their YubiKey too early.
 */
export function isLikelyYubicoOtpInput(value: string, stats?: PinKeystrokeStats): boolean {
  if (!value || !MODHEX_OTP_PATTERN.test(value)) {
    return false;
  }

  if (value.length === 44 && STANDARD_YUBICO_OTP_PREFIX.test(value)) {
    return true;
  }

  if (
    stats &&
    !stats.hadPaste &&
    stats.keyCount >= RAPID_HID_BURST_MIN_KEYS &&
    stats.durationMs <= RAPID_HID_BURST_MAX_DURATION_MS
  ) {
    return true;
  }

  return false;
}
