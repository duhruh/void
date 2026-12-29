import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  IconButton,
  InputAdornment,
  LinearProgress,
  Paper,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import VisibilityIcon from '@mui/icons-material/VisibilityOutlined';
import VisibilityOffIcon from '@mui/icons-material/VisibilityOffOutlined';
import ErrorOutlineIcon from '@mui/icons-material/ErrorOutline';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import FingerprintIcon from '@mui/icons-material/FingerprintOutlined';
import TouchAppIcon from '@mui/icons-material/TouchAppOutlined';
import VerifiedUserIcon from '@mui/icons-material/VerifiedUserOutlined';
import GppMaybeIcon from '@mui/icons-material/GppMaybeOutlined';
import SecurityIcon from '@mui/icons-material/SecurityOutlined';
import ScheduleIcon from '@mui/icons-material/ScheduleOutlined';
import DnsIcon from '@mui/icons-material/DnsOutlined';
import { useTheme } from '@mui/material/styles';
import type { AppConfig } from '../../main/config';
import type { BrokerIntentSummary } from '../../main/core/ai/types';
import type { PinentryRequest } from '../../main/pinentryServer';
import type {
  AgentConsentPromptPayload,
  BiometricPromptPayload,
  CallerAttribution,
  GatekeeperPromptRequest,
  GatekeeperPromptResponse,
} from '../../main/gatekeeper/types';
import SeasonalOverlay from '../seasonal/SeasonalOverlay';
import { VoidSingularity } from './motion';
import { resolveAmbientState } from '../utils/ambientState';
import { isLikelyYubicoOtpInput } from '../utils/pinentryGuards';

const BIOMETRIC_FALLBACK_MARKER = 'BIOMETRIC_FALLBACK';

export interface GatekeeperPopupProps {
  config: AppConfig;
  /** Force legacy window.pinentry adapter mode (used by the PinentryPopup compatibility wrapper). */
  preferLegacyApi?: boolean;
  /** Safety delay before agent-consent approval actions arm (ms). */
  agentConsentArmDelayMs?: number;
}

export const AGENT_CONSENT_ARM_DELAY_MS = 500;

const ERR_CANCELLED = 83886179;
const ERR_NOT_CONFIRMED = 83886357;

function stripMnemonic(label: string): string {
  return label.replace(/__+/g, '\0').replace(/_/g, '').replace(/\0/g, '_').trim();
}

function parseDescriptionLines(desc: string): Array<{ text: string; isMono: boolean }> {
  if (!desc) return [];
  return desc
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .map((line) => {
      const looksLikeKeyInfo =
        /^".*"$/.test(line) ||
        /^ID\s+[0-9A-F]{8,}/i.test(line) ||
        /^[0-9A-F]{8,}/i.test(line) ||
        (line.includes('<') && line.includes('>'));
      return { text: line, isMono: looksLikeKeyInfo };
    });
}

function estimateQuality(pin: string): number {
  if (!pin) return 0;
  let score = Math.min(pin.length * 4, 48);
  if (/[a-z]/.test(pin)) score += 10;
  if (/[A-Z]/.test(pin)) score += 12;
  if (/[0-9]/.test(pin)) score += 12;
  if (/[^a-zA-Z0-9]/.test(pin)) score += 18;
  return Math.min(score, 100);
}

function basename(filePath?: string): string {
  if (!filePath) return '';
  const parts = filePath.split(/[\\/]/);
  return parts[parts.length - 1] || filePath;
}

function formatTtl(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return 'Once';
  const rounded = Math.round(seconds);
  if (rounded < 60) return `${rounded}s`;
  const hours = Math.floor(rounded / 3600);
  const mins = Math.floor((rounded % 3600) / 60);
  const secs = rounded % 60;
  const parts: string[] = [];
  if (hours > 0) parts.push(`${hours}h`);
  if (mins > 0) parts.push(`${mins}m`);
  if (secs > 0 && hours === 0) parts.push(`${secs}s`);
  return parts.join(' ');
}

function formatPluginName(plugin?: string): string {
  if (!plugin) return 'age-plugin';
  const lower = plugin.toLowerCase();
  if (lower.startsWith('age-plugin-')) return plugin;
  if (lower === 'yubikey' || lower === 'fido2-hmac' || lower === 'tpm' || lower === 'se') {
    return `age-plugin-${lower}`;
  }
  return plugin;
}

function formatBiometricMechanism(mechanism: BiometricPromptPayload['mechanism']): string {
  switch (mechanism) {
    case 'windows-hello':
      return 'Windows Hello';
    case 'touch-id':
      return 'Touch ID';
    case 'webauthn-prf':
      return 'WebAuthn PRF';
    default:
      return 'Platform Biometrics';
  }
}

function formatInjectMode(mode: AgentConsentPromptPayload['injectMode']): {
  label: string;
  description: string;
  isBreakGlass: boolean;
} {
  switch (mode) {
    case 'http_header':
      return {
        label: 'HTTP Header Injection',
        description: 'Broker injects credential directly into approved outbound HTTP headers.',
        isBreakGlass: false,
      };
    case 'env_subprocess':
      return {
        label: 'Ephemeral Subprocess',
        description: 'Broker injects credential only into a single child process environment.',
        isBreakGlass: false,
      };
    case 'raw_lease':
      return {
        label: 'Break-Glass Raw Lease',
        description: 'Exposes the raw secret value to the caller process for the lease duration.',
        isBreakGlass: true,
      };
  }
}

function wrapLegacyPinentryRequest(legacy: PinentryRequest): GatekeeperPromptRequest {
  return {
    id: 'legacy-pinentry',
    mode: 'legacy-pin',
    payload: legacy,
  };
}

function buildCallerTooltip(caller: CallerAttribution): string {
  const lines: string[] = [];
  if (caller.executablePath) {
    lines.push(`Executable: ${caller.executablePath}`);
  }
  lines.push(`PID: ${caller.pid} (${caller.transport})`);
  lines.push(`Verification: ${caller.verified ? 'OS-verified caller' : 'Unverified caller identity'}`);
  if (caller.commandLine) {
    lines.push(`Command: ${caller.commandLine.slice(0, 160)}`);
  }
  if (caller.parentChain && caller.parentChain.length > 0) {
    const chainText = caller.parentChain
      .map((p) => `${p.processName || basename(p.executablePath) || 'proc'} (${p.pid})`)
      .join(' → ');
    lines.push(`Parent chain: ${chainText}`);
  }
  return lines.join('\n');
}

function formatSignalLabel(signal: string): string {
  switch (signal) {
    case 'read_only':
      return 'Read only';
    case 'mutating_method':
      return 'Mutating request';
    case 'destructive_intent':
      return 'Destructive intent';
    case 'host_mismatch':
      return 'Host mismatch';
    case 'wildcard_host_scope':
      return 'Wildcard host';
    case 'large_encoded_body':
      return 'Large encoded body';
    case 'unverified_caller':
      return 'Unverified caller';
    case 'raw_break_glass':
      return 'Raw break-glass';
    case 'touch_required':
      return 'Touch required';
    case 'sensitive_payload_marker':
      return 'Sensitive marker';
    case 'prompt_injection_detected':
      return 'Prompt injection';
    case 'obfuscated_exfiltration':
      return 'Obfuscated exfiltration';
    default:
      return signal.replace(/[_-]+/g, ' ').trim();
  }
}

interface IntentSummaryPanelProps {
  intentSummary: BrokerIntentSummary;
}

function IntentSummaryPanel({ intentSummary }: IntentSummaryPanelProps) {
  const { summary, riskLevel, signals, suggestedPolicyPatch } = intentSummary;
  const isHigh = riskLevel === 'high';
  const isMedium = riskLevel === 'medium';

  const badgeLabel = isHigh ? 'High risk' : isMedium ? 'Medium risk' : 'Low risk';
  const badgeColor = isHigh ? '#FB7185' : isMedium ? '#F59E0B' : 'var(--color-primary)';
  const badgeBg = isHigh
    ? 'rgba(251, 113, 133, 0.2)'
    : isMedium
      ? 'rgba(245, 158, 11, 0.18)'
      : 'rgba(181, 153, 255, 0.16)';
  const panelBg = isHigh
    ? 'rgba(245, 158, 11, 0.12)'
    : isMedium
      ? 'rgba(245, 158, 11, 0.08)'
      : 'var(--color-surface-variant)';
  const panelBorder = isHigh
    ? 'rgba(251, 113, 133, 0.48)'
    : isMedium
      ? 'rgba(245, 158, 11, 0.32)'
      : 'var(--glass-border)';

  return (
    <Box
      data-testid="intent-summary-panel"
      data-risk-level={riskLevel}
      sx={{
        display: 'flex',
        flexDirection: 'column',
        gap: 0.65,
        p: 1.1,
        borderRadius: '12px',
        backgroundColor: panelBg,
        border: `1px solid ${panelBorder}`,
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 0.75 }}>
        <Typography
          variant="caption"
          sx={{
            fontSize: '0.68rem',
            fontWeight: 600,
            textTransform: 'uppercase',
            letterSpacing: '0.07em',
            color: 'var(--color-outline)',
          }}
        >
          Advisory Intent Summary
        </Typography>
        <Chip
          size="small"
          data-testid="intent-risk-badge"
          data-risk-level={riskLevel}
          icon={
            isHigh || isMedium ? (
              <WarningAmberIcon sx={{ fontSize: 13, color: `${badgeColor} !important` }} />
            ) : (
              <InfoOutlinedIcon sx={{ fontSize: 13, color: `${badgeColor} !important` }} />
            )
          }
          label={badgeLabel}
          sx={{
            height: 20,
            fontSize: '0.68rem',
            fontWeight: 700,
            backgroundColor: badgeBg,
            color: badgeColor,
            border: `1px solid ${panelBorder}`,
          }}
        />
      </Box>

      <Tooltip title={summary} arrow placement="top">
        <Typography
          variant="body2"
          data-testid="intent-summary-text"
          sx={{
            fontSize: '0.8rem',
            lineHeight: 1.35,
            color: 'var(--color-on-surface)',
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            userSelect: 'text',
          }}
        >
          {summary}
        </Typography>
      </Tooltip>

      {signals.length > 0 && (
        <Box
          data-testid="intent-signal-chips"
          sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}
        >
          {signals.map((signal) => (
            <Chip
              key={signal}
              size="small"
              data-testid={`intent-signal-${signal}`}
              label={formatSignalLabel(signal)}
              sx={{
                height: 20,
                fontSize: '0.67rem',
                fontFamily: 'var(--font-mono)',
                fontWeight: isHigh ? 600 : 500,
                backgroundColor: isHigh
                  ? 'rgba(251, 113, 133, 0.16)'
                  : 'rgba(147, 143, 153, 0.16)',
                color: isHigh ? '#FDA4AF' : 'var(--color-on-surface-variant)',
                border: isHigh ? '1px solid rgba(251, 113, 133, 0.3)' : 'none',
              }}
            />
          ))}
        </Box>
      )}

      {suggestedPolicyPatch && Object.keys(suggestedPolicyPatch).length > 0 && (
        <Typography
          variant="caption"
          data-testid="intent-advisory-note"
          sx={{
            fontSize: '0.68rem',
            color: isHigh ? '#FCD34D' : 'var(--color-outline)',
          }}
        >
          {suggestedPolicyPatch.action === 'deny'
            ? 'Advisory only: denial and stricter policy recommended — human decision required.'
            : 'Advisory only: stricter policy suggested — human decision required.'}
        </Typography>
      )}
    </Box>
  );
}

interface CallerBadgeProps {
  caller: CallerAttribution;
  expanded?: boolean;
}

function CallerBadge({ caller, expanded = false }: CallerBadgeProps) {
  const processLabel = caller.processName || basename(caller.executablePath) || 'Unknown process';
  const tooltipText = buildCallerTooltip(caller);
  const accentColor = caller.verified ? 'var(--color-success)' : '#f59e0b';
  const bgColor = caller.verified ? 'rgba(34, 197, 94, 0.12)' : 'rgba(245, 158, 11, 0.14)';
  const borderColor = caller.verified ? 'rgba(34, 197, 94, 0.32)' : 'rgba(245, 158, 11, 0.42)';

  if (!expanded) {
    return (
      <Tooltip title={<span style={{ whiteSpace: 'pre-line' }}>{tooltipText}</span>} arrow placement="top">
        <Box
          data-testid="gatekeeper-caller-badge"
          data-verified={caller.verified ? 'true' : 'false'}
          sx={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 0.75,
            px: 1.1,
            py: 0.45,
            borderRadius: '999px',
            backgroundColor: bgColor,
            border: `1px solid ${borderColor}`,
            alignSelf: 'flex-start',
            maxWidth: '100%',
          }}
        >
          {caller.verified ? (
            <VerifiedUserIcon sx={{ fontSize: 15, color: accentColor, flexShrink: 0 }} />
          ) : (
            <GppMaybeIcon sx={{ fontSize: 15, color: accentColor, flexShrink: 0 }} />
          )}
          <Typography
            variant="caption"
            sx={{
              fontFamily: 'var(--font-mono)',
              fontSize: '0.72rem',
              color: 'var(--color-on-surface)',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
          >
            {processLabel} · PID {caller.pid}
          </Typography>
          {!caller.verified && (
            <Typography
              variant="caption"
              sx={{
                fontSize: '0.68rem',
                fontWeight: 700,
                color: '#f59e0b',
                textTransform: 'uppercase',
                letterSpacing: '0.04em',
              }}
            >
              Unverified
            </Typography>
          )}
        </Box>
      </Tooltip>
    );
  }

  return (
    <Box
      data-testid="gatekeeper-caller-badge"
      data-verified={caller.verified ? 'true' : 'false'}
      sx={{
        display: 'flex',
        flexDirection: 'column',
        gap: 0.5,
        p: 1.25,
        borderRadius: '12px',
        backgroundColor: bgColor,
        border: `1px solid ${borderColor}`,
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, minWidth: 0 }}>
          {caller.verified ? (
            <VerifiedUserIcon sx={{ fontSize: 17, color: accentColor, flexShrink: 0 }} />
          ) : (
            <GppMaybeIcon sx={{ fontSize: 17, color: accentColor, flexShrink: 0 }} />
          )}
          <Typography
            variant="body2"
            sx={{
              fontWeight: 600,
              fontSize: '0.84rem',
              color: 'var(--color-on-surface)',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
          >
            {processLabel}
          </Typography>
        </Box>
        <Chip
          size="small"
          label={caller.verified ? `Verified · PID ${caller.pid}` : `Unverified · PID ${caller.pid}`}
          sx={{
            height: 20,
            fontSize: '0.68rem',
            fontFamily: 'var(--font-mono)',
            fontWeight: 600,
            backgroundColor: caller.verified ? 'rgba(34, 197, 94, 0.2)' : 'rgba(245, 158, 11, 0.24)',
            color: caller.verified ? 'var(--color-success)' : '#f59e0b',
          }}
        />
      </Box>

      {caller.executablePath && (
        <Typography
          variant="caption"
          title={caller.executablePath}
          sx={{
            fontFamily: 'var(--font-mono)',
            fontSize: '0.7rem',
            color: 'var(--color-on-surface-variant)',
            wordBreak: 'break-all',
            userSelect: 'text',
          }}
        >
          {caller.executablePath}
        </Typography>
      )}

      {caller.parentChain && caller.parentChain.length > 0 && (
        <Typography
          variant="caption"
          sx={{
            fontFamily: 'var(--font-mono)',
            fontSize: '0.68rem',
            color: 'var(--color-outline)',
            wordBreak: 'break-word',
          }}
        >
          Parent:{' '}
          {caller.parentChain
            .map((p) => `${p.processName || basename(p.executablePath) || 'proc'} (${p.pid})`)
            .join(' → ')}
        </Typography>
      )}
    </Box>
  );
}

export default function GatekeeperPopup({
  config,
  preferLegacyApi = false,
  agentConsentArmDelayMs = AGENT_CONSENT_ARM_DELAY_MS,
}: GatekeeperPopupProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';

  const [req, setReq] = useState<GatekeeperPromptRequest | null>(null);
  const [pin, setPin] = useState('');
  const [repeatPin, setRepeatPin] = useState('');
  const [showPin, setShowPin] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [localError, setLocalError] = useState('');
  const [shakeKey, setShakeKey] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [consentArmed, setConsentArmed] = useState(false);

  const inputRef = useRef<HTMLInputElement>(null);
  const denyButtonRef = useRef<HTMLButtonElement>(null);
  const approveOnceButtonRef = useRef<HTMLButtonElement>(null);
  const approveTtlButtonRef = useRef<HTMLButtonElement>(null);
  const cardRef = useRef<HTMLDivElement>(null);
  const lastRequestedHeightRef = useRef(0);
  const activePromptIdRef = useRef<string | null>(null);
  const armTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const usedLegacyChannelRef = useRef(false);
  const pinKeystrokeStatsRef = useRef({ firstKeyAt: 0, lastKeyAt: 0, keyCount: 0, hadPaste: false });

  const resetPinKeystrokeStats = () => {
    pinKeystrokeStatsRef.current = { firstKeyAt: 0, lastKeyAt: 0, keyCount: 0, hadPaste: false };
  };

  const clearArmTimer = () => {
    if (armTimerRef.current) {
      clearTimeout(armTimerRef.current);
      armTimerRef.current = null;
    }
  };

  const applyNewPrompt = (nextReq: GatekeeperPromptRequest | null, fromLegacy: boolean) => {
    clearArmTimer();
    lastRequestedHeightRef.current = 0;
    activePromptIdRef.current = nextReq?.id ?? null;
    usedLegacyChannelRef.current = fromLegacy;
    setReq(nextReq);
    setPin('');
    setRepeatPin('');
    resetPinKeystrokeStats();
    setShowPin(false);
    setLocalError('');
    setSubmitting(false);

    if (!nextReq) {
      setConsentArmed(false);
      return;
    }

    if (nextReq.mode === 'legacy-pin' && nextReq.payload.error) {
      setShakeKey((k) => k + 1);
    }

    if (nextReq.mode === 'agent-consent') {
      // Safety invariant: always disarm approvals on arrival and focus Deny, never Approve.
      setConsentArmed(agentConsentArmDelayMs <= 0);
      setTimeout(() => {
        denyButtonRef.current?.focus();
      }, 20);
      if (agentConsentArmDelayMs > 0) {
        armTimerRef.current = setTimeout(() => {
          setConsentArmed(true);
          armTimerRef.current = null;
        }, agentConsentArmDelayMs);
      }
      return;
    }

    setConsentArmed(true);

    if (
      (nextReq.mode === 'legacy-pin' && nextReq.payload.action === 'getpin') ||
      (nextReq.mode === 'age-plugin' && nextReq.payload.kind === 'request-secret')
    ) {
      setTimeout(() => {
        inputRef.current?.focus();
      }, 30);
    }
  };

  useEffect(() => {
    return () => clearArmTimer();
  }, []);

  useEffect(() => {
    const useGatekeeper = !preferLegacyApi && Boolean(window.gatekeeper);
    if (useGatekeeper && window.gatekeeper) {
      let unsubPrompt: (() => void) | undefined;
      let unsubDismiss: (() => void) | undefined;

      window.gatekeeper.getActivePrompt().then((active) => {
        if (active) {
          applyNewPrompt(active, false);
        }
      });

      unsubPrompt = window.gatekeeper.onPrompt((nextReq) => {
        applyNewPrompt(nextReq, false);
      });

      if (window.gatekeeper.onDismiss) {
        unsubDismiss = window.gatekeeper.onDismiss((payload) => {
          if (!payload?.id || payload.id === activePromptIdRef.current) {
            applyNewPrompt(null, false);
          }
        });
      }

      return () => {
        unsubPrompt?.();
        unsubDismiss?.();
      };
    }

    if (!window.pinentry) return;
    window.pinentry.getActivePrompt().then((active) => {
      if (active) {
        applyNewPrompt(wrapLegacyPinentryRequest(active), true);
      }
    });
    const unsub = window.pinentry.onPrompt((nextReq) => {
      applyNewPrompt(wrapLegacyPinentryRequest(nextReq), true);
    });
    return unsub;
  }, [preferLegacyApi, agentConsentArmDelayMs]);

  const sendResponse = async (response: GatekeeperPromptResponse) => {
    if (!preferLegacyApi && !usedLegacyChannelRef.current && window.gatekeeper) {
      await window.gatekeeper.respond({
        ...response,
        ...(activePromptIdRef.current ? { id: activePromptIdRef.current } : {}),
      });
      return;
    }

    if (window.pinentry) {
      const legacyPayload: {
        ok: boolean;
        pin?: string;
        errorCode?: number;
        errorMessage?: string;
      } = {
        ok: response.ok,
      };
      if (response.pin !== undefined) {
        legacyPayload.pin = response.pin;
      } else if (response.secret !== undefined) {
        legacyPayload.pin = response.secret;
      }
      if (response.errorCode !== undefined) {
        legacyPayload.errorCode = response.errorCode;
      }
      if (response.errorMessage !== undefined) {
        legacyPayload.errorMessage = response.errorMessage;
      }
      await window.pinentry.respond(legacyPayload);
    }
  };

  const handleCancel = async () => {
    if (submitting) return;
    setSubmitting(true);
    setPin('');
    setRepeatPin('');
    if (req?.mode === 'agent-consent') {
      await sendResponse({
        ok: false,
        decision: 'denied',
        errorCode: ERR_CANCELLED,
        errorMessage: 'Access denied by user',
      });
      return;
    }
    await sendResponse({
      ok: false,
      ...(usedLegacyChannelRef.current ? {} : { decision: 'cancelled' as const }),
      errorCode: ERR_CANCELLED,
      errorMessage: 'Operation cancelled',
    });
  };

  const handleNotOk = async () => {
    if (submitting) return;
    setSubmitting(true);
    await sendResponse({
      ok: false,
      ...(usedLegacyChannelRef.current ? {} : { decision: 'denied' as const }),
      errorCode: ERR_NOT_CONFIRMED,
      errorMessage: 'Not confirmed',
    });
  };

  const handleConfirmOk = async () => {
    if (submitting) return;
    setSubmitting(true);
    await sendResponse({
      ok: true,
      ...(usedLegacyChannelRef.current ? {} : { decision: 'approved' as const }),
    });
  };

  const handleSubmitPin = async () => {
    if (submitting || !req || req.mode !== 'legacy-pin') return;
    if (req.payload.repeatPrompt && pin !== repeatPin) {
      setLocalError(req.payload.repeatError || 'Passphrases do not match');
      setShakeKey((k) => k + 1);
      return;
    }
    if (!req.payload.repeatPrompt) {
      const stats = pinKeystrokeStatsRef.current;
      const durationMs =
        stats.keyCount > 1 ? Math.max(0, stats.lastKeyAt - stats.firstKeyAt) : 0;
      if (
        isLikelyYubicoOtpInput(pin, {
          keyCount: stats.keyCount,
          durationMs,
          hadPaste: stats.hadPaste,
        })
      ) {
        setPin('');
        resetPinKeystrokeStats();
        setLocalError(
          'YubiKey touch input detected in the PIN field. Enter your PIN first, then touch your YubiKey when prompted.'
        );
        setShakeKey((k) => k + 1);
        setTimeout(() => {
          inputRef.current?.focus();
        }, 20);
        return;
      }
    }
    setSubmitting(true);
    const submittedPin = pin;
    setPin('');
    setRepeatPin('');
    resetPinKeystrokeStats();
    await sendResponse({
      ok: true,
      ...(usedLegacyChannelRef.current ? {} : { decision: 'approved' as const }),
      pin: submittedPin,
    });
  };

  const handleSubmitAgeSecret = async () => {
    if (submitting || !req || req.mode !== 'age-plugin') return;
    const stats = pinKeystrokeStatsRef.current;
    const durationMs =
      stats.keyCount > 1 ? Math.max(0, stats.lastKeyAt - stats.firstKeyAt) : 0;
    if (
      isLikelyYubicoOtpInput(pin, {
        keyCount: stats.keyCount,
        durationMs,
        hadPaste: stats.hadPaste,
      })
    ) {
      setPin('');
      resetPinKeystrokeStats();
      setLocalError(
        'YubiKey touch input detected in the PIN field. Enter your PIN first, then touch your YubiKey when prompted.'
      );
      setShakeKey((k) => k + 1);
      setTimeout(() => {
        inputRef.current?.focus();
      }, 20);
      return;
    }
    setSubmitting(true);
    const submittedSecret = pin;
    setPin('');
    setRepeatPin('');
    resetPinKeystrokeStats();
    await sendResponse({
      ok: true,
      decision: 'approved',
      secret: submittedSecret,
    });
  };

  const handleBiometricVerify = async () => {
    if (submitting || !req || req.mode !== 'biometric') return;
    setSubmitting(true);
    await sendResponse({ ok: true, decision: 'approved' });
  };

  const handleBiometricFallback = async () => {
    if (submitting || !req || req.mode !== 'biometric') return;
    setSubmitting(true);
    await sendResponse({
      ok: false,
      decision: 'denied',
      errorMessage: BIOMETRIC_FALLBACK_MARKER,
    });
  };

  const handleAgentApproveOnce = async () => {
    if (submitting || !req || req.mode !== 'agent-consent' || !consentArmed) return;
    setSubmitting(true);
    await sendResponse({
      ok: true,
      decision: 'approved_once',
    });
  };

  const handleAgentApproveTtl = async () => {
    if (submitting || !req || req.mode !== 'agent-consent' || !consentArmed) return;
    setSubmitting(true);
    await sendResponse({
      ok: true,
      decision: 'approved_ttl',
      leaseTtlSeconds: req.payload.requestedTtlSeconds,
    });
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.getModifierState) {
        setCapsLock(e.getModifierState('CapsLock'));
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        if (req?.mode === 'hardware-touch') {
          if (window.gatekeeper?.hideHint) {
            void window.gatekeeper.hideHint();
          }
          setReq(null);
          return;
        }
        handleCancel();
        return;
      }
      if (e.key !== 'Enter' || !req) {
        return;
      }

      // Safety invariant: in agent-consent mode, never auto-approve on Enter.
      // Enter is blocked during the arming delay and otherwise only activates the explicitly focused button.
      if (req.mode === 'agent-consent') {
        const activeEl = document.activeElement;
        const isApproveFocused =
          activeEl === approveOnceButtonRef.current || activeEl === approveTtlButtonRef.current;
        if (!consentArmed && isApproveFocused) {
          e.preventDefault();
          return;
        }
        if (!isApproveFocused && activeEl !== denyButtonRef.current) {
          e.preventDefault();
        }
        return;
      }

      if (req.mode === 'legacy-pin' && req.payload.action !== 'getpin') {
        e.preventDefault();
        handleConfirmOk();
      } else if (req.mode === 'age-plugin' && (req.payload.kind === 'confirm' || req.payload.kind === 'msg')) {
        e.preventDefault();
        handleConfirmOk();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [req, submitting, consentArmed]);

  const legacyReq = req?.mode === 'legacy-pin' ? req.payload : null;
  const ageReq = req?.mode === 'age-plugin' ? req.payload : null;
  const bioReq = req?.mode === 'biometric' ? req.payload : null;
  const agentReq = req?.mode === 'agent-consent' ? req.payload : null;
  const touchHintReq = req?.mode === 'hardware-touch' ? req.payload : null;

  const descLines = useMemo(() => parseDescriptionLines(legacyReq?.desc || ''), [legacyReq?.desc]);
  const quality = useMemo(() => estimateQuality(pin), [pin]);

  const mode = req?.mode || 'legacy-pin';
  const legacyAction = legacyReq?.action || 'getpin';

  let titleText = 'Void Gatekeeper';
  let headerIcon = <KeyIcon fontSize="small" />;
  let headerBg = 'var(--color-primary-container)';
  let headerFg = 'var(--color-on-primary-container)';

  if (mode === 'legacy-pin') {
    titleText =
      legacyReq?.title ||
      (legacyAction === 'confirm'
        ? 'Confirm Action'
        : legacyAction === 'message'
          ? 'GPG Message'
          : 'Unlock GPG Key');
    headerIcon = legacyAction === 'message' ? <InfoOutlinedIcon fontSize="small" /> : <KeyIcon fontSize="small" />;
  } else if (mode === 'age-plugin' && ageReq) {
    if (ageReq.kind === 'touch') {
      titleText = ageReq.title || 'Hardware Touch Required';
      headerIcon = <TouchAppIcon fontSize="small" />;
      headerBg = 'rgba(245, 158, 11, 0.2)';
      headerFg = '#f59e0b';
    } else if (ageReq.kind === 'confirm') {
      titleText = ageReq.title || 'Confirm Plugin Action';
      headerIcon = <SecurityIcon fontSize="small" />;
    } else if (ageReq.kind === 'msg') {
      titleText = ageReq.title || 'Plugin Notice';
      headerIcon = <InfoOutlinedIcon fontSize="small" />;
    } else {
      titleText = ageReq.title || 'Plugin PIN Required';
      headerIcon = <KeyIcon fontSize="small" />;
    }
  } else if (mode === 'biometric' && bioReq) {
    titleText = bioReq.title || formatBiometricMechanism(bioReq.mechanism);
    headerIcon = <FingerprintIcon fontSize="small" />;
    headerBg = 'rgba(34, 197, 94, 0.16)';
    headerFg = 'var(--color-success)';
  } else if (mode === 'agent-consent') {
    titleText = 'Agent Access Request';
    headerIcon = <SecurityIcon fontSize="small" />;
    headerBg = agentReq?.injectMode === 'raw_lease' ? 'rgba(186, 26, 26, 0.2)' : 'rgba(245, 158, 11, 0.2)';
    headerFg = agentReq?.injectMode === 'raw_lease' ? '#ff6b6b' : '#f59e0b';
  } else if (mode === 'hardware-touch' && touchHintReq) {
    titleText = touchHintReq.title || 'Touch your YubiKey';
    headerIcon = <TouchAppIcon fontSize="small" />;
    headerBg = 'rgba(245, 158, 11, 0.2)';
    headerFg = '#f59e0b';
  }

  const promptLabel = legacyReq?.prompt ? legacyReq.prompt.replace(/:$/, '') : 'Passphrase';
  const okButtonText = legacyReq?.okLabel
    ? stripMnemonic(legacyReq.okLabel)
    : legacyAction === 'getpin'
      ? 'Unlock (⏎)'
      : 'OK (⏎)';
  const cancelButtonText = legacyReq?.cancelLabel ? stripMnemonic(legacyReq.cancelLabel) : 'Cancel (Esc)';
  const notOkButtonText = legacyReq?.notOkLabel ? stripMnemonic(legacyReq.notOkLabel) : '';
  const displayedError = localError || legacyReq?.error || '';

  useLayoutEffect(() => {
    const el = cardRef.current;
    if (!el) return;

    const resizeFn = !preferLegacyApi && window.gatekeeper?.resize
      ? window.gatekeeper.resize
      : window.pinentry?.resize;

    const notifyResize = () => {
      const rectHeight = el.getBoundingClientRect().height;
      if (rectHeight > 0) {
        const targetHeight = Math.ceil(rectHeight) + 20;
        if (targetHeight !== lastRequestedHeightRef.current && resizeFn) {
          lastRequestedHeightRef.current = targetHeight;
          resizeFn(targetHeight);
        }
      }
    };

    notifyResize();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(notifyResize);
    observer.observe(el);
    return () => observer.disconnect();
  }, [shakeKey, req, displayedError, capsLock, consentArmed, preferLegacyApi]);

  const injectMeta = agentReq ? formatInjectMode(agentReq.injectMode) : null;
  const isHighRiskIntent = req?.intentSummary?.riskLevel === 'high';
  const isFirewallWarning =
    isHighRiskIntent ||
    (mode === 'agent-consent' &&
      (agentReq?.injectMode === 'raw_lease' || Boolean(req?.caller && !req.caller.verified)));
  const gatekeeperAmbientState = resolveAmbientState({
    firewallAlert: isFirewallWarning,
    hasAgentLease: mode === 'agent-consent' && !isFirewallWarning,
  });

  return (
    <Box
      className="animate-fade-in"
      sx={{
        width: '100vw',
        minHeight: '100vh',
        padding: '10px',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        alignItems: 'center',
        background: 'transparent',
        boxSizing: 'border-box',
      }}
    >
      <Paper
        ref={cardRef}
        key={shakeKey}
        data-testid={`gatekeeper-card-${mode}`}
        data-ambient-state={gatekeeperAmbientState}
        className={`glass-panel ambient-surface specular-edge${displayedError ? ' animate-shake' : ''}`}
        elevation={3}
        sx={{
          width: '100%',
          height: 'auto',
          flexShrink: 0,
          borderRadius: '20px',
          display: 'flex',
          flexDirection: 'column',
          padding: '18px 20px',
          boxShadow: 'var(--elevation-3)',
          border: isHighRiskIntent
            ? '1px solid rgba(251, 113, 133, 0.55)'
            : mode === 'agent-consent' && agentReq?.injectMode === 'raw_lease'
              ? '1px solid rgba(239, 68, 68, 0.5)'
              : mode === 'agent-consent' && req?.caller && !req.caller.verified
                ? '1px solid rgba(245, 158, 11, 0.5)'
                : '1px solid var(--glass-border)',
          boxSizing: 'border-box',
          gap: 1.5,
          overflow: 'hidden',
          position: 'relative',
        }}
      >
        <SeasonalOverlay surface="pinentry" config={config} isDarkMode={isDarkMode} />

        {/* Header */}
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, minWidth: 0 }}>
            <Box
              sx={{
                width: 32,
                height: 32,
                borderRadius: '10px',
                backgroundColor: headerBg,
                color: headerFg,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              {headerIcon}
            </Box>
            <Typography
              variant="caption"
              sx={{
                color: 'var(--color-outline)',
                fontWeight: 600,
                letterSpacing: '0.09em',
                textTransform: 'uppercase',
                fontFamily: 'var(--font-heading)',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {titleText}
            </Typography>
          </Box>
          <IconButton
            size="small"
            aria-label="Cancel"
            onClick={handleCancel}
            sx={{ color: 'var(--color-on-surface-variant)' }}
          >
            <CloseIcon fontSize="small" />
          </IconButton>
        </Box>

        {/* Caller Attribution Badge (compact for non-consent modes) */}
        {req?.caller && mode !== 'agent-consent' && <CallerBadge caller={req.caller} />}

        {/* Advisory Intent Summary (non-agent-consent modes when attached) */}
        {req?.intentSummary && mode !== 'agent-consent' && (
          <IntentSummaryPanel intentSummary={req.intentSummary} />
        )}

        {/* MODE 1: Legacy PIN / Passphrase */}
        {mode === 'legacy-pin' && (
          <>
            {descLines.length > 0 ? (
              <Box
                data-testid="pinentry-description"
                sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}
              >
                {descLines.map((line, idx) =>
                  line.isMono ? (
                    <Typography
                      key={idx}
                      variant="body2"
                      sx={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.78rem',
                        color: 'var(--color-primary)',
                        backgroundColor: 'var(--color-surface-variant)',
                        px: 1.25,
                        py: 0.6,
                        borderRadius: '8px',
                        wordBreak: 'break-word',
                        userSelect: 'text',
                      }}
                    >
                      {line.text}
                    </Typography>
                  ) : (
                    <Typography
                      key={idx}
                      variant="body2"
                      sx={{
                        color: 'var(--color-on-surface)',
                        fontSize: '0.88rem',
                        lineHeight: 1.4,
                        overflowWrap: 'break-word',
                        userSelect: 'text',
                      }}
                    >
                      {line.text}
                    </Typography>
                  )
                )}
              </Box>
            ) : (
              <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)', fontSize: '0.88rem' }}>
                {req ? 'Please authenticate to continue.' : 'Waiting for request...'}
              </Typography>
            )}

            {displayedError && (
              <Box
                role="alert"
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 1,
                  px: 1.25,
                  py: 0.75,
                  borderRadius: '10px',
                  backgroundColor: 'rgba(186, 26, 26, 0.14)',
                  border: '1px solid rgba(186, 26, 26, 0.35)',
                  color: '#ff6b6b',
                }}
              >
                <ErrorOutlineIcon fontSize="small" sx={{ flexShrink: 0 }} />
                <Typography variant="caption" sx={{ fontWeight: 500, fontSize: '0.78rem' }}>
                  {displayedError}
                </Typography>
              </Box>
            )}

            {legacyAction === 'getpin' && (
              <Box
                component="form"
                onSubmit={(e) => {
                  e.preventDefault();
                  handleSubmitPin();
                }}
                sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}
              >
                <TextField
                  inputRef={inputRef}
                  fullWidth
                  autoFocus
                  size="small"
                  label={promptLabel}
                  type={showPin ? 'text' : 'password'}
                  value={pin}
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    if (nextVal === '') {
                      resetPinKeystrokeStats();
                    }
                    setPin(nextVal);
                    if (localError) setLocalError('');
                  }}
                  onPaste={() => {
                    pinKeystrokeStatsRef.current.hadPaste = true;
                  }}
                  onKeyDown={(e) => {
                    if (e.getModifierState) setCapsLock(e.getModifierState('CapsLock'));
                    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
                      const now = Date.now();
                      const stats = pinKeystrokeStatsRef.current;
                      if (stats.keyCount === 0) {
                        stats.firstKeyAt = now;
                      }
                      stats.lastKeyAt = now;
                      stats.keyCount += 1;
                    }
                  }}
                  onKeyUp={(e) => {
                    if (e.getModifierState) setCapsLock(e.getModifierState('CapsLock'));
                  }}
                  InputProps={{
                    endAdornment: (
                      <InputAdornment position="end">
                        <IconButton
                          size="small"
                          aria-label={showPin ? 'Hide passphrase' : 'Show passphrase'}
                          onClick={() => setShowPin((v) => !v)}
                          edge="end"
                        >
                          {showPin ? <VisibilityOffIcon fontSize="small" /> : <VisibilityIcon fontSize="small" />}
                        </IconButton>
                      </InputAdornment>
                    ),
                  }}
                  sx={{
                    '& .MuiInputBase-input': {
                      fontFamily: showPin ? 'var(--font-mono)' : 'inherit',
                    },
                  }}
                />

                {legacyReq?.repeatPrompt && (
                  <TextField
                    fullWidth
                    size="small"
                    label={legacyReq.repeatPrompt.replace(/:$/, '')}
                    type={showPin ? 'text' : 'password'}
                    value={repeatPin}
                    onChange={(e) => {
                      setRepeatPin(e.target.value);
                      if (localError) setLocalError('');
                    }}
                  />
                )}

                {legacyReq?.qualityBar && (
                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.4 }}>
                    <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontSize: '0.72rem' }}>
                      {legacyReq.qualityBar}
                    </Typography>
                    <LinearProgress
                      variant="determinate"
                      value={quality}
                      sx={{
                        height: 6,
                        borderRadius: 3,
                        backgroundColor: 'var(--color-surface-variant)',
                        '& .MuiLinearProgress-bar': {
                          backgroundColor:
                            quality >= 75 ? 'var(--color-success)' : quality >= 40 ? 'var(--color-primary)' : '#ef4444',
                        },
                      }}
                    />
                  </Box>
                )}

                {capsLock && (
                  <Box sx={{ display: 'flex' }}>
                    <Chip
                      size="small"
                      icon={<WarningAmberIcon fontSize="small" />}
                      label="Caps Lock is on"
                      sx={{
                        height: 22,
                        fontSize: '0.7rem',
                        backgroundColor: 'rgba(245, 158, 11, 0.16)',
                        color: '#f59e0b',
                      }}
                    />
                  </Box>
                )}

                <Box sx={{ display: 'flex', gap: 1, pt: 0.5 }}>
                  <Button
                    type="submit"
                    variant="contained"
                    fullWidth
                    disabled={submitting || !req}
                    sx={{
                      height: '38px',
                      backgroundColor: 'var(--color-primary)',
                      color: 'var(--color-on-primary)',
                      flex: 1,
                      fontSize: '0.88rem',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {okButtonText}
                  </Button>
                  <Button
                    type="button"
                    variant="outlined"
                    onClick={handleCancel}
                    disabled={submitting}
                    sx={{
                      height: '38px',
                      borderColor: 'var(--color-outline)',
                      color: 'var(--color-on-surface)',
                      flex: 1,
                      fontSize: '0.88rem',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {cancelButtonText}
                  </Button>
                </Box>
              </Box>
            )}

            {legacyAction === 'confirm' && (
              <Box sx={{ display: 'flex', gap: 1, pt: 0.5 }}>
                <Button
                  variant="contained"
                  fullWidth
                  disabled={submitting}
                  onClick={handleConfirmOk}
                  sx={{
                    height: '38px',
                    backgroundColor: 'var(--color-primary)',
                    color: 'var(--color-on-primary)',
                    flex: 1,
                    fontSize: '0.88rem',
                  }}
                >
                  {okButtonText}
                </Button>
                {notOkButtonText && (
                  <Button
                    variant="outlined"
                    fullWidth
                    disabled={submitting}
                    onClick={handleNotOk}
                    sx={{
                      height: '38px',
                      borderColor: 'var(--color-outline)',
                      color: 'var(--color-on-surface)',
                      flex: 1,
                      fontSize: '0.88rem',
                    }}
                  >
                    {notOkButtonText}
                  </Button>
                )}
                <Button
                  variant="outlined"
                  fullWidth
                  disabled={submitting}
                  onClick={handleCancel}
                  sx={{
                    height: '38px',
                    borderColor: 'var(--color-outline)',
                    color: 'var(--color-on-surface)',
                    flex: 1,
                    fontSize: '0.88rem',
                  }}
                >
                  {cancelButtonText}
                </Button>
              </Box>
            )}

            {legacyAction === 'message' && (
              <Box sx={{ display: 'flex', justifyContent: 'flex-end', pt: 0.5 }}>
                <Button
                  variant="contained"
                  fullWidth
                  disabled={submitting}
                  onClick={handleConfirmOk}
                  sx={{
                    height: '38px',
                    backgroundColor: 'var(--color-primary)',
                    color: 'var(--color-on-primary)',
                    fontSize: '0.88rem',
                  }}
                >
                  {okButtonText}
                </Button>
              </Box>
            )}
          </>
        )}

        {/* MODE 2: age-plugin Prompts */}
        {mode === 'age-plugin' && ageReq && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
              <Chip
                size="small"
                label={formatPluginName(ageReq.plugin)}
                sx={{
                  height: 22,
                  fontSize: '0.72rem',
                  fontFamily: 'var(--font-mono)',
                  backgroundColor: 'var(--color-surface-variant)',
                  color: 'var(--color-primary)',
                }}
              />
            </Box>

            {ageReq.kind === 'touch' && (
              <Box
                data-testid="age-touch-indicator"
                sx={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  textAlign: 'center',
                  gap: 1.25,
                  py: 1.5,
                  px: 1.5,
                  borderRadius: '14px',
                  backgroundColor: 'rgba(245, 158, 11, 0.08)',
                  border: '1px solid rgba(245, 158, 11, 0.28)',
                }}
              >
                <Box
                  sx={{
                    position: 'relative',
                    width: 64,
                    height: 64,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                >
                  <VoidSingularity
                    variant="singularity-pulse"
                    size={64}
                    isDarkMode={isDarkMode}
                    label="Waiting for hardware touch"
                  />
                  <TouchAppIcon
                    sx={{
                      position: 'absolute',
                      fontSize: 26,
                      color: '#f59e0b',
                      pointerEvents: 'none',
                    }}
                  />
                </Box>
                {ageReq.afterPinAccepted && (
                  <Chip
                    size="small"
                    label="PIN accepted — waiting for physical touch"
                    data-testid="age-touch-pin-accepted"
                    sx={{
                      height: 22,
                      fontSize: '11px',
                      fontWeight: 600,
                      backgroundColor: 'rgba(34, 197, 94, 0.14)',
                      color: 'var(--color-success)',
                      border: '1px solid rgba(34, 197, 94, 0.35)',
                    }}
                  />
                )}
                <Typography
                  variant="subtitle1"
                  sx={{ fontWeight: 600, fontSize: '0.98rem', color: 'var(--color-on-surface)' }}
                >
                  {ageReq.message || 'Touch your YubiKey…'}
                </Typography>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontSize: '0.78rem' }}>
                  Tap the metal contact on your hardware key to confirm decryption.
                </Typography>
                <Button
                  variant="outlined"
                  onClick={handleCancel}
                  disabled={submitting}
                  sx={{
                    mt: 0.5,
                    height: '36px',
                    px: 3,
                    borderColor: 'var(--color-outline)',
                    color: 'var(--color-on-surface)',
                    fontSize: '0.86rem',
                  }}
                >
                  Cancel (Esc)
                </Button>
              </Box>
            )}

            {ageReq.kind === 'request-secret' && (
              <Box
                component="form"
                onSubmit={(e) => {
                  e.preventDefault();
                  handleSubmitAgeSecret();
                }}
                sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}
              >
                <Typography variant="body2" sx={{ color: 'var(--color-on-surface)', fontSize: '0.88rem', lineHeight: 1.4 }}>
                  {ageReq.message}
                </Typography>
                {displayedError && (
                  <Box
                    role="alert"
                    sx={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 1,
                      px: 1.25,
                      py: 0.75,
                      borderRadius: '10px',
                      backgroundColor: 'rgba(186, 26, 26, 0.14)',
                      border: '1px solid rgba(186, 26, 26, 0.35)',
                      color: '#ff6b6b',
                    }}
                  >
                    <ErrorOutlineIcon fontSize="small" sx={{ flexShrink: 0 }} />
                    <Typography variant="caption" sx={{ fontWeight: 500, fontSize: '0.78rem' }}>
                      {displayedError}
                    </Typography>
                  </Box>
                )}
                <TextField
                  inputRef={inputRef}
                  fullWidth
                  autoFocus
                  size="small"
                  label={ageReq.secretLabel || 'PIN / Passphrase'}
                  type={showPin ? 'text' : 'password'}
                  value={pin}
                  onChange={(e) => {
                    const nextVal = e.target.value;
                    if (nextVal === '') {
                      resetPinKeystrokeStats();
                    }
                    setPin(nextVal);
                    if (localError) setLocalError('');
                  }}
                  onPaste={() => {
                    pinKeystrokeStatsRef.current.hadPaste = true;
                  }}
                  onKeyDown={(e) => {
                    if (e.getModifierState) setCapsLock(e.getModifierState('CapsLock'));
                    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
                      const now = Date.now();
                      const stats = pinKeystrokeStatsRef.current;
                      if (stats.keyCount === 0) {
                        stats.firstKeyAt = now;
                      }
                      stats.lastKeyAt = now;
                      stats.keyCount += 1;
                    }
                  }}
                  onKeyUp={(e) => {
                    if (e.getModifierState) setCapsLock(e.getModifierState('CapsLock'));
                  }}
                  InputProps={{
                    endAdornment: (
                      <InputAdornment position="end">
                        <IconButton
                          size="small"
                          aria-label={showPin ? 'Hide passphrase' : 'Show passphrase'}
                          onClick={() => setShowPin((v) => !v)}
                          edge="end"
                        >
                          {showPin ? <VisibilityOffIcon fontSize="small" /> : <VisibilityIcon fontSize="small" />}
                        </IconButton>
                      </InputAdornment>
                    ),
                  }}
                  sx={{
                    '& .MuiInputBase-input': {
                      fontFamily: showPin ? 'var(--font-mono)' : 'inherit',
                    },
                  }}
                />
                {capsLock && (
                  <Box sx={{ display: 'flex' }}>
                    <Chip
                      size="small"
                      icon={<WarningAmberIcon fontSize="small" />}
                      label="Caps Lock is on"
                      sx={{
                        height: 22,
                        fontSize: '0.7rem',
                        backgroundColor: 'rgba(245, 158, 11, 0.16)',
                        color: '#f59e0b',
                      }}
                    />
                  </Box>
                )}
                <Box sx={{ display: 'flex', gap: 1, pt: 0.5 }}>
                  <Button
                    type="submit"
                    variant="contained"
                    fullWidth
                    disabled={submitting}
                    sx={{
                      height: '38px',
                      backgroundColor: 'var(--color-primary)',
                      color: 'var(--color-on-primary)',
                      flex: 1,
                      fontSize: '0.88rem',
                    }}
                  >
                    {ageReq.confirmLabel || 'Unlock'}
                  </Button>
                  <Button
                    type="button"
                    variant="outlined"
                    onClick={handleCancel}
                    disabled={submitting}
                    sx={{
                      height: '38px',
                      borderColor: 'var(--color-outline)',
                      color: 'var(--color-on-surface)',
                      flex: 1,
                      fontSize: '0.88rem',
                    }}
                  >
                    {ageReq.rejectLabel || 'Cancel'}
                  </Button>
                </Box>
              </Box>
            )}

            {ageReq.kind === 'confirm' && (
              <>
                <Typography variant="body2" sx={{ color: 'var(--color-on-surface)', fontSize: '0.88rem', lineHeight: 1.45 }}>
                  {ageReq.message}
                </Typography>
                <Box sx={{ display: 'flex', gap: 1, pt: 0.5 }}>
                  <Button
                    variant="contained"
                    fullWidth
                    disabled={submitting}
                    onClick={handleConfirmOk}
                    sx={{
                      height: '38px',
                      backgroundColor: 'var(--color-primary)',
                      color: 'var(--color-on-primary)',
                      flex: 1,
                      fontSize: '0.88rem',
                    }}
                  >
                    {ageReq.confirmLabel || 'Approve'}
                  </Button>
                  <Button
                    variant="outlined"
                    fullWidth
                    disabled={submitting}
                    onClick={handleNotOk}
                    sx={{
                      height: '38px',
                      borderColor: 'var(--color-outline)',
                      color: 'var(--color-on-surface)',
                      flex: 1,
                      fontSize: '0.88rem',
                    }}
                  >
                    {ageReq.rejectLabel || 'Reject'}
                  </Button>
                </Box>
              </>
            )}

            {ageReq.kind === 'msg' && (
              <>
                <Box
                  sx={{
                    p: 1.25,
                    borderRadius: '12px',
                    backgroundColor: 'var(--color-surface-variant)',
                    border: '1px solid var(--glass-border)',
                  }}
                >
                  <Typography variant="body2" sx={{ color: 'var(--color-on-surface)', fontSize: '0.88rem', lineHeight: 1.45 }}>
                    {ageReq.message}
                  </Typography>
                </Box>
                <Button
                  variant="contained"
                  fullWidth
                  disabled={submitting}
                  onClick={handleConfirmOk}
                  sx={{
                    height: '38px',
                    backgroundColor: 'var(--color-primary)',
                    color: 'var(--color-on-primary)',
                    fontSize: '0.88rem',
                  }}
                >
                  {ageReq.confirmLabel || 'Acknowledge'}
                </Button>
              </>
            )}
          </Box>
        )}

        {/* MODE 3: Platform Biometrics / WebAuthn PRF */}
        {mode === 'biometric' && bioReq && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
              <Chip
                size="small"
                icon={<FingerprintIcon sx={{ fontSize: 15 }} />}
                label={formatBiometricMechanism(bioReq.mechanism)}
                sx={{
                  height: 24,
                  fontSize: '0.73rem',
                  fontWeight: 600,
                  backgroundColor: 'rgba(34, 197, 94, 0.14)',
                  color: 'var(--color-success)',
                }}
              />
              {bioReq.vaultAlias && (
                <Chip
                  size="small"
                  label={bioReq.vaultAlias}
                  sx={{
                    height: 24,
                    fontSize: '0.72rem',
                    fontFamily: 'var(--font-mono)',
                    backgroundColor: 'var(--color-surface-variant)',
                    color: 'var(--color-on-surface)',
                  }}
                />
              )}
            </Box>

            <Typography variant="body2" sx={{ color: 'var(--color-on-surface)', fontSize: '0.9rem', lineHeight: 1.45 }}>
              {bioReq.reason}
            </Typography>

            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75, pt: 0.5 }}>
              <Button
                variant="contained"
                fullWidth
                disabled={submitting}
                startIcon={<FingerprintIcon />}
                onClick={handleBiometricVerify}
                sx={{
                  height: '40px',
                  backgroundColor: 'var(--color-primary)',
                  color: 'var(--color-on-primary)',
                  fontSize: '0.88rem',
                }}
              >
                Verify with Biometrics
              </Button>
              <Box sx={{ display: 'flex', gap: 1 }}>
                {bioReq.fallbackAvailable && (
                  <Button
                    variant="outlined"
                    fullWidth
                    disabled={submitting}
                    onClick={handleBiometricFallback}
                    sx={{
                      height: '36px',
                      borderColor: 'var(--color-outline)',
                      color: 'var(--color-on-surface)',
                      flex: 1,
                      fontSize: '0.82rem',
                    }}
                  >
                    Use Passphrase
                  </Button>
                )}
                <Button
                  variant="outlined"
                  fullWidth
                  disabled={submitting}
                  onClick={handleCancel}
                  sx={{
                    height: '36px',
                    borderColor: 'var(--color-outline)',
                    color: 'var(--color-on-surface)',
                    flex: 1,
                    fontSize: '0.82rem',
                  }}
                >
                  Cancel
                </Button>
              </Box>
            </Box>
          </Box>
        )}

        {/* MODE 5: Passive Hardware Touch Hint (GPG OpenPGP / cached PIN) */}
        {mode === 'hardware-touch' && touchHintReq && (
          <Box
            data-testid="gatekeeper-hardware-touch"
            sx={{
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              textAlign: 'center',
              gap: 1.25,
              py: 1,
            }}
          >
            <Box
              sx={{
                position: 'relative',
                width: 68,
                height: 68,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <VoidSingularity
                variant="singularity-pulse"
                size={68}
                isDarkMode={isDarkMode}
                label="Waiting for YubiKey touch"
              />
              <TouchAppIcon
                sx={{
                  position: 'absolute',
                  fontSize: 28,
                  color: '#f59e0b',
                }}
              />
            </Box>

            {touchHintReq.afterPinAccepted && (
              <Chip
                size="small"
                label="PIN accepted — waiting for physical touch"
                data-testid="hardware-touch-pin-accepted"
                sx={{
                  height: 22,
                  fontSize: '11px',
                  fontWeight: 600,
                  backgroundColor: 'rgba(34, 197, 94, 0.14)',
                  color: 'var(--color-success)',
                  border: '1px solid rgba(34, 197, 94, 0.35)',
                }}
              />
            )}

            <Typography variant="body2" sx={{ color: 'var(--color-on-surface)', px: 1 }}>
              {touchHintReq.message}
            </Typography>

            {touchHintReq.secretLabel && (
              <Chip
                size="small"
                variant="outlined"
                label={touchHintReq.secretLabel}
                sx={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '11px',
                  maxWidth: '100%',
                }}
              />
            )}

            <Button
              variant="text"
              size="small"
              data-testid="hardware-touch-hide-btn"
              onClick={() => {
                if (window.gatekeeper?.hideHint) {
                  void window.gatekeeper.hideHint();
                }
                setReq(null);
              }}
              sx={{
                mt: 0.5,
                textTransform: 'none',
                color: 'var(--color-on-surface-variant)',
                fontSize: '0.78rem',
              }}
            >
              Hide (decryption continues)
            </Button>
          </Box>
        )}

        {/* MODE 4: Agent Broker Approval Card */}
        {mode === 'agent-consent' && agentReq && injectMeta && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
            {req?.caller ? (
              <CallerBadge caller={req.caller} expanded />
            ) : (
              <Box
                data-testid="gatekeeper-caller-badge"
                data-verified="false"
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 0.75,
                  p: 1.1,
                  borderRadius: '12px',
                  backgroundColor: 'rgba(245, 158, 11, 0.14)',
                  border: '1px solid rgba(245, 158, 11, 0.42)',
                }}
              >
                <GppMaybeIcon sx={{ fontSize: 17, color: '#f59e0b' }} />
                <Typography variant="caption" sx={{ fontWeight: 600, color: '#f59e0b' }}>
                  Unverified caller (no OS attribution provided)
                </Typography>
              </Box>
            )}

            {/* Opaque Target Handle */}
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.4 }}>
              <Typography
                variant="caption"
                sx={{ color: 'var(--color-outline)', fontSize: '0.68rem', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.07em' }}
              >
                Target Secret Handle
              </Typography>
              <Typography
                variant="body2"
                data-testid="agent-target-handle"
                sx={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.82rem',
                  color: 'var(--color-primary)',
                  backgroundColor: 'var(--color-surface-variant)',
                  px: 1.25,
                  py: 0.65,
                  borderRadius: '8px',
                  wordBreak: 'break-all',
                  userSelect: 'text',
                }}
              >
                {agentReq.targetHandle}
              </Typography>
            </Box>

            {/* Allowed Destination Hosts */}
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
              <Typography
                variant="caption"
                sx={{ color: 'var(--color-outline)', fontSize: '0.68rem', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.07em' }}
              >
                Allowed Destination Hosts
              </Typography>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.6 }}>
                {agentReq.allowedHosts.length > 0 ? (
                  agentReq.allowedHosts.map((host) => (
                    <Chip
                      key={host}
                      size="small"
                      icon={<DnsIcon sx={{ fontSize: 14 }} />}
                      label={host}
                      sx={{
                        height: 22,
                        fontSize: '0.72rem',
                        fontFamily: 'var(--font-mono)',
                        backgroundColor: 'var(--color-surface-variant)',
                        color: 'var(--color-on-surface)',
                      }}
                    />
                  ))
                ) : (
                  <Chip
                    size="small"
                    icon={<WarningAmberIcon sx={{ fontSize: 14 }} />}
                    label="No destination hosts specified"
                    sx={{
                      height: 22,
                      fontSize: '0.72rem',
                      backgroundColor: 'rgba(245, 158, 11, 0.16)',
                      color: '#f59e0b',
                    }}
                  />
                )}
              </Box>
            </Box>

            {/* Injection Mode, TTL, and Touch Requirement */}
            <Box
              sx={{
                display: 'flex',
                flexDirection: 'column',
                gap: 0.5,
                p: 1.1,
                borderRadius: '10px',
                backgroundColor: injectMeta.isBreakGlass
                  ? 'rgba(186, 26, 26, 0.14)'
                  : 'var(--color-surface-variant)',
                border: injectMeta.isBreakGlass
                  ? '1px solid rgba(239, 68, 68, 0.45)'
                  : '1px solid var(--glass-border)',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 0.75 }}>
                <Chip
                  size="small"
                  label={injectMeta.label}
                  sx={{
                    height: 22,
                    fontSize: '0.72rem',
                    fontWeight: 700,
                    backgroundColor: injectMeta.isBreakGlass
                      ? 'rgba(239, 68, 68, 0.24)'
                      : 'var(--color-primary-container)',
                    color: injectMeta.isBreakGlass ? '#ff6b6b' : 'var(--color-on-primary-container)',
                  }}
                />
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
                  <Chip
                    size="small"
                    icon={<ScheduleIcon sx={{ fontSize: 13 }} />}
                    label={`TTL ${formatTtl(agentReq.requestedTtlSeconds)}`}
                    sx={{
                      height: 22,
                      fontSize: '0.72rem',
                      fontFamily: 'var(--font-mono)',
                      backgroundColor: 'rgba(147, 143, 153, 0.16)',
                      color: 'var(--color-on-surface)',
                    }}
                  />
                  {agentReq.requireTouch && (
                    <Chip
                      size="small"
                      icon={<TouchAppIcon sx={{ fontSize: 13 }} />}
                      label="Touch required"
                      sx={{
                        height: 22,
                        fontSize: '0.7rem',
                        backgroundColor: 'rgba(245, 158, 11, 0.18)',
                        color: '#f59e0b',
                      }}
                    />
                  )}
                </Box>
              </Box>
              <Typography
                variant="caption"
                sx={{
                  fontSize: '0.74rem',
                  color: injectMeta.isBreakGlass ? '#ff8a8a' : 'var(--color-on-surface-variant)',
                }}
              >
                {injectMeta.description}
              </Typography>
            </Box>

            {agentReq.reason && (
              <Typography
                variant="body2"
                sx={{ color: 'var(--color-on-surface)', fontSize: '0.84rem', lineHeight: 1.4, userSelect: 'text' }}
              >
                {agentReq.reason}
              </Typography>
            )}

            {/* Advisory Intent Summary */}
            {req?.intentSummary && <IntentSummaryPanel intentSummary={req.intentSummary} />}

            {/* Awaiting human touch/consent violet-silver pulse (zero green) */}
            {!submitting && (
              <Box
                data-testid="agent-consent-singularity"
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: 1,
                  py: 0.25,
                }}
              >
                <VoidSingularity
                  variant="singularity-pulse"
                  size={28}
                  tone="spectral"
                  isDarkMode={isDarkMode}
                  label={
                    agentReq.requireTouch
                      ? 'Awaiting human touch confirmation'
                      : 'Awaiting human consent decision'
                  }
                />
                <Typography
                  variant="caption"
                  sx={{
                    fontSize: '0.72rem',
                    color: 'var(--color-on-surface-variant)',
                    letterSpacing: '0.02em',
                  }}
                >
                  {agentReq.requireTouch
                    ? 'Awaiting human touch & consent…'
                    : 'Awaiting human consent…'}
                </Typography>
              </Box>
            )}

            {!consentArmed && (
              <Typography
                variant="caption"
                data-testid="agent-consent-arming-notice"
                sx={{
                  fontSize: '0.72rem',
                  color: 'var(--color-outline)',
                  textAlign: 'center',
                }}
              >
                Focus guard active — approval buttons unlock momentarily.
              </Typography>
            )}

            {/* Safe action layout: Deny is default-focused; Approvals are guarded */}
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75, pt: 0.25 }}>
              <Button
                ref={denyButtonRef}
                variant="contained"
                fullWidth
                disabled={submitting}
                onClick={handleCancel}
                sx={{
                  height: '38px',
                  backgroundColor: 'var(--color-surface-variant)',
                  color: 'var(--color-on-surface)',
                  border: '1px solid var(--color-outline)',
                  fontSize: '0.88rem',
                  fontWeight: 600,
                  '&:hover': {
                    backgroundColor: 'rgba(186, 26, 26, 0.18)',
                    borderColor: '#ef4444',
                  },
                }}
              >
                Deny
              </Button>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button
                  ref={approveOnceButtonRef}
                  variant="outlined"
                  fullWidth
                  disabled={submitting || !consentArmed}
                  onClick={handleAgentApproveOnce}
                  sx={{
                    height: '36px',
                    borderColor: 'var(--color-primary)',
                    color: 'var(--color-primary)',
                    flex: 1,
                    fontSize: '0.82rem',
                    whiteSpace: 'nowrap',
                  }}
                >
                  Approve Once
                </Button>
                {agentReq.requestedTtlSeconds > 0 && (
                  <Button
                    ref={approveTtlButtonRef}
                    variant="outlined"
                    fullWidth
                    disabled={submitting || !consentArmed}
                    onClick={handleAgentApproveTtl}
                    sx={{
                      height: '36px',
                      borderColor: injectMeta.isBreakGlass ? '#ef4444' : 'var(--color-outline)',
                      color: injectMeta.isBreakGlass ? '#ff6b6b' : 'var(--color-on-surface)',
                      flex: 1,
                      fontSize: '0.82rem',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    Approve for {formatTtl(agentReq.requestedTtlSeconds)}
                  </Button>
                )}
              </Box>
            </Box>
          </Box>
        )}
      </Paper>
    </Box>
  );
}
