import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  IconButton,
  Paper,
  Tooltip,
  Typography,
} from '@mui/material';
import { useTheme } from '@mui/material/styles';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import WarningAmberOutlinedIcon from '@mui/icons-material/WarningAmberOutlined';
import SwapHorizOutlinedIcon from '@mui/icons-material/SwapHorizOutlined';
import ContentCutOutlinedIcon from '@mui/icons-material/ContentCutOutlined';
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import AppsOutlinedIcon from '@mui/icons-material/AppsOutlined';
import PublicOutlinedIcon from '@mui/icons-material/PublicOutlined';
import type {
  FirewallInterceptAction,
  FirewallInterceptView,
} from '../../main/firewall/interceptController';

export interface FirewallInterceptCardProps {
  /** Controlled intercept view. When omitted, subscribes to window.firewall IPC. */
  intercept?: FirewallInterceptView | null;
  /** Controlled action handler. When omitted, invokes window.firewall.resolveIntercept. */
  onResolve?: (sessionId: string, action: FirewallInterceptAction) => void | Promise<void>;
  /** Optional callback fired after cancel/close or resolution dismissal. */
  onDismiss?: () => void;
}

const DETECTED_TYPE_LABELS: Record<string, string> = {
  vault_secret: 'Vault Secret',
  github_token: 'GitHub Token',
  openai_key: 'OpenAI API Key',
  anthropic_key: 'Anthropic API Key',
  aws_access_key: 'AWS Access Key',
  aws_secret_key: 'AWS Secret Key',
  stripe_key: 'Stripe API Key',
  slack_token: 'Slack Token',
  private_key: 'Private Key',
  jwt: 'JWT Token',
  bearer_token: 'Bearer Token',
  credit_card: 'Credit Card',
  ssn: 'SSN',
  email: 'Email Address',
  api_key: 'API Key',
  password: 'Password',
};

function formatDetectedType(rawType: string): string {
  const mapped = DETECTED_TYPE_LABELS[rawType];
  if (mapped) return mapped;
  return rawType
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export default function FirewallInterceptCard({
  intercept: controlledIntercept,
  onResolve,
  onDismiss,
}: FirewallInterceptCardProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';

  const isControlled = controlledIntercept !== undefined;
  const [ipcIntercept, setIpcIntercept] = useState<FirewallInterceptView | null>(null);
  const [busyAction, setBusyAction] = useState<FirewallInterceptAction | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const redactButtonRef = useRef<HTMLButtonElement | null>(null);
  const swapButtonRef = useRef<HTMLButtonElement | null>(null);
  const allowOnceButtonRef = useRef<HTMLButtonElement | null>(null);
  const trustButtonRef = useRef<HTMLButtonElement | null>(null);

  const activeIntercept = isControlled ? controlledIntercept : ipcIntercept;

  // Subscribe to main-process intercept updates when running uncontrolled (e.g. ?mode=firewall-intercept)
  useEffect(() => {
    if (isControlled) return;
    let mounted = true;
    const api = window.firewall;
    if (!api) return;

    if (typeof api.getIntercept === 'function') {
      api
        .getIntercept()
        .then((current) => {
          if (mounted) {
            setIpcIntercept(current);
          }
        })
        .catch(() => {
          // Ignore transient IPC errors on mount
        });
    }

    const unsub =
      typeof api.onInterceptChanged === 'function'
        ? api.onInterceptChanged((next) => {
            if (mounted) {
              setIpcIntercept(next);
              setErrorMessage(null);
            }
          })
        : undefined;

    return () => {
      mounted = false;
      unsub?.();
    };
  }, [isControlled]);

  // Safe default focus: always focus Redact on mount / new session, never Allow Once.
  useEffect(() => {
    if (!activeIntercept?.sessionId) return;
    setErrorMessage(null);
    const frame = requestAnimationFrame(() => {
      redactButtonRef.current?.focus();
    });
    // Also focus synchronously in environments where rAF may be delayed (e.g. fast keyboard input / jsdom).
    redactButtonRef.current?.focus();
    return () => cancelAnimationFrame(frame);
  }, [activeIntercept?.sessionId]);

  const handleAction = useCallback(
    async (action: FirewallInterceptAction) => {
      if (!activeIntercept || busyAction !== null) return;
      setBusyAction(action);
      setErrorMessage(null);
      try {
        if (onResolve) {
          await onResolve(activeIntercept.sessionId, action);
          if (action === 'cancel') {
            onDismiss?.();
          }
          return;
        }
        const api = window.firewall;
        if (!api?.resolveIntercept) {
          setErrorMessage('Privacy firewall IPC bridge is unavailable.');
          return;
        }
        const result = await api.resolveIntercept(activeIntercept.sessionId, action);
        if (!result.ok) {
          setErrorMessage(result.error || 'Failed to resolve firewall intercept.');
          return;
        }
        if (action === 'cancel') {
          onDismiss?.();
        }
      } catch (err: any) {
        setErrorMessage(err?.message || String(err));
      } finally {
        setBusyAction(null);
      }
    },
    [activeIntercept, busyAction, onDismiss, onResolve]
  );

  // Keyboard safety contract:
  // - Escape always cancels safely without pasting or allowlisting.
  // - Enter on initial mount / non-action-button focus triggers Redact (safe default), never Allow Once.
  const handleKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (!activeIntercept || busyAction !== null) return;

      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        void handleAction('cancel');
        return;
      }

      if (e.key === 'Enter') {
        const target = e.target as HTMLElement | null;
        if (
          target === swapButtonRef.current ||
          target === allowOnceButtonRef.current ||
          target === trustButtonRef.current
        ) {
          // Let explicitly focused secondary buttons activate normally.
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        void handleAction('redact');
      }
    },
    [activeIntercept, busyAction, handleAction]
  );

  const alertStart = isDarkMode ? '#F59E0B' : '#D97706';
  const alertEnd = isDarkMode ? '#FB7185' : '#E11D48';
  const alertGradient = `linear-gradient(90deg, ${alertStart} 0%, ${alertEnd} 100%)`;

  if (!activeIntercept) {
    return (
      <Box
        data-testid="firewall-intercept-empty"
        data-ambient-state="idle"
        sx={{
          p: 3,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          minHeight: 160,
        }}
      >
        <Paper
          elevation={0}
          className="ambient-surface"
          sx={{
            p: 2.5,
            maxWidth: 460,
            width: '100%',
            borderRadius: '16px',
            border: '1px solid var(--specular-edge)',
            backgroundColor: 'var(--color-surface)',
            textAlign: 'center',
          }}
        >
          <ShieldOutlinedIcon sx={{ fontSize: 28, color: 'var(--color-primary)', mb: 0.75 }} />
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            No Active Firewall Intercept
          </Typography>
          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
            Outbound clipboard payloads are clear.
          </Typography>
        </Paper>
      </Box>
    );
  }

  const { decision, canSwapHandle } = activeIntercept;
  const isBusy = busyAction !== null;

  return (
    <Box
      data-testid="firewall-intercept-root"
      data-ambient-state="firewall-alert"
      onKeyDown={handleKeyDown}
      tabIndex={-1}
      sx={{
        p: 2,
        outline: 'none',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        width: '100%',
      }}
    >
      <Paper
        elevation={0}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="firewall-intercept-title"
        aria-describedby="firewall-intercept-reason"
        className="ambient-surface"
        data-ambient-state="firewall-alert"
        data-testid="firewall-intercept-card"
        sx={{
          position: 'relative',
          overflow: 'hidden',
          width: '100%',
          maxWidth: 520,
          borderRadius: '18px',
          border: `1px solid ${isDarkMode ? 'rgba(251, 113, 133, 0.55)' : 'rgba(225, 29, 72, 0.44)'}`,
          backgroundColor: 'var(--color-surface)',
          backdropFilter: 'blur(24px)',
          WebkitBackdropFilter: 'blur(24px)',
          p: 2.5,
          display: 'flex',
          flexDirection: 'column',
          gap: 1.75,
        }}
      >
        {/* Amber-coral refraction edge */}
        <Box
          aria-hidden="true"
          data-testid="firewall-alert-accent-bar"
          sx={{
            position: 'absolute',
            top: 0,
            left: 0,
            right: 0,
            height: '3px',
            background: alertGradient,
          }}
        />

        {/* Header */}
        <Box
          sx={{
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: 1.5,
            pt: 0.25,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <Box
              sx={{
                width: 38,
                height: 38,
                borderRadius: '12px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                background: isDarkMode
                  ? 'linear-gradient(135deg, rgba(245, 158, 11, 0.20) 0%, rgba(251, 113, 133, 0.20) 100%)'
                  : 'linear-gradient(135deg, rgba(217, 119, 6, 0.14) 0%, rgba(225, 29, 72, 0.14) 100%)',
                border: `1px solid ${isDarkMode ? 'rgba(245, 158, 11, 0.42)' : 'rgba(217, 119, 6, 0.36)'}`,
                color: alertStart,
                flexShrink: 0,
              }}
            >
              <WarningAmberOutlinedIcon fontSize="small" />
            </Box>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.25 }}>
              <Typography
                id="firewall-intercept-title"
                variant="subtitle1"
                sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, lineHeight: 1.25 }}
              >
                Privacy Firewall Intercept
              </Typography>
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                Sensitive material detected before outbound paste. Raw secret text is never shown.
              </Typography>
            </Box>
          </Box>
          <Tooltip title="Dismiss (Esc)">
            <span>
              <IconButton
                size="small"
                aria-label="Dismiss intercept"
                disabled={isBusy}
                onClick={() => void handleAction('cancel')}
                sx={{ color: 'var(--color-on-surface-variant)' }}
              >
                <CloseIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
        </Box>

        {/* Reason */}
        <Typography
          id="firewall-intercept-reason"
          variant="body2"
          sx={{ color: 'var(--color-on-surface)', lineHeight: 1.5 }}
        >
          {decision.reason}
        </Typography>

        {/* Destination & Signal Metadata */}
        <Box
          sx={{
            p: 1.5,
            borderRadius: '12px',
            border: '1px solid var(--specular-edge)',
            backgroundColor: isDarkMode ? 'rgba(255, 255, 255, 0.025)' : 'rgba(23, 20, 38, 0.025)',
            display: 'flex',
            flexDirection: 'column',
            gap: 1.25,
          }}
        >
          {/* Destination App / Origin */}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
            <Typography
              variant="caption"
              sx={{
                fontWeight: 600,
                color: 'var(--color-on-surface-variant)',
                minWidth: 82,
              }}
            >
              Destination
            </Typography>
            <Chip
              size="small"
              data-testid="firewall-target-app"
              icon={<AppsOutlinedIcon sx={{ fontSize: 14 }} />}
              label={decision.targetApp}
              variant="outlined"
              sx={{ fontWeight: 500, fontSize: '12px' }}
            />
            {decision.targetOrigin && (
              <Chip
                size="small"
                data-testid="firewall-target-origin"
                icon={<PublicOutlinedIcon sx={{ fontSize: 14 }} />}
                label={decision.targetOrigin}
                variant="outlined"
                sx={{ fontFamily: 'var(--font-mono)', fontSize: '11px' }}
              />
            )}
          </Box>

          {/* Detected Secret Types */}
          {decision.detectedTypes.length > 0 && (
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
              <Typography
                variant="caption"
                sx={{
                  fontWeight: 600,
                  color: 'var(--color-on-surface-variant)',
                  minWidth: 82,
                }}
              >
                Detected
              </Typography>
              {decision.detectedTypes.map((type) => (
                <Chip
                  key={type}
                  size="small"
                  data-testid={`firewall-type-${type}`}
                  label={formatDetectedType(type)}
                  sx={{
                    fontSize: '11px',
                    fontWeight: 600,
                    color: isDarkMode ? '#FCD34D' : '#92400E',
                    backgroundColor: isDarkMode
                      ? 'rgba(245, 158, 11, 0.16)'
                      : 'rgba(217, 119, 6, 0.12)',
                    border: `1px solid ${
                      isDarkMode ? 'rgba(245, 158, 11, 0.38)' : 'rgba(217, 119, 6, 0.32)'
                    }`,
                  }}
                />
              ))}
            </Box>
          )}

          {/* Opaque void:// Handles */}
          {decision.matchedHandles.length > 0 && (
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
              <Typography
                variant="caption"
                sx={{
                  fontWeight: 600,
                  color: 'var(--color-on-surface-variant)',
                  minWidth: 82,
                }}
              >
                Handles
              </Typography>
              {decision.matchedHandles.map((handle) => (
                <Chip
                  key={handle}
                  size="small"
                  data-testid={`firewall-handle-${handle}`}
                  label={handle}
                  sx={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: '11px',
                    fontWeight: 500,
                    color: isDarkMode ? '#FDA4AF' : '#9F1239',
                    backgroundColor: isDarkMode
                      ? 'rgba(251, 113, 133, 0.14)'
                      : 'rgba(225, 29, 72, 0.10)',
                    border: `1px solid ${
                      isDarkMode ? 'rgba(251, 113, 133, 0.36)' : 'rgba(225, 29, 72, 0.30)'
                    }`,
                  }}
                />
              ))}
            </Box>
          )}
        </Box>

        {errorMessage && (
          <Alert severity="error" sx={{ py: 0.25 }}>
            {errorMessage}
          </Alert>
        )}

        {/* Action Buttons — Redact always receives safe initial focus */}
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
            <Button
              ref={redactButtonRef}
              autoFocus
              data-testid="firewall-action-redact"
              variant="contained"
              disabled={isBusy}
              startIcon={<ContentCutOutlinedIcon fontSize="small" />}
              onClick={() => void handleAction('redact')}
              sx={{
                flex: '1 1 auto',
                textTransform: 'none',
                fontWeight: 600,
                borderRadius: '100px',
                background: alertGradient,
                color: '#FFFFFF',
                boxShadow: 'none',
                '&:hover': {
                  filter: 'brightness(1.06)',
                  boxShadow: 'none',
                },
              }}
            >
              Redact
            </Button>

            {canSwapHandle && (
              <Button
                ref={swapButtonRef}
                data-testid="firewall-action-swap"
                variant="outlined"
                disabled={isBusy}
                startIcon={<SwapHorizOutlinedIcon fontSize="small" />}
                onClick={() => void handleAction('swap_handle')}
                sx={{
                  flex: '1 1 auto',
                  textTransform: 'none',
                  fontWeight: 600,
                  borderRadius: '100px',
                  borderColor: isDarkMode ? 'rgba(245, 158, 11, 0.48)' : 'rgba(217, 119, 6, 0.45)',
                  color: 'var(--color-on-surface)',
                }}
              >
                Swap for void:// Handle
              </Button>
            )}
          </Box>

          <Box sx={{ display: 'flex', gap: 1, justifyContent: 'space-between', flexWrap: 'wrap' }}>
            <Button
              ref={allowOnceButtonRef}
              data-testid="firewall-action-allow-once"
              variant="outlined"
              size="small"
              disabled={isBusy}
              startIcon={<CheckCircleOutlineIcon fontSize="small" />}
              onClick={() => void handleAction('allow_once')}
              sx={{
                flex: '1 1 auto',
                textTransform: 'none',
                borderRadius: '100px',
                borderColor: 'var(--specular-edge-strong)',
                color: 'var(--color-on-surface-variant)',
              }}
            >
              Allow Once
            </Button>

            <Button
              ref={trustButtonRef}
              data-testid="firewall-action-trust-destination"
              variant="text"
              size="small"
              disabled={isBusy}
              startIcon={<VerifiedUserOutlinedIcon fontSize="small" />}
              onClick={() => void handleAction('trust_destination')}
              sx={{
                flex: '1 1 auto',
                textTransform: 'none',
                borderRadius: '100px',
                color: 'var(--color-on-surface-variant)',
              }}
            >
              Trust Destination
            </Button>
          </Box>
        </Box>

        <Typography
          variant="caption"
          sx={{ color: 'var(--color-on-surface-variant)', textAlign: 'center', fontSize: '11px' }}
        >
          Press <strong>Enter</strong> to redact safely · <strong>Esc</strong> to cancel
        </Typography>
      </Paper>
    </Box>
  );
}
