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
  Typography,
} from '@mui/material';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import VisibilityIcon from '@mui/icons-material/VisibilityOutlined';
import VisibilityOffIcon from '@mui/icons-material/VisibilityOffOutlined';
import ErrorOutlineIcon from '@mui/icons-material/ErrorOutline';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import { AppConfig } from '../../main/config';
import { PinentryRequest } from '../../main/pinentryServer';
import { useTheme } from '@mui/material/styles';
import SeasonalOverlay from '../seasonal/SeasonalOverlay';

interface PinentryPopupProps {
  config: AppConfig;
}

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
        line.includes('<') && line.includes('>');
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

export default function PinentryPopup({ config }: PinentryPopupProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [req, setReq] = useState<PinentryRequest | null>(null);
  const [pin, setPin] = useState('');
  const [repeatPin, setRepeatPin] = useState('');
  const [showPin, setShowPin] = useState(false);
  const [capsLock, setCapsLock] = useState(false);
  const [localError, setLocalError] = useState('');
  const [shakeKey, setShakeKey] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const cardRef = useRef<HTMLDivElement>(null);
  const lastRequestedHeightRef = useRef(0);

  const applyNewPrompt = (nextReq: PinentryRequest | null) => {
    lastRequestedHeightRef.current = 0;
    setReq(nextReq);
    setPin('');
    setRepeatPin('');
    setShowPin(false);
    setLocalError('');
    setSubmitting(false);
    if (nextReq?.error) {
      setShakeKey((k) => k + 1);
    }
    if (nextReq?.action === 'getpin') {
      setTimeout(() => {
        inputRef.current?.focus();
      }, 30);
    }
  };

  useEffect(() => {
    if (!window.pinentry) return;
    window.pinentry.getActivePrompt().then((active) => {
      if (active) {
        applyNewPrompt(active);
      }
    });
    const unsub = window.pinentry.onPrompt((nextReq) => {
      applyNewPrompt(nextReq);
    });
    return unsub;
  }, []);

  const handleCancel = async () => {
    if (submitting) return;
    setSubmitting(true);
    setPin('');
    setRepeatPin('');
    await window.pinentry?.respond({
      ok: false,
      errorCode: ERR_CANCELLED,
      errorMessage: 'Operation cancelled',
    });
  };

  const handleNotOk = async () => {
    if (submitting) return;
    setSubmitting(true);
    await window.pinentry?.respond({
      ok: false,
      errorCode: ERR_NOT_CONFIRMED,
      errorMessage: 'Not confirmed',
    });
  };

  const handleConfirmOk = async () => {
    if (submitting) return;
    setSubmitting(true);
    await window.pinentry?.respond({ ok: true });
  };

  const handleSubmitPin = async () => {
    if (submitting || !req) return;
    if (req.repeatPrompt && pin !== repeatPin) {
      setLocalError(req.repeatError || 'Passphrases do not match');
      setShakeKey((k) => k + 1);
      return;
    }
    setSubmitting(true);
    const submittedPin = pin;
    setPin('');
    setRepeatPin('');
    await window.pinentry?.respond({ ok: true, pin: submittedPin });
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.getModifierState) {
        setCapsLock(e.getModifierState('CapsLock'));
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        handleCancel();
      } else if (e.key === 'Enter' && req && req.action !== 'getpin') {
        e.preventDefault();
        handleConfirmOk();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [req, submitting]);

  const descLines = useMemo(() => parseDescriptionLines(req?.desc || ''), [req?.desc]);
  const quality = useMemo(() => estimateQuality(pin), [pin]);

  const action = req?.action || 'getpin';
  const titleText =
    req?.title ||
    (action === 'confirm' ? 'Confirm Action' : action === 'message' ? 'GPG Message' : 'Unlock GPG Key');
  const promptLabel = req?.prompt ? req.prompt.replace(/:$/, '') : 'Passphrase';
  const okButtonText = req?.okLabel
    ? stripMnemonic(req.okLabel)
    : action === 'getpin'
      ? 'Unlock (⏎)'
      : 'OK (⏎)';
  const cancelButtonText = req?.cancelLabel ? stripMnemonic(req.cancelLabel) : 'Cancel (Esc)';
  const notOkButtonText = req?.notOkLabel ? stripMnemonic(req.notOkLabel) : '';
  const displayedError = localError || req?.error || '';

  useLayoutEffect(() => {
    const el = cardRef.current;
    if (!el) return;

    const notifyResize = () => {
      const rectHeight = el.getBoundingClientRect().height;
      if (rectHeight > 0) {
        const targetHeight = Math.ceil(rectHeight) + 20;
        if (targetHeight !== lastRequestedHeightRef.current && window.pinentry?.resize) {
          lastRequestedHeightRef.current = targetHeight;
          window.pinentry.resize(targetHeight);
        }
      }
    };

    notifyResize();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(notifyResize);
    observer.observe(el);
    return () => observer.disconnect();
  }, [shakeKey, req, displayedError, capsLock]);

  return (
    <Box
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
        className={`glass-panel animate-fade-in${displayedError ? ' animate-shake' : ''}`}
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
          border: '1px solid var(--glass-border)',
          boxSizing: 'border-box',
          gap: 1.5,
          overflow: 'hidden',
          position: 'relative',
        }}
      >
        <SeasonalOverlay surface="pinentry" config={config} isDarkMode={isDarkMode} />
        {/* Header */}
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <Box
              sx={{
                width: 32,
                height: 32,
                borderRadius: '10px',
                backgroundColor: 'var(--color-primary-container)',
                color: 'var(--color-on-primary-container)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              {action === 'message' ? <InfoOutlinedIcon fontSize="small" /> : <KeyIcon fontSize="small" />}
            </Box>
            <Typography
              variant="caption"
              sx={{
                color: 'var(--color-outline)',
                fontWeight: 600,
                letterSpacing: '0.09em',
                textTransform: 'uppercase',
                fontFamily: 'var(--font-heading)',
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

        {/* Description / Key Info */}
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
            {req ? 'Please authenticate to continue.' : 'Waiting for GPG request...'}
          </Typography>
        )}

        {/* Error Banner */}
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

        {/* Passphrase Inputs */}
        {action === 'getpin' && (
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
                setPin(e.target.value);
                if (localError) setLocalError('');
              }}
              onKeyDown={(e) => {
                if (e.getModifierState) setCapsLock(e.getModifierState('CapsLock'));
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

            {req?.repeatPrompt && (
              <TextField
                fullWidth
                size="small"
                label={req.repeatPrompt.replace(/:$/, '')}
                type={showPin ? 'text' : 'password'}
                value={repeatPin}
                onChange={(e) => {
                  setRepeatPin(e.target.value);
                  if (localError) setLocalError('');
                }}
              />
            )}

            {req?.qualityBar && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.4 }}>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontSize: '0.72rem' }}>
                  {req.qualityBar}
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

        {/* Confirm Actions */}
        {action === 'confirm' && (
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

        {/* Message Action */}
        {action === 'message' && (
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
      </Paper>
    </Box>
  );
}
