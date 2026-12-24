import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Collapse,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  IconButton,
  InputAdornment,
  MenuItem,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import CopyIcon from '@mui/icons-material/ContentCopyOutlined';
import DeleteIcon from '@mui/icons-material/DeleteOutlineOutlined';
import QrCodeIcon from '@mui/icons-material/QrCode2Outlined';
import UploadFileIcon from '@mui/icons-material/UploadFileOutlined';
import CameraAltIcon from '@mui/icons-material/CameraAltOutlined';
import ExpandMoreIcon from '@mui/icons-material/ExpandMoreOutlined';
import ExpandLessIcon from '@mui/icons-material/ExpandLessOutlined';
import SecurityIcon from '@mui/icons-material/SecurityOutlined';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import type { TotpAlgorithm, TotpCodeResult, TotpConfig } from '../../main/totp';
import { decodeQrFromImageBlob, decodeQrFromVideoFrame } from '../utils/qrDecode';

interface TotpCardProps {
  totpUri?: string;
  isEditing: boolean;
  defaultIssuer?: string;
  defaultAccount?: string;
  onChange: (newUri: string | undefined) => void;
  onCopyFeedback?: (msg: string) => void;
}

export default function TotpCard({
  totpUri,
  isEditing,
  defaultIssuer,
  defaultAccount,
  onChange,
  onCopyFeedback,
}: TotpCardProps) {
  const [rawInput, setRawInput] = useState(totpUri || '');
  const [parsedConfig, setParsedConfig] = useState<TotpConfig | null>(null);
  const [parseError, setParseError] = useState('');
  const [codeResult, setCodeResult] = useState<TotpCodeResult | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [decodingQr, setDecodingQr] = useState(false);
  const [dragOverQr, setDragOverQr] = useState(false);

  // QR Export Modal
  const [qrDialogOpen, setQrDialogOpen] = useState(false);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [qrError, setQrError] = useState('');

  // Webcam Scanner Modal
  const [cameraOpen, setCameraOpen] = useState(false);
  const [cameraError, setCameraError] = useState('');
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Sync raw input when selected secret changes
  useEffect(() => {
    setRawInput(totpUri || '');
    setParseError('');
  }, [totpUri]);

  // Parse totpUri when present
  useEffect(() => {
    let cancelled = false;
    if (!totpUri || !totpUri.trim()) {
      setParsedConfig(null);
      setCodeResult(null);
      return;
    }
    if (!window.totp?.parse) return;

    window.totp
      .parse(totpUri, { issuer: defaultIssuer, account: defaultAccount })
      .then((cfg) => {
        if (!cancelled) {
          setParsedConfig(cfg);
          setParseError('');
        }
      })
      .catch((err: any) => {
        if (!cancelled) {
          setParsedConfig(null);
          setCodeResult(null);
          setParseError(err?.message || 'Invalid TOTP configuration.');
        }
      });

    return () => {
      cancelled = true;
    };
  }, [totpUri, defaultIssuer, defaultAccount]);

  // Live ticking code refresh
  useEffect(() => {
    let cancelled = false;
    if (!totpUri || !totpUri.trim() || !window.totp?.generate) {
      setCodeResult(null);
      return;
    }

    const refresh = () => {
      window.totp
        .generate(totpUri)
        .then((res) => {
          if (!cancelled) {
            setCodeResult(res);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setCodeResult(null);
          }
        });
    };

    refresh();
    const interval = window.setInterval(refresh, 1000);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [totpUri]);

  const applyTotpInput = useCallback(
    async (value: string) => {
      setRawInput(value);
      const trimmed = value.trim();
      if (!trimmed) {
        setParseError('');
        setParsedConfig(null);
        onChange(undefined);
        return;
      }
      if (!window.totp?.parse || !window.totp?.buildUri) return;
      try {
        const cfg = await window.totp.parse(trimmed, {
          issuer: defaultIssuer,
          account: defaultAccount,
        });
        const canonical = await window.totp.buildUri(cfg);
        setParsedConfig(cfg);
        setParseError('');
        onChange(canonical);
      } catch (err: any) {
        setParseError(err?.message || 'Invalid TOTP secret or URI.');
      }
    },
    [defaultIssuer, defaultAccount, onChange]
  );

  const updateConfigField = async (patch: Partial<TotpConfig>) => {
    if (!parsedConfig || !window.totp?.buildUri) return;
    const isSteam = patch.encoder !== undefined ? patch.encoder === 'steam' : parsedConfig.encoder === 'steam';
    const next: TotpConfig = {
      ...parsedConfig,
      ...patch,
      algorithm: isSteam ? 'SHA1' : (patch.algorithm ?? parsedConfig.algorithm),
      digits: isSteam ? 5 : (patch.digits ?? parsedConfig.digits),
      period: isSteam ? 30 : (patch.period ?? parsedConfig.period),
      encoder: isSteam ? 'steam' : 'default',
    };
    try {
      const canonical = await window.totp.buildUri(next);
      setParsedConfig(next);
      setRawInput(canonical);
      setParseError('');
      onChange(canonical);
    } catch (err: any) {
      setParseError(err?.message || 'Invalid TOTP options.');
    }
  };

  const handleCopyCode = async () => {
    if (!codeResult) return;
    try {
      if (window.clipboard?.writeText) {
        await window.clipboard.writeText(codeResult.code, true);
      } else {
        await navigator.clipboard.writeText(codeResult.code);
      }
      onCopyFeedback?.('Copied TOTP code to clipboard!');
    } catch (err) {
      console.error('Failed to copy TOTP code:', err);
    }
  };

  const handleOpenQrDialog = async () => {
    if (!totpUri || !window.totp?.generateQr) return;
    setQrDialogOpen(true);
    setQrError('');
    setQrDataUrl(null);
    try {
      const dataUrl = await window.totp.generateQr(totpUri);
      setQrDataUrl(dataUrl);
    } catch (err: any) {
      setQrError(err?.message || 'Failed to generate QR code.');
    }
  };

  const handleImageBlob = async (blob: Blob) => {
    setDecodingQr(true);
    setParseError('');
    try {
      const decoded = await decodeQrFromImageBlob(blob);
      if (!decoded) {
        setParseError(
          'No QR code detected in the image. Try cropping closer to the QR code or ensuring it is in focus.'
        );
        return;
      }
      await applyTotpInput(decoded);
    } catch (err: any) {
      setParseError(err?.message || 'Failed to decode QR image.');
    } finally {
      setDecodingQr(false);
    }
  };

  const handleDropQr = async (e: React.DragEvent) => {
    e.preventDefault();
    setDragOverQr(false);
    const file = Array.from(e.dataTransfer?.files || []).find((f) => f.type.startsWith('image/'));
    if (file) {
      await handleImageBlob(file);
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    await handleImageBlob(file);
  };

  const handlePaste = async (e: React.ClipboardEvent) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (item.type.startsWith('image/')) {
        e.preventDefault();
        const file = item.getAsFile();
        if (file) {
          await handleImageBlob(file);
        }
        return;
      }
    }
  };

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
  }, []);

  useEffect(() => {
    if (!cameraOpen) {
      stopCamera();
      return;
    }

    let cancelled = false;
    setCameraError('');

    const start = async () => {
      if (!navigator.mediaDevices?.getUserMedia) {
        setCameraError('Camera access is not available in this environment.');
        return;
      }
      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' },
        });
        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        streamRef.current = stream;
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          await videoRef.current.play();
        }
        scanTimerRef.current = window.setInterval(() => {
          if (!videoRef.current || !canvasRef.current) return;
          const decoded = decodeQrFromVideoFrame(videoRef.current, canvasRef.current);
          if (decoded) {
            stopCamera();
            setCameraOpen(false);
            void applyTotpInput(decoded);
          }
        }, 250);
      } catch (err: any) {
        if (!cancelled) {
          setCameraError(err?.message || 'Unable to access webcam.');
        }
      }
    };

    void start();
    return () => {
      cancelled = true;
      stopCamera();
    };
  }, [cameraOpen, stopCamera, applyTotpInput]);

  // Hide completely in View mode if no TOTP is configured
  if (!isEditing && !totpUri) {
    return null;
  }

  const remaining = codeResult?.remainingSeconds ?? 0;
  const period = codeResult?.period ?? 30;
  const progressValue = period > 0 ? (remaining / period) * 100 : 0;
  const isExpiring = remaining > 0 && remaining <= 5;
  const isSteam = parsedConfig?.encoder === 'steam';

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <SecurityIcon fontSize="small" sx={{ color: 'var(--color-primary)' }} />
          <Typography variant="body2" sx={{ fontWeight: 500, color: 'var(--color-outline)' }}>
            One-Time Password (TOTP)
          </Typography>
          {isSteam && (
            <Chip size="small" label="Steam Guard" variant="outlined" sx={{ height: 20, fontSize: '11px' }} />
          )}
          {parsedConfig && !isSteam && parsedConfig.algorithm !== 'SHA1' && (
            <Chip
              size="small"
              label={parsedConfig.algorithm}
              color={parsedConfig.algorithm === 'MD5' ? 'warning' : 'default'}
              variant="outlined"
              sx={{ height: 20, fontSize: '11px' }}
            />
          )}
          {parsedConfig && !isSteam && parsedConfig.period !== 30 && (
            <Chip size="small" label={`${parsedConfig.period}s`} variant="outlined" sx={{ height: 20, fontSize: '11px' }} />
          )}
        </Box>
        {isEditing && (totpUri || rawInput) && (
          <Button
            size="small"
            color="error"
            startIcon={<DeleteIcon fontSize="small" />}
            onClick={() => {
              setRawInput('');
              setParsedConfig(null);
              setParseError('');
              setCodeResult(null);
              onChange(undefined);
            }}
            sx={{ textTransform: 'none' }}
          >
            Remove TOTP
          </Button>
        )}
      </Box>

      {/* View Mode Live Code Card */}
      {!isEditing && (
        <Box
          sx={{
            border: '1px solid var(--color-surface-variant)',
            borderRadius: '12px',
            px: 2,
            py: 1.5,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 2,
            backgroundColor: 'rgba(103, 80, 164, 0.03)',
          }}
        >
          {parseError ? (
            <Alert severity="error" sx={{ flex: 1 }}>
              {parseError}
            </Alert>
          ) : (
            <>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, minWidth: 0 }}>
                <Box sx={{ position: 'relative', display: 'inline-flex', flexShrink: 0 }}>
                  <CircularProgress
                    variant="determinate"
                    value={progressValue}
                    size={36}
                    thickness={4}
                    color={isExpiring ? 'error' : 'primary'}
                  />
                  <Box
                    sx={{
                      top: 0,
                      left: 0,
                      bottom: 0,
                      right: 0,
                      position: 'absolute',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                    }}
                  >
                    <Typography
                      variant="caption"
                      sx={{
                        fontWeight: 600,
                        fontSize: '11px',
                        color: isExpiring ? 'error.main' : 'var(--color-on-surface)',
                      }}
                    >
                      {remaining}
                    </Typography>
                  </Box>
                </Box>
                <Box sx={{ minWidth: 0 }}>
                  <Typography
                    data-testid="totp-code-display"
                    sx={{
                      fontFamily: 'monospace',
                      fontSize: '26px',
                      fontWeight: 700,
                      letterSpacing: '0.12em',
                      color: isExpiring ? 'error.main' : 'var(--color-on-surface)',
                      lineHeight: 1.1,
                    }}
                  >
                    {codeResult?.formattedCode || '------'}
                  </Typography>
                  {codeResult?.isWeakAlgorithm && (
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, mt: 0.5 }}>
                      <WarningAmberIcon sx={{ fontSize: 14, color: 'warning.main' }} />
                      <Typography variant="caption" color="warning.main">
                        Uses legacy MD5 hash
                      </Typography>
                    </Box>
                  )}
                </Box>
              </Box>

              <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
                <Tooltip title="Copy TOTP Code">
                  <span>
                    <IconButton aria-label="Copy TOTP code" onClick={handleCopyCode} disabled={!codeResult}>
                      <CopyIcon />
                    </IconButton>
                  </span>
                </Tooltip>
                <Tooltip title="Show QR Code for Google Authenticator">
                  <IconButton aria-label="Show TOTP QR code" onClick={handleOpenQrDialog}>
                    <QrCodeIcon />
                  </IconButton>
                </Tooltip>
              </Box>
            </>
          )}
        </Box>
      )}

      {/* Edit Mode Configuration Panel */}
      {isEditing && (
        <Box
          onPaste={handlePaste}
          onDragOver={(e) => {
            if (Array.from(e.dataTransfer?.types || []).includes('Files')) {
              e.preventDefault();
              setDragOverQr(true);
            }
          }}
          onDragLeave={() => setDragOverQr(false)}
          onDrop={(e) => void handleDropQr(e)}
          sx={{
            border: dragOverQr ? '1px dashed var(--color-primary)' : '1px solid var(--color-surface-variant)',
            borderRadius: '12px',
            p: 2,
            display: 'flex',
            flexDirection: 'column',
            gap: 1.5,
            backgroundColor: dragOverQr ? 'rgba(103, 80, 164, 0.08)' : 'rgba(103, 80, 164, 0.02)',
            transition: 'border-color 150ms, background-color 150ms',
          }}
        >
          <TextField
            fullWidth
            size="small"
            label="otpauth:// URI, steam:// URI, or Base32 Secret Key"
            placeholder="otpauth://totp/... or JBSWY3DPEHPK3PXP (paste or drop a QR image)"
            value={rawInput}
            onChange={(e) => {
              void applyTotpInput(e.target.value);
            }}
            error={Boolean(parseError)}
            helperText={decodingQr ? 'Scanning image for QR code…' : parseError || undefined}
            InputProps={{
              endAdornment: (
                <InputAdornment position="end">
                  <Tooltip title="Upload QR Image">
                    <span>
                      <IconButton
                        size="small"
                        disabled={decodingQr}
                        onClick={() => fileInputRef.current?.click()}
                      >
                        {decodingQr ? <CircularProgress size={16} /> : <UploadFileIcon fontSize="small" />}
                      </IconButton>
                    </span>
                  </Tooltip>
                  <Tooltip title="Scan QR with Webcam">
                    <IconButton size="small" onClick={() => setCameraOpen(true)}>
                      <CameraAltIcon fontSize="small" />
                    </IconButton>
                  </Tooltip>
                </InputAdornment>
              ),
            }}
          />
          <input
            ref={fileInputRef}
            type="file"
            accept="image/*"
            style={{ display: 'none' }}
            onChange={handleFileChange}
          />

          {/* Live Preview in Edit Mode */}
          {codeResult && !parseError && (
            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                px: 1.5,
                py: 1,
                borderRadius: '8px',
                backgroundColor: 'rgba(103, 80, 164, 0.06)',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                <Typography variant="caption" color="text.secondary">
                  Live preview:
                </Typography>
                <Typography
                  sx={{ fontFamily: 'monospace', fontSize: '18px', fontWeight: 700, letterSpacing: '0.1em' }}
                >
                  {codeResult.formattedCode}
                </Typography>
                <Typography variant="caption" color={isExpiring ? 'error.main' : 'text.secondary'}>
                  ({remaining}s)
                </Typography>
              </Box>
              <Button
                size="small"
                variant="text"
                endIcon={showAdvanced ? <ExpandLessIcon /> : <ExpandMoreIcon />}
                onClick={() => setShowAdvanced((v) => !v)}
                sx={{ textTransform: 'none' }}
              >
                Advanced
              </Button>
            </Box>
          )}

          {parsedConfig && (
            <Collapse in={showAdvanced}>
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5, pt: 1 }}>
                <Box sx={{ display: 'flex', gap: 1.5 }}>
                  <TextField
                    size="small"
                    fullWidth
                    label="Issuer"
                    value={parsedConfig.issuer || ''}
                    onChange={(e) => void updateConfigField({ issuer: e.target.value })}
                  />
                  <TextField
                    size="small"
                    fullWidth
                    label="Account"
                    value={parsedConfig.account || ''}
                    onChange={(e) => void updateConfigField({ account: e.target.value })}
                  />
                </Box>
                <FormControlLabel
                  control={
                    <Switch
                      size="small"
                      checked={parsedConfig.encoder === 'steam'}
                      onChange={(e) =>
                        void updateConfigField({
                          encoder: e.target.checked ? 'steam' : 'default',
                          digits: e.target.checked ? 5 : 6,
                          period: 30,
                          algorithm: 'SHA1',
                        })
                      }
                    />
                  }
                  label={<Typography variant="caption">Steam Guard (5-character code)</Typography>}
                />
                {parsedConfig.encoder !== 'steam' && (
                  <Box sx={{ display: 'flex', gap: 1.5 }}>
                    <TextField
                      select
                      size="small"
                      fullWidth
                      label="Algorithm"
                      value={parsedConfig.algorithm}
                      onChange={(e) => void updateConfigField({ algorithm: e.target.value as TotpAlgorithm })}
                      sx={{ minWidth: 165 }}
                    >
                      <MenuItem value="SHA1">SHA-1 (Default)</MenuItem>
                      <MenuItem value="SHA256">SHA-256</MenuItem>
                      <MenuItem value="SHA512">SHA-512</MenuItem>
                      <MenuItem value="MD5">MD5 (Legacy)</MenuItem>
                    </TextField>
                    <TextField
                      select
                      size="small"
                      fullWidth
                      label="Digits"
                      value={parsedConfig.digits}
                      onChange={(e) => void updateConfigField({ digits: Number(e.target.value) })}
                    >
                      {[6, 7, 8].map((d) => (
                        <MenuItem key={d} value={d}>
                          {d} digits
                        </MenuItem>
                      ))}
                    </TextField>
                    <TextField
                      size="small"
                      fullWidth
                      type="number"
                      label="Period (sec)"
                      value={parsedConfig.period}
                      inputProps={{ min: 1, max: 3600 }}
                      onChange={(e) => {
                        const val = Number(e.target.value);
                        if (Number.isInteger(val) && val >= 1 && val <= 3600) {
                          void updateConfigField({ period: val });
                        }
                      }}
                    />
                  </Box>
                )}
              </Box>
            </Collapse>
          )}
        </Box>
      )}

      {/* Single-Secret QR Export Modal */}
      <Dialog open={qrDialogOpen} onClose={() => setQrDialogOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>Sync to Google Authenticator</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2 }}>
          {isSteam && (
            <Alert severity="warning" sx={{ width: '100%' }}>
              Steam Guard uses a custom 5-character alphabet that Google Authenticator does not support. Use the Steam mobile app for this code.
            </Alert>
          )}
          {parsedConfig && !isSteam && parsedConfig.period !== 30 && (
            <Alert severity="info" sx={{ width: '100%' }}>
              This entry uses a {parsedConfig.period}s period. Some authenticator apps only support 30s intervals.
            </Alert>
          )}
          {qrError ? (
            <Alert severity="error" sx={{ width: '100%' }}>
              {qrError}
            </Alert>
          ) : qrDataUrl ? (
            <Box
              sx={{
                p: 2,
                backgroundColor: '#fff',
                borderRadius: '12px',
                border: '1px solid var(--color-surface-variant)',
              }}
            >
              <img src={qrDataUrl} alt="TOTP QR Code" style={{ width: 220, height: 220, display: 'block' }} />
            </Box>
          ) : (
            <CircularProgress size={32} />
          )}
          <Typography variant="caption" color="text.secondary" textAlign="center">
            Scan this QR code with Google Authenticator (or any compatible TOTP app) so both apps stay in sync offline.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setQrDialogOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>

      {/* Webcam Scanner Modal */}
      <Dialog open={cameraOpen} onClose={() => setCameraOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>Scan TOTP QR Code</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1.5 }}>
          {cameraError ? (
            <Alert severity="error" sx={{ width: '100%' }}>
              {cameraError}
            </Alert>
          ) : (
            <>
              <video
                ref={videoRef}
                playsInline
                muted
                style={{ width: '100%', borderRadius: '12px', backgroundColor: '#000' }}
              />
              <canvas ref={canvasRef} style={{ display: 'none' }} />
              <Typography variant="caption" color="text.secondary" textAlign="center">
                Hold your QR code in front of the camera.
              </Typography>
            </>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setCameraOpen(false)}>Cancel</Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
