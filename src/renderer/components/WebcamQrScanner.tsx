import { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Box, MenuItem, TextField, Typography } from '@mui/material';
import { decodeQrFromVideoFrame } from '../utils/qrDecode';

export const PREFERRED_CAMERA_STORAGE_KEY = 'void.totp.preferredCameraId';

export interface WebcamQrScannerProps {
  active: boolean;
  onDecode: (decoded: string) => void;
  scanIntervalMs?: number;
  maxWidth?: number | string;
  helperText?: string;
}

interface VideoDeviceOption {
  deviceId: string;
  label: string;
}

function readSavedCameraId(): string {
  try {
    return window.localStorage.getItem(PREFERRED_CAMERA_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

function writeSavedCameraId(id: string | null): void {
  try {
    if (id) {
      window.localStorage.setItem(PREFERRED_CAMERA_STORAGE_KEY, id);
    } else {
      window.localStorage.removeItem(PREFERRED_CAMERA_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors (e.g., restricted environments)
  }
}

function isConstraintOrMissingDeviceError(err: unknown): boolean {
  const name = (err as { name?: string } | null)?.name;
  return name === 'OverconstrainedError' || name === 'NotFoundError';
}

function isOverconstrainedError(err: unknown): boolean {
  const name = (err as { name?: string } | null)?.name;
  return name === 'OverconstrainedError';
}

export default function WebcamQrScanner({
  active,
  onDecode,
  scanIntervalMs = 250,
  maxWidth,
  helperText,
}: WebcamQrScannerProps) {
  const [devices, setDevices] = useState<VideoDeviceOption[]>([]);
  const [requestedDeviceId, setRequestedDeviceId] = useState<string>(() => readSavedCameraId());
  const [activeDeviceId, setActiveDeviceId] = useState<string>('');
  const [cameraError, setCameraError] = useState('');

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const onDecodeRef = useRef(onDecode);
  onDecodeRef.current = onDecode;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const refreshVideoDevices = useCallback(async () => {
    if (!navigator.mediaDevices?.enumerateDevices) return;
    try {
      const all = await navigator.mediaDevices.enumerateDevices();
      if (!mountedRef.current) return;
      const videoInputs = all
        .filter((d) => d.kind === 'videoinput')
        .map((d, idx) => ({
          deviceId: d.deviceId,
          label: d.label?.trim() || `Camera ${idx + 1}`,
        }));
      setDevices(videoInputs);
    } catch {
      // Ignore enumeration failures
    }
  }, []);

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
  }, []);

  useEffect(() => {
    if (!active) {
      stopCamera();
      return;
    }

    let cancelled = false;
    setCameraError('');

    const getDefaultStream = async (): Promise<MediaStream> => {
      try {
        return await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' },
        });
      } catch (err) {
        if (isOverconstrainedError(err)) {
          return navigator.mediaDevices.getUserMedia({ video: true });
        }
        throw err;
      }
    };

    const start = async () => {
      if (!navigator.mediaDevices?.getUserMedia) {
        setCameraError('Camera access is not available in this environment.');
        return;
      }

      try {
        let stream: MediaStream;
        if (requestedDeviceId) {
          try {
            stream = await navigator.mediaDevices.getUserMedia({
              video: { deviceId: { exact: requestedDeviceId } },
            });
          } catch (err) {
            if (isConstraintOrMissingDeviceError(err)) {
              writeSavedCameraId(null);
              if (!cancelled) {
                setRequestedDeviceId('');
              }
              return;
            } else {
              throw err;
            }
          }
        } else {
          stream = await getDefaultStream();
        }

        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }

        streamRef.current = stream;

        const trackDeviceId = stream.getVideoTracks?.()[0]?.getSettings?.()?.deviceId || '';
        setActiveDeviceId(trackDeviceId);

        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          try {
            await videoRef.current.play();
          } catch (playErr: unknown) {
            const playName = (playErr as { name?: string } | null)?.name;
            if (playName !== 'AbortError') {
              throw playErr;
            }
          }
        }

        if (cancelled) return;

        await refreshVideoDevices();
        if (cancelled) return;

        scanTimerRef.current = window.setInterval(() => {
          if (!videoRef.current || !canvasRef.current) return;
          const decoded = decodeQrFromVideoFrame(videoRef.current, canvasRef.current);
          if (decoded) {
            onDecodeRef.current(decoded);
          }
        }, scanIntervalMs);
      } catch (err: unknown) {
        if (!cancelled) {
          const message = err instanceof Error ? err.message : (err as { message?: string } | null)?.message;
          setCameraError(message || 'Unable to access webcam.');
          void refreshVideoDevices();
        }
      }
    };

    void start();
    return () => {
      cancelled = true;
      stopCamera();
    };
  }, [active, requestedDeviceId, scanIntervalMs, stopCamera, refreshVideoDevices]);

  useEffect(() => {
    const mediaDevices = navigator.mediaDevices;
    if (!active || !mediaDevices?.addEventListener) return;
    const handleDeviceChange = () => {
      void refreshVideoDevices();
    };
    mediaDevices.addEventListener('devicechange', handleDeviceChange);
    return () => {
      mediaDevices.removeEventListener?.('devicechange', handleDeviceChange);
    };
  }, [active, refreshVideoDevices]);

  const selectedValue = devices.some((d) => d.deviceId === requestedDeviceId)
    ? requestedDeviceId
    : devices.some((d) => d.deviceId === activeDeviceId)
      ? activeDeviceId
      : devices[0]?.deviceId ?? '';

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1, width: '100%' }}>
      {devices.length > 0 && (
        <TextField
          select
          size="small"
          fullWidth
          label="Camera"
          value={selectedValue}
          onChange={(e) => {
            const nextId = e.target.value;
            writeSavedCameraId(nextId);
            setRequestedDeviceId(nextId);
          }}
          sx={maxWidth !== undefined ? { maxWidth } : undefined}
        >
          {devices.map((device) => (
            <MenuItem key={device.deviceId} value={device.deviceId}>
              {device.label}
            </MenuItem>
          ))}
        </TextField>
      )}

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
            style={{ width: '100%', maxWidth, borderRadius: '12px', backgroundColor: '#000' }}
          />
          <canvas ref={canvasRef} style={{ display: 'none' }} />
          {helperText && (
            <Typography variant="caption" color="text.secondary" textAlign="center">
              {helperText}
            </Typography>
          )}
        </>
      )}
    </Box>
  );
}
