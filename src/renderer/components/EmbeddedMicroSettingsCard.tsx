import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  FormControlLabel,
  LinearProgress,
  Switch,
  Tooltip,
  Typography,
} from '@mui/material';
import DownloadIcon from '@mui/icons-material/DownloadOutlined';
import FolderOpenIcon from '@mui/icons-material/FolderOpenOutlined';
import DeleteIcon from '@mui/icons-material/DeleteOutlineOutlined';
import VerifiedIcon from '@mui/icons-material/VerifiedOutlined';
import CancelIcon from '@mui/icons-material/CloseOutlined';
import MemoryIcon from '@mui/icons-material/MemoryOutlined';
import type { AppConfig } from '../../main/config';
import type {
  MicroModelProgressEvent,
  MicroModelStatus,
} from '../../main/core/ai/modelDownloader';
import { DEFAULT_AI_CONFIG } from '../../main/core/ai/types';
import { VoidSingularity } from './motion';

export interface EmbeddedMicroSettingsCardProps {
  config: AppConfig;
  onUpdateConfig: (updater: (prev: AppConfig) => AppConfig) => Promise<void>;
  isDarkMode?: boolean;
}

const CARD_SX = {
  p: 2.5,
  borderRadius: '16px',
  border: '1px solid var(--specular-edge)',
  backgroundColor: 'var(--color-surface)',
  boxShadow: 'var(--specular-edge-highlight)',
  display: 'flex',
  flexDirection: 'column',
  gap: 1.5,
} as const;

function formatBytesMb(bytes?: number): string {
  if (!bytes || !Number.isFinite(bytes) || bytes <= 0) return '0.0 MB';
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function truncateSha256(digest?: string): string {
  if (!digest) return '';
  if (digest.length <= 16) return digest;
  return `${digest.slice(0, 8)}…${digest.slice(-8)}`;
}

export default function EmbeddedMicroSettingsCard({
  config,
  onUpdateConfig,
  isDarkMode = true,
}: EmbeddedMicroSettingsCardProps) {
  const [status, setStatus] = useState<MicroModelStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const isEnabled = Boolean(
    config.ai?.enabled &&
      config.ai?.tier1Provider === 'embedded-micro' &&
      config.ai?.embeddedMicro?.enabled
  );

  const refreshStatus = useCallback(async () => {
    if (!window.ai?.getMicroStatus) {
      setStatus({ state: 'not_installed', modelId: 'void-micro-onnx-v1' });
      return;
    }
    try {
      const next = await window.ai.getMicroStatus();
      setStatus(next);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to check micro-AI model status.');
    }
  }, []);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  useEffect(() => {
    if (!window.ai?.onMicroProgress) return;
    const unsubscribe = window.ai.onMicroProgress((event: MicroModelProgressEvent) => {
      setStatus((prev) => ({
        ...prev,
        modelId: event.modelId,
        state: event.state,
        downloadedBytes: event.downloadedBytes,
        expectedSizeBytes: event.totalBytes || prev?.expectedSizeBytes,
        progress: event.progress,
        ...(event.error ? { error: event.error } : {}),
      }));
    });
    return () => {
      unsubscribe();
    };
  }, []);

  const handleDownload = async () => {
    if (!window.ai?.downloadMicroModel) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const next = await window.ai.downloadMicroModel();
      setStatus(next);
      if (next.state === 'installed' && next.verifiedSha256) {
        await onUpdateConfig((prev) => ({
          ...prev,
          ai: {
            ...(prev.ai ?? DEFAULT_AI_CONFIG),
            embeddedMicro: {
              enabled: Boolean(prev.ai?.embeddedMicro?.enabled),
              modelId: next.modelId,
              verifiedSha256: next.verifiedSha256,
            },
          },
        }));
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (!/abort/i.test(message)) {
        setErrorMsg(message);
      }
      await refreshStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleCancel = async () => {
    if (!window.ai?.cancelMicroDownload) return;
    try {
      await window.ai.cancelMicroDownload(status?.modelId);
    } finally {
      await refreshStatus();
    }
  };

  const handleImportLocal = async () => {
    if (!window.ai?.importLocalMicroModel) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const next = await window.ai.importLocalMicroModel(undefined, status?.modelId);
      setStatus(next);
      if (next.state === 'installed' && next.verifiedSha256) {
        await onUpdateConfig((prev) => ({
          ...prev,
          ai: {
            ...(prev.ai ?? DEFAULT_AI_CONFIG),
            embeddedMicro: {
              enabled: Boolean(prev.ai?.embeddedMicro?.enabled),
              modelId: next.modelId,
              verifiedSha256: next.verifiedSha256,
            },
          },
        }));
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to import local bundle.');
      await refreshStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    if (!window.ai?.removeMicroModel) return;
    setErrorMsg(null);
    setBusy(true);
    try {
      const result = await window.ai.removeMicroModel(status?.modelId);
      setStatus(result.status);
      await onUpdateConfig((prev) => {
        const prevAi = prev.ai ?? DEFAULT_AI_CONFIG;
        return {
          ...prev,
          ai: {
            ...prevAi,
            tier1Provider:
              prevAi.tier1Provider === 'embedded-micro' ? 'disabled' : prevAi.tier1Provider,
            embeddedMicro: { enabled: false },
          },
        };
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to remove model bundle.');
    } finally {
      setBusy(false);
    }
  };

  const handleToggleEnabled = async (checked: boolean) => {
    setErrorMsg(null);
    await onUpdateConfig((prev) => {
      const prevAi = prev.ai ?? DEFAULT_AI_CONFIG;
      return {
        ...prev,
        ai: {
          ...prevAi,
          enabled: checked ? true : prevAi.enabled,
          tier1Provider: checked ? 'embedded-micro' : 'disabled',
          embeddedMicro: {
            enabled: checked,
            ...(status?.modelId ? { modelId: status.modelId } : prevAi.embeddedMicro?.modelId ? { modelId: prevAi.embeddedMicro.modelId } : {}),
            ...(status?.verifiedSha256
              ? { verifiedSha256: status.verifiedSha256 }
              : prevAi.embeddedMicro?.verifiedSha256
              ? { verifiedSha256: prevAi.embeddedMicro.verifiedSha256 }
              : {}),
          },
        },
      };
    });
  };

  const state = status?.state ?? 'not_installed';
  const progress = Math.min(1, Math.max(0, status?.progress ?? 0));
  const percent = Math.round(progress * 100);
  const totalBytes = status?.expectedSizeBytes ?? status?.sizeBytes;

  return (
    <Box sx={CARD_SX} data-testid="embedded-micro-settings-card">
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 1.5,
          flexWrap: 'wrap',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 1.25 }}>
          {state === 'downloading' ? (
            <VoidSingularity
              variant="horizon-progress"
              progress={progress}
              size={28}
              isDarkMode={isDarkMode}
              label="Downloading embedded micro-AI model"
            />
          ) : state === 'verifying' ? (
            <VoidSingularity
              variant="dual-phase-plasma"
              size={28}
              isDarkMode={isDarkMode}
              label="Verifying SHA-256 integrity"
            />
          ) : (
            <MemoryIcon sx={{ fontSize: 22, mt: 0.25, color: 'var(--color-primary)' }} />
          )}
          <Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                Embedded Micro-AI (ONNX)
              </Typography>
              <Chip
                size="small"
                label="On-Device · Zero Network"
                variant="outlined"
                sx={{ height: 20, fontSize: '11px' }}
              />
              {totalBytes ? (
                <Chip
                  size="small"
                  label={formatBytesMb(totalBytes)}
                  variant="outlined"
                  sx={{ height: 20, fontSize: '11px', fontFamily: 'var(--font-mono)' }}
                />
              ) : null}
            </Box>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              {status?.name || 'Void Micro ONNX (INT8)'}
              {status?.version ? ` v${status.version}` : ''} — Optional &lt;100 MB bundle for
              offline embeddings, Paste Guard classification, and broker intent summaries.
            </Typography>
          </Box>
        </Box>

        {state === 'installed' && (
          <Tooltip title={status?.verifiedSha256 || 'Verified SHA-256'}>
            <Chip
              size="small"
              color="success"
              icon={<VerifiedIcon fontSize="small" />}
              label={`SHA-256 Verified${status?.verifiedSha256 ? ` · ${truncateSha256(status.verifiedSha256)}` : ''}`}
              data-testid="micro-sha256-badge"
              sx={{ fontFamily: 'var(--font-mono)', fontSize: '11px' }}
            />
          </Tooltip>
        )}
      </Box>

      {(state === 'downloading' || state === 'verifying') && (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }} data-testid="micro-progress-area">
          <LinearProgress
            variant={state === 'downloading' ? 'determinate' : 'indeterminate'}
            value={percent}
            sx={{ borderRadius: 4, height: 6 }}
          />
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontFamily: 'var(--font-mono)' }}>
              {state === 'downloading'
                ? `Downloading… ${formatBytesMb(status?.downloadedBytes)} / ${formatBytesMb(totalBytes)} (${percent}%)`
                : 'Verifying SHA-256 integrity…'}
            </Typography>
            <Button
              size="small"
              variant="outlined"
              startIcon={<CancelIcon fontSize="small" />}
              onClick={handleCancel}
              sx={{ textTransform: 'none', borderRadius: '8px' }}
            >
              Cancel
            </Button>
          </Box>
        </Box>
      )}

      {state === 'corrupt' && (
        <Alert severity="error" sx={{ py: 0.5 }} data-testid="micro-corrupt-alert">
          <Typography variant="caption">
            {status?.error || 'Integrity verification failed — bundle may be tampered or incomplete.'}
          </Typography>
        </Alert>
      )}

      {errorMsg && (
        <Alert severity="error" sx={{ py: 0.5 }} onClose={() => setErrorMsg(null)}>
          <Typography variant="caption">{errorMsg}</Typography>
        </Alert>
      )}

      {state === 'installed' && (
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 1.5,
            flexWrap: 'wrap',
          }}
        >
          <FormControlLabel
            control={
              <Switch
                size="small"
                checked={isEnabled}
                onChange={(e) => {
                  void handleToggleEnabled(e.target.checked);
                }}
                inputProps={{ 'aria-label': 'Enable Embedded Micro-AI' }}
              />
            }
            label={
              <Typography variant="body2">
                {isEnabled ? 'Enabled for Tier-1 on-device AI' : 'Disabled'}
              </Typography>
            }
          />
          <Button
            size="small"
            color="error"
            variant="outlined"
            disabled={busy}
            startIcon={<DeleteIcon fontSize="small" />}
            onClick={handleRemove}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
          >
            Remove
          </Button>
        </Box>
      )}

      {(state === 'not_installed' || state === 'corrupt') && (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
          <Button
            size="small"
            variant="contained"
            disabled={busy}
            startIcon={<DownloadIcon fontSize="small" />}
            onClick={handleDownload}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
          >
            {state === 'corrupt' ? 'Re-download' : 'Download'}
          </Button>
          <Button
            size="small"
            variant="outlined"
            disabled={busy}
            startIcon={<FolderOpenIcon fontSize="small" />}
            onClick={handleImportLocal}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
          >
            Import Local Bundle
          </Button>
          {state === 'corrupt' && (
            <Button
              size="small"
              color="error"
              variant="outlined"
              disabled={busy}
              startIcon={<DeleteIcon fontSize="small" />}
              onClick={handleRemove}
              sx={{ textTransform: 'none', borderRadius: '8px' }}
            >
              Remove
            </Button>
          )}
        </Box>
      )}
    </Box>
  );
}
