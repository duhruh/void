import React, { useCallback, useEffect, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  IconButton,
  Tooltip,
  Typography,
} from '@mui/material';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import CopyIcon from '@mui/icons-material/ContentCopyOutlined';
import CheckIcon from '@mui/icons-material/CheckOutlined';
import WarningIcon from '@mui/icons-material/WarningAmberOutlined';
import ErrorIcon from '@mui/icons-material/ErrorOutlineOutlined';
import InfoIcon from '@mui/icons-material/InfoOutlined';
import type {
  PostureSeverity,
  SecurityPostureReport,
} from '../../main/securityPosture';

interface SecurityPostureCardProps {
  open: boolean;
  onUpgradeToAgePq?: () => void;
}

const OVERALL_META: Record<
  SecurityPostureReport['overallStatus'],
  { label: string; color: 'success' | 'warning' | 'error' }
> = {
  pass: { label: 'Pass', color: 'success' },
  warn: { label: 'Warn', color: 'warning' },
  risk: { label: 'Risk', color: 'error' },
};

const SEVERITY_COLOR: Record<
  PostureSeverity,
  'success' | 'warning' | 'error' | 'info'
> = {
  pass: 'success',
  warn: 'warning',
  risk: 'error',
  info: 'info',
};

function renderSeverityIcon(severity: PostureSeverity) {
  switch (severity) {
    case 'pass':
      return <CheckIcon fontSize="small" color="success" />;
    case 'warn':
      return <WarningIcon fontSize="small" color="warning" />;
    case 'risk':
      return <ErrorIcon fontSize="small" color="error" />;
    default:
      return <InfoIcon fontSize="small" color="info" />;
  }
}

export default function SecurityPostureCard({ open, onUpgradeToAgePq }: SecurityPostureCardProps) {
  const [report, setReport] = useState<SecurityPostureReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const runAudit = useCallback(async () => {
    if (!window.security?.getPostureAudit) {
      return;
    }
    setLoading(true);
    setError('');
    try {
      const next = await window.security.getPostureAudit();
      setReport(next);
    } catch (err: any) {
      setError(err?.message || 'Failed to run security posture audit.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (open) {
      runAudit();
    } else {
      setCopiedId(null);
    }
  }, [open, runAudit]);

  const handleCopyCommand = async (id: string, cmd: string) => {
    try {
      await window.clipboard.writeText(cmd, false);
      setCopiedId(id);
      setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 1500);
    } catch {
      // Ignore clipboard write errors silently in UI
    }
  };

  const overallMeta = report ? OVERALL_META[report.overallStatus] : null;

  return (
    <Box
      data-testid="security-posture-card"
      sx={{
        border: '1px solid var(--color-surface-variant)',
        borderRadius: '16px',
        p: 2,
        backgroundColor: 'rgba(103, 80, 164, 0.03)',
        display: 'flex',
        flexDirection: 'column',
        gap: 1.5,
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <ShieldIcon fontSize="small" sx={{ color: 'var(--color-primary)' }} />
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            Security Posture
          </Typography>
          {overallMeta && (
            <Chip
              size="small"
              label={overallMeta.label}
              color={overallMeta.color}
              data-testid="posture-overall-badge"
              sx={{ height: 22, fontWeight: 600, fontSize: '0.72rem' }}
            />
          )}
        </Box>
        <Button
          size="small"
          variant="outlined"
          startIcon={loading ? <CircularProgress size={14} /> : <RefreshIcon fontSize="small" />}
          disabled={loading || !window.security?.getPostureAudit}
          onClick={runAudit}
          sx={{ textTransform: 'none', borderRadius: '8px', minWidth: 'auto' }}
        >
          {loading ? 'Auditing...' : 'Refresh'}
        </Button>
      </Box>

      {error && (
        <Typography variant="caption" color="error" role="alert">
          {error}
        </Typography>
      )}

      {!report && !error && (
        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
          {loading ? 'Inspecting YubiKey, GPG agent, and vault recipients...' : 'Posture audit unavailable.'}
        </Typography>
      )}

      {report && (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
          {report.checks.map((item) => {
            const isCopied = copiedId === item.id;
            return (
              <Box
                key={item.id}
                data-testid={`posture-check-${item.id}`}
                sx={{
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '12px',
                  p: 1.25,
                  backgroundColor: 'var(--color-surface)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 0.5,
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, minWidth: 0 }}>
                    {renderSeverityIcon(item.severity)}
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {item.title}
                    </Typography>
                  </Box>
                  <Chip
                    size="small"
                    variant="outlined"
                    label={item.statusLabel}
                    color={SEVERITY_COLOR[item.severity]}
                    sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
                  />
                </Box>

                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  {item.summary}
                </Typography>

                {item.detail && (
                  <Typography
                    variant="caption"
                    sx={{
                      color: 'var(--color-outline)',
                      fontFamily: 'var(--font-mono)',
                      fontSize: '0.7rem',
                    }}
                  >
                    {item.detail}
                  </Typography>
                )}

                {item.remediationCommand && (
                  <Box
                    sx={{
                      mt: 0.5,
                      px: 1,
                      py: 0.5,
                      borderRadius: '8px',
                      border: '1px solid var(--color-surface-variant)',
                      backgroundColor: 'rgba(0, 0, 0, 0.04)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1,
                    }}
                  >
                    <Typography
                      component="code"
                      sx={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.72rem',
                        color: 'var(--color-on-surface)',
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-word',
                      }}
                    >
                      {item.remediationCommand}
                    </Typography>
                    <Tooltip title={isCopied ? 'Copied' : 'Copy command'}>
                      <IconButton
                        size="small"
                        aria-label={`Copy remediation command for ${item.title}`}
                        onClick={() => handleCopyCommand(item.id, item.remediationCommand!)}
                      >
                        {isCopied ? <CheckIcon fontSize="small" color="success" /> : <CopyIcon fontSize="small" />}
                      </IconButton>
                    </Tooltip>
                  </Box>
                )}

                {item.remediationHint && (
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontStyle: 'italic' }}>
                    {item.remediationHint}
                  </Typography>
                )}

                {item.id === 'crypto-algorithms' &&
                  item.statusLabel === 'Classical' &&
                  onUpgradeToAgePq && (
                    <Box sx={{ mt: 0.5 }}>
                      <Button
                        size="small"
                        variant="outlined"
                        color="primary"
                        onClick={onUpgradeToAgePq}
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        Upgrade to Age PQ
                      </Button>
                    </Box>
                  )}
              </Box>
            );
          })}
        </Box>
      )}
    </Box>
  );
}
