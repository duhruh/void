import React, { useCallback, useEffect, useState } from 'react';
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
  Radio,
  RadioGroup,
  TextField,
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
import AutoFixHighIcon from '@mui/icons-material/AutoFixHighOutlined';
import DownloadIcon from '@mui/icons-material/DownloadOutlined';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import TouchAppIcon from '@mui/icons-material/TouchAppOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import UpgradeIcon from '@mui/icons-material/UpgradeOutlined';
import PsychologyIcon from '@mui/icons-material/PsychologyOutlined';
import ExpandMoreIcon from '@mui/icons-material/ExpandMoreOutlined';
import ExpandLessIcon from '@mui/icons-material/ExpandLessOutlined';
import type {
  PostureAction,
  PostureSeverity,
  SecurityPostureReport,
} from '../../main/securityPosture';
import type { CryptoAdvisorAction, CryptoAdvisorResponse } from '../../main/workflows/cryptoAdvisor';

interface SecurityPostureCardProps {
  open: boolean;
  onUpgradeToAgePq?: () => void;
  onOpenIdentityManager?: () => void;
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

function renderActionIcon(action: PostureAction) {
  switch (action.kind) {
    case 'fix-gpg-agent-ttl':
    case 'enable-pinentry-void':
      return <AutoFixHighIcon fontSize="small" />;
    case 'install-tool':
      return <DownloadIcon fontSize="small" />;
    case 'open-url':
      return <OpenInNewIcon fontSize="small" />;
    case 'set-yubikey-touch':
      return <TouchAppIcon fontSize="small" />;
    case 'open-identity-manager':
      return <KeyIcon fontSize="small" />;
    case 'upgrade-age-pq':
      return <UpgradeIcon fontSize="small" />;
    default:
      return undefined;
  }
}

export default function SecurityPostureCard({
  open,
  onUpgradeToAgePq,
  onOpenIdentityManager,
}: SecurityPostureCardProps) {
  const [report, setReport] = useState<SecurityPostureReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busyActionId, setBusyActionId] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<{
    severity: 'success' | 'error';
    message: string;
    fallbackUrl?: string;
  } | null>(null);

  // YubiKey OpenPGP Admin PIN confirmation dialog state
  const [touchDialogOpen, setTouchDialogOpen] = useState(false);
  const [touchPolicy, setTouchPolicy] = useState<'on' | 'fixed'>('on');
  const [adminPin, setAdminPin] = useState('');
  const [touchError, setTouchError] = useState('');
  const [touchSubmitting, setTouchSubmitting] = useState(false);

  // Crypto & PQ Migration Advisor state
  const [advisorOpen, setAdvisorOpen] = useState(false);
  const [advisorQuestion, setAdvisorQuestion] = useState('Should I upgrade my vault to post-quantum encryption?');
  const [advisorLoading, setAdvisorLoading] = useState(false);
  const [advisorError, setAdvisorError] = useState('');
  const [advisorResponse, setAdvisorResponse] = useState<CryptoAdvisorResponse | null>(null);

  const handleAskAdvisor = async () => {
    const q = advisorQuestion.trim();
    if (!q) {
      setAdvisorError('Enter a question about your crypto posture or VCS status.');
      return;
    }
    if (!window.workflows?.askCryptoAdvisor) {
      setAdvisorError('Crypto & PQ Advisor is unavailable.');
      return;
    }
    setAdvisorLoading(true);
    setAdvisorError('');
    try {
      const res = await window.workflows.askCryptoAdvisor({ question: q });
      setAdvisorResponse(res);
    } catch (err: any) {
      setAdvisorError(err?.message || 'Failed to query Crypto & PQ Advisor.');
    } finally {
      setAdvisorLoading(false);
    }
  };

  const handleAdvisorAction = (action: CryptoAdvisorAction) => {
    if (action.kind === 'open-migration-wizard') {
      onUpgradeToAgePq?.();
    } else if (action.kind === 'open-identity-manager') {
      onOpenIdentityManager?.();
    } else if (action.kind === 'refresh-posture') {
      runAudit();
    }
  };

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
      setActionFeedback(null);
      setTouchDialogOpen(false);
      setAdminPin('');
      setTouchError('');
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

  const handleOpenExternal = async (url: string) => {
    try {
      await window.windowControl?.openExternal(url);
    } catch {
      // Ignore external link errors silently in UI
    }
  };

  const handleRunAction = async (action: PostureAction) => {
    setActionFeedback(null);

    if (action.kind === 'open-url' && action.url) {
      await handleOpenExternal(action.url);
      return;
    }
    if (action.kind === 'upgrade-age-pq') {
      onUpgradeToAgePq?.();
      return;
    }
    if (action.kind === 'open-identity-manager') {
      onOpenIdentityManager?.();
      return;
    }
    if (action.kind === 'set-yubikey-touch') {
      setTouchPolicy('on');
      setAdminPin('');
      setTouchError('');
      setTouchDialogOpen(true);
      return;
    }

    setBusyActionId(action.id);
    try {
      if (action.kind === 'fix-gpg-agent-ttl') {
        if (!window.security?.hardenGpgAgentTtl) {
          throw new Error('Automatic GPG agent TTL update is unavailable.');
        }
        const res = await window.security.hardenGpgAgentTtl();
        if (!res.ok) {
          setActionFeedback({
            severity: 'error',
            message: res.error || 'Failed to update GPG agent PIN cache TTL.',
          });
          return;
        }
        setActionFeedback({
          severity: 'success',
          message: res.changed
            ? `Updated gpg-agent.conf (default-cache-ttl ${res.defaultCacheTtl}s, max-cache-ttl ${res.maxCacheTtl}s)${res.reloaded ? ' and reloaded gpg-agent' : ''}.`
            : 'GPG agent PIN cache TTLs are already within hardened limits.',
        });
        await runAudit();
        return;
      }

      if (action.kind === 'enable-pinentry-void') {
        if (!window.security?.enableVoidPinentry) {
          throw new Error('Automatic Void Pinentry activation is unavailable.');
        }
        const res = await window.security.enableVoidPinentry();
        if (!res.ok) {
          setActionFeedback({
            severity: 'error',
            message: res.error || 'Failed to enable pinentry-void.',
          });
          return;
        }
        setActionFeedback({
          severity: 'success',
          message: 'pinentry-void is now enabled as your default GPG passphrase prompt.',
        });
        await runAudit();
        return;
      }

      if (action.kind === 'install-tool' && action.toolId) {
        if (!window.security?.installTool) {
          throw new Error('Automatic tool installation is unavailable.');
        }
        const res = await window.security.installTool(action.toolId);
        if (!res.ok) {
          setActionFeedback({
            severity: 'error',
            message: res.error || `Failed to install ${action.toolId}.`,
            fallbackUrl: res.fallbackUrl,
          });
          return;
        }
        setActionFeedback({
          severity: 'success',
          message: res.message || `Installed ${action.toolId}.`,
        });
        await runAudit();
      }
    } catch (err: any) {
      setActionFeedback({
        severity: 'error',
        message: err?.message || 'Action failed.',
      });
    } finally {
      setBusyActionId(null);
    }
  };

  const handleCloseTouchDialog = () => {
    if (touchSubmitting) return;
    setTouchDialogOpen(false);
    setAdminPin('');
    setTouchError('');
  };

  const handleSubmitTouchPolicy = async () => {
    if (!window.security?.setYubiKeyTouchPolicy) {
      setTouchError('YubiKey touch policy update is unavailable.');
      return;
    }
    setTouchSubmitting(true);
    setTouchError('');
    try {
      const res = await window.security.setYubiKeyTouchPolicy({
        policy: touchPolicy,
        adminPin,
        slot: 'dec',
      });
      if (!res.ok) {
        setTouchError(res.error || 'Failed to update YubiKey touch policy.');
        return;
      }
      setTouchDialogOpen(false);
      setActionFeedback({
        severity: 'success',
        message: res.message || `YubiKey decrypt touch policy set to "${touchPolicy}".`,
      });
      await runAudit();
    } catch (err: any) {
      setTouchError(err?.message || 'Failed to update YubiKey touch policy.');
    } finally {
      setAdminPin('');
      setTouchSubmitting(false);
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

      {actionFeedback && (
        <Alert
          severity={actionFeedback.severity}
          onClose={() => setActionFeedback(null)}
          data-testid="posture-action-feedback"
          action={
            actionFeedback.fallbackUrl ? (
              <Button
                color="inherit"
                size="small"
                endIcon={<OpenInNewIcon fontSize="small" />}
                onClick={() => handleOpenExternal(actionFeedback.fallbackUrl!)}
                sx={{ textTransform: 'none' }}
              >
                Open Download Page
              </Button>
            ) : undefined
          }
          sx={{ py: 0.5 }}
        >
          <Typography variant="caption">{actionFeedback.message}</Typography>
        </Alert>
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
            const visibleActions = (item.actions || []).filter((action) => {
              if (action.kind === 'upgrade-age-pq' && !onUpgradeToAgePq) return false;
              if (action.kind === 'open-identity-manager' && !onOpenIdentityManager) return false;
              return true;
            });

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

                {visibleActions.length > 0 && (
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap', mt: 0.5 }}>
                    {visibleActions.map((action) => {
                      const isBusy = busyActionId === action.id;
                      const isAnotherBusy = busyActionId !== null && !isBusy;
                      return (
                        <Button
                          key={action.id}
                          size="small"
                          variant={action.variant || 'outlined'}
                          color="primary"
                          disabled={isBusy || isAnotherBusy}
                          startIcon={isBusy ? <CircularProgress size={14} /> : renderActionIcon(action)}
                          onClick={() => handleRunAction(action)}
                          sx={{ textTransform: 'none', borderRadius: '8px' }}
                        >
                          {action.label}
                        </Button>
                      );
                    })}
                  </Box>
                )}

                {visibleActions.length === 0 &&
                  item.id === 'crypto-algorithms' &&
                  item.statusLabel.startsWith('Classical') &&
                  onUpgradeToAgePq && (
                    <Box sx={{ mt: 0.5 }}>
                      <Button
                        size="small"
                        variant="outlined"
                        color="primary"
                        onClick={onUpgradeToAgePq}
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        Upgrade to Age PQ (Non-Destructive)
                      </Button>
                    </Box>
                  )}
              </Box>
            );
          })}
        </Box>
      )}

      {/* Ask Crypto & PQ Advisor drawer */}
      <Box
        data-testid="crypto-advisor-section"
        sx={{
          border: '1px solid var(--color-surface-variant)',
          borderRadius: '12px',
          backgroundColor: 'var(--color-surface)',
          overflow: 'hidden',
        }}
      >
        <Button
          fullWidth
          onClick={() => setAdvisorOpen((prev) => !prev)}
          startIcon={<PsychologyIcon fontSize="small" sx={{ color: 'var(--color-primary)' }} />}
          endIcon={advisorOpen ? <ExpandLessIcon fontSize="small" /> : <ExpandMoreIcon fontSize="small" />}
          data-testid="crypto-advisor-toggle"
          sx={{
            justifyContent: 'space-between',
            textTransform: 'none',
            fontWeight: 600,
            fontSize: '0.82rem',
            px: 1.5,
            py: 1,
            color: 'var(--color-on-surface)',
          }}
        >
          Ask Crypto &amp; PQ Advisor
        </Button>
        <Collapse in={advisorOpen}>
          <Box sx={{ px: 1.5, pb: 1.5, display: 'flex', flexDirection: 'column', gap: 1 }}>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              Answers strictly from structured health reports and VCS status — zero private keys or secret payloads.
            </Typography>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <TextField
                size="small"
                fullWidth
                label="Ask a crypto or PQ question"
                value={advisorQuestion}
                onChange={(e) => setAdvisorQuestion(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !advisorLoading) {
                    handleAskAdvisor();
                  }
                }}
              />
              <Button
                size="small"
                variant="contained"
                disabled={advisorLoading}
                onClick={handleAskAdvisor}
                sx={{ textTransform: 'none', borderRadius: '8px', flexShrink: 0 }}
              >
                {advisorLoading ? <CircularProgress size={14} /> : 'Ask'}
              </Button>
            </Box>
            {advisorError && (
              <Alert severity="error" sx={{ py: 0.25 }}>
                <Typography variant="caption">{advisorError}</Typography>
              </Alert>
            )}
            {advisorResponse && (
              <Box
                data-testid="crypto-advisor-response"
                sx={{
                  p: 1.25,
                  borderRadius: '8px',
                  backgroundColor: 'rgba(103, 80, 164, 0.05)',
                  border: '1px solid var(--color-surface-variant)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 1,
                }}
              >
                <Typography variant="caption" sx={{ whiteSpace: 'pre-wrap', color: 'var(--color-on-surface)' }}>
                  {advisorResponse.answer}
                </Typography>
                {advisorResponse.actions.length > 0 && (
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                    {advisorResponse.actions.map((action) => (
                      <Button
                        key={action.id}
                        size="small"
                        variant={action.primary ? 'contained' : 'outlined'}
                        disabled={
                          (action.kind === 'open-migration-wizard' && !onUpgradeToAgePq) ||
                          (action.kind === 'open-identity-manager' && !onOpenIdentityManager)
                        }
                        onClick={() => handleAdvisorAction(action)}
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        {action.label}
                      </Button>
                    ))}
                  </Box>
                )}
              </Box>
            )}
          </Box>
        </Collapse>
      </Box>

      <Dialog
        open={touchDialogOpen}
        onClose={handleCloseTouchDialog}
        maxWidth="xs"
        fullWidth
        data-testid="yubikey-touch-dialog"
      >
        <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
          Require YubiKey Touch on Decrypt
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
          <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
            Enter your YubiKey OpenPGP <strong>Admin PIN</strong> to enforce physical touch before decryption. Your PIN is sent only to <code>ykman</code> and is never stored or logged.
          </Typography>

          <RadioGroup
            value={touchPolicy}
            onChange={(e) => setTouchPolicy(e.target.value as 'on' | 'fixed')}
          >
            <FormControlLabel
              value="on"
              control={<Radio size="small" />}
              label={
                <Box>
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>On (recommended)</Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                    Requires touch for each decrypt; can be changed later with your Admin PIN.
                  </Typography>
                </Box>
              }
            />
            <FormControlLabel
              value="fixed"
              control={<Radio size="small" />}
              label={
                <Box>
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>Fixed (permanent)</Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                    Cannot be lowered without deleting/resetting the OpenPGP key.
                  </Typography>
                </Box>
              }
            />
          </RadioGroup>

          <TextField
            size="small"
            type="password"
            label="OpenPGP Admin PIN"
            value={adminPin}
            onChange={(e) => setAdminPin(e.target.value)}
            autoFocus
            autoComplete="off"
            disabled={touchSubmitting}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && adminPin.length >= 6 && !touchSubmitting) {
                handleSubmitTouchPolicy();
              }
            }}
          />

          {touchError && (
            <Alert severity="error" sx={{ py: 0.25 }}>
              <Typography variant="caption">{touchError}</Typography>
            </Alert>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button onClick={handleCloseTouchDialog} variant="outlined" disabled={touchSubmitting}>
            Cancel
          </Button>
          <Button
            variant="contained"
            disabled={touchSubmitting || adminPin.length < 6}
            startIcon={touchSubmitting ? <CircularProgress size={14} /> : undefined}
            onClick={handleSubmitTouchPolicy}
          >
            Apply Touch Policy
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
