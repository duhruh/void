import { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Switch,
  Tab,
  Tabs,
  TextField,
  Typography,
} from '@mui/material';
import AlternateEmailIcon from '@mui/icons-material/AlternateEmailOutlined';
import AutorenewIcon from '@mui/icons-material/AutorenewOutlined';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import type { EmailMigrationPlan } from '../../main/workflows/emailMigration';
import type { RotationCoachPlan } from '../../main/workflows/rotationCoach';
import type { IncidentPanicReport } from '../../main/workflows/incidentPanic';

interface SecurityWorkflowsModalProps {
  open: boolean;
  onClose: () => void;
  vaultId?: string;
  vaultAlias?: string;
  initialTab?: number;
  onNotify?: (message: string) => void;
}

const PRIORITY_COLOR: Record<string, 'error' | 'warning' | 'info' | 'default'> = {
  critical: 'error',
  high: 'warning',
  medium: 'info',
  low: 'default',
};

export default function SecurityWorkflowsModal({
  open,
  onClose,
  vaultId,
  vaultAlias,
  initialTab = 0,
  onNotify,
}: SecurityWorkflowsModalProps) {
  const [tab, setTab] = useState(initialTab);

  // Email Migration state
  const [deprecatedTarget, setDeprecatedTarget] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [emailLoading, setEmailLoading] = useState(false);
  const [emailError, setEmailError] = useState('');
  const [emailPlan, setEmailPlan] = useState<EmailMigrationPlan | null>(null);
  const [checkedItems, setCheckedItems] = useState<Record<string, boolean>>({});

  // Rotation Coach state
  const [rotationUseAi, setRotationUseAi] = useState(false);
  const [rotationLoading, setRotationLoading] = useState(false);
  const [rotationError, setRotationError] = useState('');
  const [rotationPlan, setRotationPlan] = useState<RotationCoachPlan | null>(null);

  // Incident / Panic Mode state
  const [panicSelector, setPanicSelector] = useState('');
  const [panicConfirmArmed, setPanicConfirmArmed] = useState(false);
  const [panicLoading, setPanicLoading] = useState(false);
  const [panicError, setPanicError] = useState('');
  const [panicReport, setPanicReport] = useState<IncidentPanicReport | null>(null);

  const handleRunEmailMigration = async () => {
    if (!deprecatedTarget.trim()) {
      setEmailError('Enter a deprecated email address or domain.');
      return;
    }
    if (!window.workflows?.emailMigration) {
      setEmailError('Email migration workflow is unavailable.');
      return;
    }
    setEmailLoading(true);
    setEmailError('');
    try {
      const plan = await window.workflows.emailMigration({
        target: deprecatedTarget.trim(),
        ...(newEmail.trim() ? { newEmail: newEmail.trim() } : {}),
        ...(vaultId ? { vaultId } : {}),
      });
      setEmailPlan(plan);
      setCheckedItems({});
    } catch (err: any) {
      setEmailError(err?.message || 'Failed to build email migration plan.');
    } finally {
      setEmailLoading(false);
    }
  };

  const handleRunRotationCoach = async () => {
    if (!window.workflows?.rotationCoach) {
      setRotationError('Rotation coach workflow is unavailable.');
      return;
    }
    setRotationLoading(true);
    setRotationError('');
    try {
      const plan = await window.workflows.rotationCoach({
        ...(vaultId ? { vaultId } : {}),
        useAi: rotationUseAi,
      });
      setRotationPlan(plan);
    } catch (err: any) {
      setRotationError(err?.message || 'Failed to run rotation coach.');
    } finally {
      setRotationLoading(false);
    }
  };

  const handleRunPanic = async () => {
    if (!window.workflows?.runIncidentPanic) {
      setPanicError('Incident / Panic Mode is unavailable.');
      return;
    }
    setPanicLoading(true);
    setPanicError('');
    try {
      const report = await window.workflows.runIncidentPanic({
        ...(panicSelector.trim() ? { compromisedSelector: panicSelector.trim() } : {}),
        ...(vaultId ? { vaultId } : {}),
      });
      setPanicReport(report);
      setPanicConfirmArmed(false);
      onNotify?.(`Panic Mode complete: revoked ${report.revokedLeaseCount} broker lease(s).`);
    } catch (err: any) {
      setPanicError(err?.message || 'Failed to execute Incident / Panic Mode.');
    } finally {
      setPanicLoading(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="md"
      fullWidth
      data-testid="security-workflows-modal"
    >
      <DialogTitle sx={{ display: 'flex', flexDirection: 'column', gap: 0.25, pb: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, fontWeight: 600 }}>
          <ShieldIcon sx={{ color: 'var(--color-primary)' }} />
          <span>Security Workflows</span>
          {vaultAlias && (
            <Chip size="small" variant="outlined" label={vaultAlias} sx={{ ml: 'auto' }} />
          )}
        </Box>
        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontWeight: 400 }}>
          Guided security checklists for high-stakes tasks — plan and act safely without auto-editing your secrets.
        </Typography>
      </DialogTitle>

      <Box sx={{ borderBottom: 1, borderColor: 'divider', px: 3 }}>
        <Tabs value={tab} onChange={(_, next) => setTab(next)} aria-label="Security workflow tabs">
          <Tab
            icon={<AlternateEmailIcon fontSize="small" />}
            iconPosition="start"
            label="Email Migration"
            sx={{ textTransform: 'none' }}
          />
          <Tab
            icon={<AutorenewIcon fontSize="small" />}
            iconPosition="start"
            label="Rotation Coach"
            sx={{ textTransform: 'none' }}
          />
          <Tab
            icon={<WarningAmberIcon fontSize="small" />}
            iconPosition="start"
            label="Incident / Panic Mode"
            sx={{ textTransform: 'none' }}
          />
        </Tabs>
      </Box>

      <DialogContent sx={{ minHeight: 320, pt: 2.5 }}>
        {/* Tab 0: Email Migration */}
        {tab === 0 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Alert severity="info" sx={{ py: 0.5 }}>
              <Typography variant="caption">
                Leaving an old email or domain? Lists matching logins as a step-by-step checklist. Uses entry names/metadata without decrypting GPG vaults, and <strong>never</strong> auto-modifies secrets.
              </Typography>
            </Alert>

            <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
              <TextField
                size="small"
                label="Deprecated email or domain"
                placeholder="old@example.com or oldcorp.com"
                value={deprecatedTarget}
                onChange={(e) => setDeprecatedTarget(e.target.value)}
                sx={{ flex: 1, minWidth: 220 }}
              />
              <TextField
                size="small"
                label="New email (optional)"
                placeholder="new@example.org"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                sx={{ flex: 1, minWidth: 200 }}
              />
              <Button
                variant="contained"
                disabled={emailLoading}
                onClick={handleRunEmailMigration}
                sx={{ textTransform: 'none' }}
              >
                {emailLoading ? <CircularProgress size={16} /> : 'Build Checklist'}
              </Button>
            </Box>

            {emailError && (
              <Alert severity="error" sx={{ py: 0.5 }}>
                <Typography variant="caption">{emailError}</Typography>
              </Alert>
            )}

            {emailPlan && (
              <Box
                data-testid="email-migration-results"
                sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}
              >
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Scanned {emailPlan.totalEntriesScanned} entries · Matched{' '}
                  <strong>{emailPlan.totalMatched}</strong> ({emailPlan.matchMode} match)
                </Typography>

                {emailPlan.totalMatched === 0 ? (
                  <Alert severity="success" sx={{ py: 0.5 }}>
                    <Typography variant="caption">
                      No entries matched "{emailPlan.target}".
                    </Typography>
                  </Alert>
                ) : (
                  emailPlan.phases
                    .filter((phase) => phase.items.length > 0)
                    .map((phase) => (
                      <Box
                        key={phase.phase}
                        sx={{
                          border: '1px solid var(--color-surface-variant)',
                          borderRadius: '10px',
                          p: 1.5,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 0.75,
                        }}
                      >
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                            Phase {phase.phase}: {phase.label}
                          </Typography>
                          <Chip
                            size="small"
                            label={phase.blastRadius}
                            color={PRIORITY_COLOR[phase.blastRadius]}
                            sx={{ height: 20, fontSize: '0.68rem' }}
                          />
                        </Box>
                        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                          {phase.description}
                        </Typography>
                        {phase.items.map((item) => (
                          <FormControlLabel
                            key={item.id}
                            control={
                              <Checkbox
                                size="small"
                                checked={Boolean(checkedItems[item.id])}
                                onChange={(e) =>
                                  setCheckedItems((prev) => ({
                                    ...prev,
                                    [item.id]: e.target.checked,
                                  }))
                                }
                              />
                            }
                            label={
                              <Box>
                                <Typography variant="body2" sx={{ fontWeight: 500 }}>
                                  {item.path}{' '}
                                  <Typography
                                    component="span"
                                    variant="caption"
                                    sx={{ color: 'var(--color-outline)' }}
                                  >
                                    ({item.matchedValue})
                                  </Typography>
                                </Typography>
                                <Typography
                                  variant="caption"
                                  sx={{ color: 'var(--color-on-surface-variant)' }}
                                >
                                  {item.rationale}
                                </Typography>
                              </Box>
                            }
                          />
                        ))}
                      </Box>
                    ))
                )}
              </Box>
            )}
          </Box>
        )}

        {/* Tab 1: Rotation Coach */}
        {tab === 1 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Alert severity="info" sx={{ py: 0.5 }}>
              <Typography variant="caption">
                Prioritizes stale, reused, or classical-only secrets so you know what to rotate first. Never triggers bulk GPG/YubiKey prompts, auto-modifies entries, or sends secrets to AI.
              </Typography>
            </Alert>

            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
              <FormControlLabel
                control={
                  <Switch
                    size="small"
                    checked={rotationUseAi}
                    onChange={(e) => setRotationUseAi(e.target.checked)}
                  />
                }
                label={
                  <Typography variant="caption">
                    Optional Tier-2 AI criticality ranking (metadata only)
                  </Typography>
                }
              />
              <Button
                variant="contained"
                disabled={rotationLoading}
                onClick={handleRunRotationCoach}
                sx={{ textTransform: 'none' }}
              >
                {rotationLoading ? <CircularProgress size={16} /> : 'Analyze Rotation Priority'}
              </Button>
            </Box>

            {rotationError && (
              <Alert severity="error" sx={{ py: 0.5 }}>
                <Typography variant="caption">{rotationError}</Typography>
              </Alert>
            )}

            {rotationPlan && (
              <Box
                data-testid="rotation-coach-results"
                sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}
              >
                <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                  <Chip size="small" label={`Scanned: ${rotationPlan.summary.totalScanned}`} />
                  <Chip size="small" color="error" variant="outlined" label={`Reused: ${rotationPlan.summary.reusedEntries}`} />
                  <Chip size="small" color="warning" variant="outlined" label={`>90d: ${rotationPlan.summary.staleOver90d}`} />
                  <Chip size="small" color="error" variant="outlined" label={`>180d: ${rotationPlan.summary.staleOver180d}`} />
                  <Chip size="small" color="info" variant="outlined" label={`Classical-only: ${rotationPlan.summary.classicalOnlyCount}`} />
                </Box>

                {rotationPlan.recommendations.length === 0 ? (
                  <Alert severity="success" sx={{ py: 0.5 }}>
                    <Typography variant="caption">No credentials currently require rotation.</Typography>
                  </Alert>
                ) : (
                  rotationPlan.recommendations.map((rec) => (
                    <Box
                      key={rec.entryId}
                      sx={{
                        border: '1px solid var(--color-surface-variant)',
                        borderRadius: '10px',
                        p: 1.25,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 0.5,
                      }}
                    >
                      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {rec.path}
                        </Typography>
                        <Box sx={{ display: 'flex', gap: 0.5 }}>
                          {rec.aiRanked && <Chip size="small" label="AI ranked" sx={{ height: 20, fontSize: '0.66rem' }} />}
                          <Chip
                            size="small"
                            label={`${rec.priority} (${rec.score})`}
                            color={PRIORITY_COLOR[rec.priority]}
                            sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
                          />
                        </Box>
                      </Box>
                      {rec.reasons.map((reason, idx) => (
                        <Typography key={idx} variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                          • {reason}
                        </Typography>
                      ))}
                      {rec.aiReason && (
                        <Typography variant="caption" sx={{ color: 'var(--color-primary)', fontStyle: 'italic' }}>
                          AI note: {rec.aiReason}
                        </Typography>
                      )}
                    </Box>
                  ))
                )}
              </Box>
            )}
          </Box>
        )}

        {/* Tab 2: Incident / Panic Mode */}
        {tab === 2 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Alert severity="warning" sx={{ py: 0.5 }}>
              <Typography variant="caption">
                <strong>Deterministic emergency action (zero AI):</strong> immediately revokes 100% of active Void Broker leases, purges clipboard and in-RAM caches, lists credentials tied to the compromised device/key, and outputs a prioritized rotation checklist.
              </Typography>
            </Alert>

            <TextField
              size="small"
              fullWidth
              label="Compromised device, key ID, or recipient (optional)"
              placeholder="e.g. macbook-pro-lost or yk-5c-01"
              value={panicSelector}
              onChange={(e) => setPanicSelector(e.target.value)}
            />

            {!panicConfirmArmed ? (
              <Button
                variant="contained"
                color="error"
                startIcon={<WarningAmberIcon />}
                data-testid="panic-arm-button"
                onClick={() => setPanicConfirmArmed(true)}
                sx={{ textTransform: 'none', alignSelf: 'flex-start' }}
              >
                Trigger Incident / Panic Mode
              </Button>
            ) : (
              <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
                <Button
                  variant="contained"
                  color="error"
                  disabled={panicLoading}
                  data-testid="panic-confirm-button"
                  onClick={handleRunPanic}
                  sx={{ textTransform: 'none' }}
                >
                  {panicLoading ? <CircularProgress size={16} color="inherit" /> : 'Confirm: Revoke All Leases & Purge'}
                </Button>
                <Button
                  variant="outlined"
                  disabled={panicLoading}
                  onClick={() => setPanicConfirmArmed(false)}
                  sx={{ textTransform: 'none' }}
                >
                  Cancel
                </Button>
              </Box>
            )}

            {panicError && (
              <Alert severity="error" sx={{ py: 0.5 }}>
                <Typography variant="caption">{panicError}</Typography>
              </Alert>
            )}

            {panicReport && (
              <Box
                data-testid="incident-panic-results"
                sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}
              >
                <Alert severity="success" sx={{ py: 0.5 }}>
                  <Typography variant="caption">
                    Revoked <strong>{panicReport.revokedLeaseCount}</strong> lease(s) · Clipboard{' '}
                    {panicReport.clipboardPurged ? 'purged' : 'unchanged/unavailable'} · In-RAM caches{' '}
                    {panicReport.cachesPurged ? 'purged' : 'error'}
                  </Typography>
                </Alert>

                {panicReport.warnings.map((w, idx) => (
                  <Alert key={idx} severity="warning" sx={{ py: 0.25 }}>
                    <Typography variant="caption">{w}</Typography>
                  </Alert>
                ))}

                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  Prioritized Rotation Checklist ({panicReport.rotationChecklist.length})
                </Typography>

                {panicReport.rotationChecklist.length === 0 ? (
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    No matching credentials were linked to the active leases or selector.
                  </Typography>
                ) : (
                  panicReport.rotationChecklist.map((item) => (
                    <Box
                      key={item.entryId}
                      sx={{
                        border: '1px solid var(--color-surface-variant)',
                        borderRadius: '10px',
                        p: 1.25,
                      }}
                    >
                      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                          {item.path}
                        </Typography>
                        <Box sx={{ display: 'flex', gap: 0.5 }}>
                          {item.hadActiveLease && (
                            <Chip size="small" color="error" label="Active lease" sx={{ height: 20, fontSize: '0.66rem' }} />
                          )}
                          <Chip
                            size="small"
                            label={item.priority}
                            color={PRIORITY_COLOR[item.priority]}
                            sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
                          />
                        </Box>
                      </Box>
                      <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                        {item.action}
                      </Typography>
                    </Box>
                  ))
                )}
              </Box>
            )}
          </Box>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} variant="outlined" sx={{ textTransform: 'none' }}>
          Close
        </Button>
      </DialogActions>
    </Dialog>
  );
}
