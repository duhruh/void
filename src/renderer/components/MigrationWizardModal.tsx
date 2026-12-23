import React, { useCallback, useEffect, useState } from 'react';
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
  InputAdornment,
  LinearProgress,
  MenuItem,
  Step,
  StepLabel,
  Stepper,
  TextField,
  Typography,
} from '@mui/material';
import VerifiedUserIcon from '@mui/icons-material/VerifiedUserOutlined';
import WarningIcon from '@mui/icons-material/WarningAmberOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import DownloadIcon from '@mui/icons-material/DownloadOutlined';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import type {
  MigrationPreflightSummary,
  MigrationProgress,
  MigrationResult,
  VaultDescriptor,
  VcsCapabilities,
  VcsKind,
} from '../../main/core/types';
import type { InstallableToolId } from '../../main/toolInstaller';

const AGE_RELEASES_URL = 'https://github.com/FiloSottile/age/releases/latest';
const JJ_RELEASES_URL = 'https://github.com/jj-vcs/jj/releases/latest';

export interface MigrationWizardModalProps {
  open: boolean;
  onClose: () => void;
  vaults: VaultDescriptor[];
  initialSourceVaultId?: string;
  onComplete?: (targetVaultId: string, switchedDefault: boolean) => Promise<void> | void;
}

const STEPS = ['Source & Target', 'Recipients & Pre-flight', 'Migrate & Verify', 'Summary'];

const HNDL_EXPLANATION =
  'Migrating into a fresh jj/Git repository is strongly recommended over in-place migration. ' +
  'Rewriting files in an existing repository leaves classical GPG ciphertexts inside older Git history, ' +
  'which remain vulnerable to Harvest-Now-Decrypt-Later (HNDL) attacks.';

function parseRecipientLines(raw: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    if (!seen.has(line)) {
      seen.add(line);
      result.push(line);
    }
  }
  return result;
}

export default function MigrationWizardModal({
  open,
  onClose,
  vaults,
  initialSourceVaultId,
  onComplete,
}: MigrationWizardModalProps) {
  const gopassVaults = vaults.filter((v) => v.kind === 'gopass');

  const [step, setStep] = useState(0);
  const [capabilities, setCapabilities] = useState<VcsCapabilities | null>(null);
  const [sourceVaultId, setSourceVaultId] = useState('');
  const [targetKind, setTargetKind] = useState<'void-native' | 'age-git'>('void-native');
  const [targetAlias, setTargetAlias] = useState('');
  const [targetPath, setTargetPath] = useState('');
  const [vcs, setVcs] = useState<VcsKind>('jj');
  const [recipientsText, setRecipientsText] = useState('');
  const [backupConfirmed, setBackupConfirmed] = useState(false);

  const [preflight, setPreflight] = useState<MigrationPreflightSummary | null>(null);
  const [preflightLoading, setPreflightLoading] = useState(false);
  const [progress, setProgress] = useState<MigrationProgress | null>(null);
  const [result, setResult] = useState<MigrationResult | null>(null);
  const [createdVault, setCreatedVault] = useState<VaultDescriptor | null>(null);
  const [error, setError] = useState('');
  const [isMigrating, setIsMigrating] = useState(false);
  const [switching, setSwitching] = useState(false);
  const [installingTool, setInstallingTool] = useState<InstallableToolId | null>(null);

  const loadCapabilities = useCallback(() => {
    if (!window.vault?.getVcsCapabilities) {
      return;
    }
    window.vault
      .getVcsCapabilities()
      .then((caps) => {
        setCapabilities(caps);
        setVcs(caps.jjInstalled ? 'jj' : 'git');
      })
      .catch(() => {
        setVcs('git');
      });
  }, []);

  useEffect(() => {
    if (!open) {
      return;
    }
    setStep(0);
    setPreflight(null);
    setProgress(null);
    setResult(null);
    setCreatedVault(null);
    setError('');
    setIsMigrating(false);
    setBackupConfirmed(false);

    const defaultSource =
      (initialSourceVaultId && gopassVaults.some((v) => v.id === initialSourceVaultId)
        ? initialSourceVaultId
        : gopassVaults[0]?.id) || '';
    setSourceVaultId(defaultSource);
    const sourceDesc = gopassVaults.find((v) => v.id === defaultSource);
    setTargetAlias(sourceDesc ? `${sourceDesc.alias}-pq` : 'personal-pq');
    setTargetKind('void-native');
    loadCapabilities();
  }, [open, initialSourceVaultId, loadCapabilities]);

  const handleInstallTool = async (toolId: InstallableToolId, fallbackUrl: string) => {
    if (!window.security?.installTool) {
      await window.windowControl?.openExternal(fallbackUrl);
      return;
    }
    setInstallingTool(toolId);
    setError('');
    try {
      const res = await window.security.installTool(toolId);
      if (!res.ok) {
        setError(res.error || `Failed to install ${toolId}.`);
        return;
      }
      loadCapabilities();
    } catch (err: any) {
      setError(err?.message || `Failed to install ${toolId}.`);
    } finally {
      setInstallingTool(null);
    }
  };

  useEffect(() => {
    if (!open || !window.vault?.onMigrationProgress) {
      return;
    }
    const unsub = window.vault.onMigrationProgress((p) => {
      setProgress(p);
    });
    return () => {
      unsub?.();
    };
  }, [open]);

  const parsedRecipients = parseRecipientLines(recipientsText);

  const handleBrowseTarget = async () => {
    if (!window.windowControl?.selectDirectory) {
      return;
    }
    const dir = await window.windowControl.selectDirectory();
    if (dir) {
      setTargetPath(dir);
    }
  };

  const handleRunPreflight = async () => {
    if (!window.vault?.runMigrationPreflight) {
      setError('Migration pre-flight service is unavailable.');
      return;
    }
    setPreflightLoading(true);
    setError('');
    try {
      const res = await window.vault.runMigrationPreflight({
        sourceVaultId,
        targetPath: targetPath.trim(),
        targetKind,
        vcs,
        recipients: parsedRecipients,
        hasBackupRecipientConfirmed: backupConfirmed,
      });
      setPreflight(res);
    } catch (err: any) {
      setError(err?.message || 'Failed to run migration pre-flight check.');
    } finally {
      setPreflightLoading(false);
    }
  };

  const handleStartMigration = async () => {
    if (!window.vault?.runMigration) {
      setError('Migration engine is unavailable.');
      return;
    }
    setStep(2);
    setIsMigrating(true);
    setError('');
    setProgress({
      total: preflight?.sourceEntryCount || 0,
      completed: 0,
      currentPath: '',
      failed: 0,
      binaryEntries: 0,
      status: 'migrating',
    });

    try {
      const response = await window.vault.runMigration({
        sourceVaultId,
        targetAlias: targetAlias.trim(),
        targetPath: targetPath.trim(),
        targetKind,
        vcs,
        recipients: parsedRecipients,
        hasBackupRecipientConfirmed: backupConfirmed,
      });
      setResult(response.result);
      setCreatedVault(response.targetVault || null);
      setStep(3);
    } catch (err: any) {
      setError(err?.message || 'Migration failed.');
      setResult({
        ok: false,
        totalEntries: preflight?.sourceEntryCount || 0,
        migratedEntries: 0,
        binaryEntries: 0,
        verifiedParity: false,
        mismatches: [],
        cancelled: false,
        sourceDigest: '',
        targetDigest: '',
        errors: [{ id: sourceVaultId, path: '', message: err?.message || 'Migration failed.' }],
      });
      setStep(3);
    } finally {
      setIsMigrating(false);
    }
  };

  const handleCancelMigration = async () => {
    if (window.vault?.cancelMigration) {
      await window.vault.cancelMigration();
    }
  };

  const handleSwitchDefault = async () => {
    if (!createdVault) {
      onClose();
      return;
    }
    setSwitching(true);
    try {
      if (window.vault?.setDefaultVault) {
        await window.vault.setDefaultVault(createdVault.id);
      }
      await onComplete?.(createdVault.id, true);
      onClose();
    } catch (err: any) {
      setError(err?.message || 'Failed to switch default vault.');
    } finally {
      setSwitching(false);
    }
  };

  const pct =
    progress && progress.total > 0
      ? Math.min(100, Math.round((progress.completed / progress.total) * 100))
      : 0;

  return (
    <Dialog
      open={open}
      onClose={isMigrating ? undefined : onClose}
      maxWidth="md"
      fullWidth
      data-testid="migration-wizard-modal"
    >
      <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
        Upgrade GPG Vault to Age PQ
      </DialogTitle>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 1 }}>
        <Stepper activeStep={step} alternativeLabel>
          {STEPS.map((label) => (
            <Step key={label}>
              <StepLabel>{label}</StepLabel>
            </Step>
          ))}
        </Stepper>

        {error && (
          <Alert severity="error" onClose={() => setError('')}>
            {error}
          </Alert>
        )}

        {/* STEP 1: Source & Target */}
        {step === 0 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Alert
              severity="info"
              icon={<ShieldIcon fontSize="small" />}
              data-testid="hndl-explanation"
            >
              <Typography variant="caption" sx={{ display: 'block', lineHeight: 1.5 }}>
                <strong>Why a fresh repository?</strong> {HNDL_EXPLANATION}
              </Typography>
            </Alert>

            <TextField
              select
              fullWidth
              size="small"
              label="Source Vault (GPG · Classical)"
              value={sourceVaultId}
              onChange={(e) => setSourceVaultId(e.target.value)}
            >
              {gopassVaults.length === 0 ? (
                <MenuItem value="" disabled>
                  No classical GPG vaults mounted
                </MenuItem>
              ) : (
                gopassVaults.map((v) => (
                  <MenuItem key={v.id} value={v.id}>
                    {v.alias} — GPG · Classical
                  </MenuItem>
                ))
              )}
            </TextField>

            {capabilities && (!capabilities.ageAvailable || !capabilities.ageSupportsPQ) && (
              <Alert
                severity="warning"
                action={
                  <Box sx={{ display: 'flex', gap: 0.75, alignItems: 'center' }}>
                    <Button
                      size="small"
                      color="inherit"
                      variant="outlined"
                      disabled={installingTool !== null}
                      startIcon={
                        installingTool === 'age' ? (
                          <CircularProgress size={14} />
                        ) : (
                          <DownloadIcon fontSize="small" />
                        )
                      }
                      onClick={() => handleInstallTool('age', AGE_RELEASES_URL)}
                      sx={{ textTransform: 'none', borderRadius: '8px' }}
                    >
                      {capabilities.ageAvailable ? 'Upgrade age' : 'Install age'}
                    </Button>
                    <Button
                      size="small"
                      color="inherit"
                      endIcon={<OpenInNewIcon fontSize="small" />}
                      onClick={() => window.windowControl?.openExternal(AGE_RELEASES_URL)}
                      sx={{ textTransform: 'none' }}
                    >
                      Download Page
                    </Button>
                  </Box>
                }
              >
                <Typography variant="caption">
                  {capabilities.ageAvailable
                    ? `age${capabilities.ageVersion ? ` v${capabilities.ageVersion}` : ''} does not support post-quantum (age1pq1...) keys. Upgrade to age v1.3+.`
                    : 'age is required to migrate to an Age PQ vault.'}
                </Typography>
              </Alert>
            )}

            <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
              <TextField
                select
                size="small"
                label="Target Vault Format"
                value={targetKind}
                onChange={(e) => setTargetKind(e.target.value as 'void-native' | 'age-git')}
                sx={{ flex: 2, minWidth: 240 }}
              >
                <MenuItem value="void-native">Void Native (Age PQ — Recommended)</MenuItem>
                <MenuItem value="age-git">Age Git (Age PQ)</MenuItem>
              </TextField>

              <Box sx={{ flex: 1, minWidth: 160, display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                <TextField
                  select
                  size="small"
                  label="Version Control"
                  value={vcs}
                  onChange={(e) => setVcs(e.target.value as VcsKind)}
                  helperText={
                    capabilities && !capabilities.jjInstalled
                      ? 'jj not detected — falling back to git'
                      : 'Default: jj (Jujutsu)'
                  }
                >
                  <MenuItem value="jj" disabled={capabilities ? !capabilities.jjInstalled : false}>
                    jj (Jujutsu)
                  </MenuItem>
                  <MenuItem value="git">git</MenuItem>
                </TextField>
                {capabilities && !capabilities.jjInstalled && (
                  <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap' }}>
                    <Button
                      size="small"
                      variant="text"
                      disabled={installingTool !== null}
                      startIcon={
                        installingTool === 'jj' ? (
                          <CircularProgress size={12} />
                        ) : (
                          <DownloadIcon fontSize="small" />
                        )
                      }
                      onClick={() => handleInstallTool('jj', JJ_RELEASES_URL)}
                      sx={{ textTransform: 'none', py: 0, px: 0.5, fontSize: '0.72rem' }}
                    >
                      Install jj
                    </Button>
                    <Button
                      size="small"
                      variant="text"
                      endIcon={<OpenInNewIcon sx={{ fontSize: 13 }} />}
                      onClick={() => window.windowControl?.openExternal(JJ_RELEASES_URL)}
                      sx={{ textTransform: 'none', py: 0, px: 0.5, fontSize: '0.72rem' }}
                    >
                      Download jj
                    </Button>
                  </Box>
                )}
              </Box>
            </Box>

            <TextField
              size="small"
              label="New Vault Alias"
              value={targetAlias}
              onChange={(e) => setTargetAlias(e.target.value)}
              placeholder="e.g. personal-pq"
            />

            <TextField
              size="small"
              label="Fresh Repository Path"
              value={targetPath}
              onChange={(e) => setTargetPath(e.target.value)}
              placeholder="Select a new or empty directory"
              InputProps={{
                endAdornment: (
                  <InputAdornment position="end">
                    <Button
                      size="small"
                      onClick={handleBrowseTarget}
                      sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }}
                    >
                      Browse...
                    </Button>
                  </InputAdornment>
                ),
              }}
            />
          </Box>
        )}

        {/* STEP 2: Recipients & Pre-flight */}
        {step === 1 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <TextField
              multiline
              minRows={3}
              fullWidth
              size="small"
              label="Target age Recipients (one per line)"
              placeholder={'age1pq1... # Primary PQ key\nage1pq1... # Offline recovery key'}
              value={recipientsText}
              onChange={(e) => {
                setRecipientsText(e.target.value);
                setPreflight(null);
              }}
              InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '0.8rem' } }}
              helperText="Strongly recommended: add at least 2 recipients (primary + offline recovery) to prevent permanent lockout."
            />

            {parsedRecipients.length === 1 && (
              <Alert severity="warning" icon={<WarningIcon fontSize="small" />}>
                <FormControlLabel
                  control={
                    <Checkbox
                      size="small"
                      checked={backupConfirmed}
                      onChange={(e) => {
                        setBackupConfirmed(e.target.checked);
                        setPreflight(null);
                      }}
                    />
                  }
                  label={
                    <Typography variant="caption">
                      I understand single-key lockout risk and confirm I have an offline backup/recovery key.
                    </Typography>
                  }
                />
              </Alert>
            )}

            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Button
                variant="outlined"
                onClick={handleRunPreflight}
                disabled={preflightLoading || parsedRecipients.length === 0}
                sx={{ textTransform: 'none', borderRadius: '8px' }}
              >
                {preflightLoading ? 'Checking...' : 'Run Pre-flight Check'}
              </Button>
              {preflight && (
                <Chip
                  size="small"
                  data-testid="preflight-status-badge"
                  color={preflight.ok ? 'success' : 'error'}
                  label={preflight.ok ? 'Ready to Migrate' : 'Action Required'}
                />
              )}
            </Box>

            {preflight && (
              <Box
                data-testid="preflight-checks"
                sx={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 1,
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '12px',
                  p: 1.5,
                }}
              >
                {preflight.checks.map((check) => (
                  <Alert
                    key={check.id}
                    severity={
                      check.severity === 'fail'
                        ? 'error'
                        : check.severity === 'warn'
                          ? 'warning'
                          : check.severity === 'pass'
                            ? 'success'
                            : 'info'
                    }
                    sx={{ py: 0.25 }}
                  >
                    <Typography variant="caption" sx={{ display: 'block', fontWeight: 500 }}>
                      {check.message}
                    </Typography>
                  </Alert>
                ))}
              </Box>
            )}
          </Box>
        )}

        {/* STEP 3: Progress */}
        {step === 2 && (
          <Box
            data-testid="migration-progress-step"
            sx={{ display: 'flex', flexDirection: 'column', gap: 2, py: 2 }}
          >
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              {progress?.status === 'verifying'
                ? 'Verifying SHA-256 content parity...'
                : 'Migrating and re-encrypting entries strictly in RAM...'}
            </Typography>
            <LinearProgress variant="determinate" value={pct} sx={{ borderRadius: 4, height: 8 }} />
            <Box sx={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
              <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                {progress ? `${progress.completed} / ${progress.total} entries` : 'Preparing...'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                Binary: {progress?.binaryEntries ?? 0} · Failed: {progress?.failed ?? 0}
              </Typography>
            </Box>
            {progress?.currentPath && (
              <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', color: 'var(--color-on-surface-variant)' }}>
                Current: {progress.currentPath}
              </Typography>
            )}
            <Alert severity="info">
              Your original GPG vault remains completely untouched and read-only during migration.
            </Alert>
          </Box>
        )}

        {/* STEP 4: Summary */}
        {step === 3 && result && (
          <Box
            data-testid="migration-summary-step"
            sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}
          >
            {result.cancelled ? (
              <Alert severity="warning">
                Migration was cancelled. Your original GPG vault was left completely untouched.
              </Alert>
            ) : result.verifiedParity ? (
              <Alert
                severity="success"
                icon={<VerifiedUserIcon fontSize="small" />}
                data-testid="parity-verified-badge"
              >
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  SHA-256 Parity Verified — {result.migratedEntries} / {result.totalEntries} entries migrated ({result.binaryEntries} binary)
                </Typography>
              </Alert>
            ) : (
              <Alert severity="error">
                Migration completed with {result.errors.length} error(s) and {result.mismatches.length} mismatch(es). Your original GPG vault remains untouched.
              </Alert>
            )}

            {result.sourceDigest && (
              <Box
                sx={{
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '10px',
                  p: 1.5,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 0.5,
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.72rem',
                }}
              >
                <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                  Source SHA-256: {result.sourceDigest}
                </Typography>
                <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                  Target SHA-256: {result.targetDigest}
                </Typography>
              </Box>
            )}

            {result.verifiedParity && (
              <Alert severity="info">
                Your legacy GPG vault has been preserved as <strong>read-only</strong> and untouched. You can safely inspect both vaults before switching your default.
              </Alert>
            )}

            {result.errors.length > 0 && (
              <Box sx={{ maxHeight: 140, overflowY: 'auto' }}>
                {result.errors.map((e, i) => (
                  <Typography key={i} variant="caption" color="error" sx={{ display: 'block' }}>
                    {e.path || e.id}: {e.message}
                  </Typography>
                ))}
              </Box>
            )}
          </Box>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2 }}>
        {step === 0 && (
          <>
            <Button onClick={onClose} variant="outlined">
              Cancel
            </Button>
            <Button
              variant="contained"
              disabled={!sourceVaultId || !targetAlias.trim() || !targetPath.trim()}
              onClick={() => setStep(1)}
            >
              Next
            </Button>
          </>
        )}
        {step === 1 && (
          <>
            <Button onClick={() => setStep(0)} variant="outlined">
              Back
            </Button>
            <Button
              variant="contained"
              disabled={!preflight?.ok}
              onClick={handleStartMigration}
            >
              Start Migration
            </Button>
          </>
        )}
        {step === 2 && (
          <Button color="error" variant="outlined" onClick={handleCancelMigration}>
            Cancel Migration
          </Button>
        )}
        {step === 3 && (
          <>
            <Button
              onClick={async () => {
                if (createdVault) {
                  await onComplete?.(createdVault.id, false);
                }
                onClose();
              }}
              variant="outlined"
            >
              {result?.verifiedParity ? 'Keep Current Default' : 'Close'}
            </Button>
            {result?.verifiedParity && createdVault && (
              <Button
                variant="contained"
                color="primary"
                disabled={switching}
                onClick={handleSwitchDefault}
              >
                {switching ? 'Switching...' : 'Switch Default Vault'}
              </Button>
            )}
          </>
        )}
      </DialogActions>
    </Dialog>
  );
}
