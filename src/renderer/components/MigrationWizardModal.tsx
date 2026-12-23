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
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import UploadFileIcon from '@mui/icons-material/UploadFileOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlined';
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
const PLUGIN_FALLBACK_URLS: Record<string, string> = {
  'age-plugin-yubikey': 'https://github.com/str4d/age-plugin-yubikey/releases/latest',
  'age-plugin-fido2-hmac': 'https://github.com/olastor/age-plugin-fido2-hmac/releases/latest',
  'age-plugin-tpm': 'https://github.com/Foxboron/age-plugin-tpm/releases/latest',
  'age-plugin-se': 'https://github.com/remko/age-plugin-se/releases/latest',
};

interface AttachedIdentityFile {
  token: string;
  name: string;
}

function appendUniqueRecipientLine(existingText: string, recipient: string, label: string): string {
  const existingIds = new Set(
    parseRecipientLines(existingText).map((line) => line.split('#')[0].trim().toLowerCase())
  );
  if (existingIds.has(recipient.trim().toLowerCase())) {
    return existingText;
  }
  const trimmed = existingText.trimEnd();
  const entry = label ? `${recipient} # ${label}` : recipient;
  return trimmed ? `${trimmed}\n${entry}` : entry;
}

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
  const [refreshingCapabilities, setRefreshingCapabilities] = useState(false);
  const [identityFile, setIdentityFile] = useState<AttachedIdentityFile | null>(null);
  const [generatingKey, setGeneratingKey] = useState<'primary' | 'recovery' | 'attach' | null>(null);
  const [recoveryNotice, setRecoveryNotice] = useState<string>('');
  const [infoNotice, setInfoNotice] = useState<string>('');

  const releaseIdentityToken = useCallback((token?: string) => {
    if (token && window.fileTokens?.release) {
      window.fileTokens.release(token).catch(() => {});
    }
  }, []);

  const handleClose = useCallback(() => {
    if (isMigrating) {
      return;
    }
    if (identityFile?.token && !createdVault) {
      releaseIdentityToken(identityFile.token);
    }
    setIdentityFile(null);
    onClose();
  }, [isMigrating, identityFile, createdVault, releaseIdentityToken, onClose]);

  const loadCapabilities = useCallback(async () => {
    if (!window.vault?.getVcsCapabilities) {
      return;
    }
    setRefreshingCapabilities(true);
    try {
      const caps = await window.vault.getVcsCapabilities();
      setCapabilities(caps);
      setVcs(caps.jjInstalled ? 'jj' : 'git');
    } catch {
      setVcs('git');
    } finally {
      setRefreshingCapabilities(false);
    }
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
    setIdentityFile(null);
    setGeneratingKey(null);
    setRecoveryNotice('');
    setInfoNotice('');

    const defaultSource =
      (initialSourceVaultId && gopassVaults.some((v) => v.id === initialSourceVaultId)
        ? initialSourceVaultId
        : gopassVaults[0]?.id) || '';
    setSourceVaultId(defaultSource);
    const sourceDesc = gopassVaults.find((v) => v.id === defaultSource);
    setTargetAlias(sourceDesc ? `${sourceDesc.alias}-pq` : 'personal-pq');
    setTargetKind('void-native');
    void loadCapabilities();
  }, [open, initialSourceVaultId, loadCapabilities]);

  useEffect(() => {
    if (
      !open ||
      step !== 0 ||
      isMigrating ||
      installingTool !== null ||
      !capabilities ||
      (capabilities.ageAvailable && capabilities.ageSupportsPQ && capabilities.jjInstalled)
    ) {
      return;
    }
    const handleFocus = () => {
      void loadCapabilities();
    };
    window.addEventListener('focus', handleFocus);
    return () => {
      window.removeEventListener('focus', handleFocus);
    };
  }, [open, step, isMigrating, installingTool, capabilities, loadCapabilities]);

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
      setInfoNotice(res.message || `Installed ${toolId}.`);
      setPreflight(null);
      loadCapabilities();
    } catch (err: any) {
      setError(err?.message || `Failed to install ${toolId}.`);
    } finally {
      setInstallingTool(null);
    }
  };

  const handleGenerateKey = async (kind: 'primary' | 'recovery') => {
    if (!window.vault?.generateAgePqKey) {
      setError('Key generation service is unavailable. Ensure age v1.3+ is installed.');
      return;
    }
    setGeneratingKey(kind);
    setError('');
    setInfoNotice('');
    if (kind === 'recovery') {
      setRecoveryNotice('');
    }
    try {
      const res = await window.vault.generateAgePqKey({
        kind,
        vaultAlias: targetAlias.trim() || 'void',
      });
      if (res.canceled) {
        return;
      }
      if (!res.ok || !res.recipient) {
        setError(res.error || `Failed to generate ${kind} PQ key.`);
        return;
      }

      if (kind === 'primary') {
        if (identityFile?.token && identityFile.token !== res.fileToken) {
          releaseIdentityToken(identityFile.token);
        }
        if (res.fileToken && res.fileName) {
          setIdentityFile({ token: res.fileToken, name: res.fileName });
        }
        setRecipientsText((prev) =>
          appendUniqueRecipientLine(prev, res.recipient!, 'Primary PQ key')
        );
        setInfoNotice(
          `Generated primary PQ key "${res.fileName || 'primary.agekey'}", added its public recipient, and attached it for verification.`
        );
      } else {
        setRecipientsText((prev) =>
          appendUniqueRecipientLine(prev, res.recipient!, 'Offline recovery key')
        );
        setRecoveryNotice(
          `Saved Offline Recovery Kit "${res.fileName || 'offline-recovery.agekey.txt'}" and added its public recipient. ` +
            'Move this file to an offline backup (USB drive, safe, or printed copy) — Void never stores it in app config.'
        );
      }
      setPreflight(null);
    } catch (err: any) {
      setError(err?.message || `Failed to generate ${kind} PQ key.`);
    } finally {
      setGeneratingKey(null);
    }
  };

  const handleAttachExistingIdentity = async () => {
    if (!window.fileTokens?.selectFile) {
      setError('File picker is unavailable.');
      return;
    }
    setGeneratingKey('attach');
    setError('');
    setInfoNotice('');
    try {
      const selected = await window.fileTokens.selectFile();
      if (!selected) {
        return;
      }
      if (window.vault?.inspectIdentityToken) {
        const inspected = await window.vault.inspectIdentityToken(selected.token);
        if (!inspected.ok) {
          releaseIdentityToken(selected.token);
          setError(inspected.error || 'Selected file is not a valid age identity file.');
          return;
        }
        if (identityFile?.token && identityFile.token !== selected.token) {
          releaseIdentityToken(identityFile.token);
        }
        setIdentityFile({ token: selected.token, name: inspected.fileName || selected.name });
        if (inspected.derivedRecipients.length > 0) {
          setRecipientsText((prev) => {
            let next = prev;
            for (const rec of inspected.derivedRecipients) {
              next = appendUniqueRecipientLine(next, rec, `From ${inspected.fileName || selected.name}`);
            }
            return next;
          });
        }
        setInfoNotice(
          `Attached identity file "${inspected.fileName || selected.name}"` +
            (inspected.derivedRecipients.length > 0
              ? ` and added ${inspected.derivedRecipients.length} derived recipient(s).`
              : '.')
        );
      } else {
        if (identityFile?.token && identityFile.token !== selected.token) {
          releaseIdentityToken(identityFile.token);
        }
        setIdentityFile({ token: selected.token, name: selected.name });
      }
      setPreflight(null);
    } catch (err: any) {
      setError(err?.message || 'Failed to attach identity file.');
    } finally {
      setGeneratingKey(null);
    }
  };

  const handleRemoveIdentityFile = () => {
    if (identityFile?.token) {
      releaseIdentityToken(identityFile.token);
    }
    setIdentityFile(null);
    setPreflight(null);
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
        ...(identityFile?.token ? { identityFileToken: identityFile.token } : {}),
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
        ...(identityFile?.token ? { identityFileToken: identityFile.token } : {}),
      });
      if (response.result.ok && !response.result.cancelled) {
        // Token has been promoted and released by main process on successful migration.
        setIdentityFile(null);
      }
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
      onClose={isMigrating ? undefined : handleClose}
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
              severity="success"
              icon={<CheckCircleIcon fontSize="small" />}
              data-testid="migration-safety-explainer"
            >
              <Typography variant="caption" sx={{ display: 'block', fontWeight: 600, mb: 0.25 }}>
                Before you start — What happens to your data
              </Typography>
              <Typography variant="caption" component="ul" sx={{ m: 0, pl: 2, lineHeight: 1.5 }}>
                <li>
                  <strong>Your passwords are never deleted or overwritten:</strong> Void copies and re-encrypts into a brand-new empty folder; your existing GPG/gopass vault stays completely untouched (and preserved read-only inside Void).
                </li>
                <li>
                  <strong>Your YubiKey &amp; GPG keys are never touched:</strong> Void never writes to, resets, or alters your YubiKey OpenPGP setup.
                </li>
                <li>
                  <strong>Cancel anytime:</strong> Migration stages in RAM and a temporary folder that is discarded cleanly if cancelled or interrupted.
                </li>
              </Typography>
            </Alert>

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
                      disabled={refreshingCapabilities || installingTool !== null}
                      startIcon={
                        refreshingCapabilities ? (
                          <CircularProgress size={14} />
                        ) : (
                          <RefreshIcon fontSize="small" />
                        )
                      }
                      onClick={() => void loadCapabilities()}
                      sx={{ textTransform: 'none' }}
                    >
                      Refresh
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
                helperText={
                  targetKind === 'void-native'
                    ? 'Recommended: hides secret names and folder structure inside an encrypted index (index.age).'
                    : 'Stores each secret as a standard <name>.age file for direct age CLI browsing.'
                }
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
            <Alert
              severity="info"
              icon={<ShieldIcon fontSize="small" />}
              data-testid="age-keys-explainer"
            >
              <Typography variant="caption" sx={{ display: 'block', fontWeight: 600, mb: 0.25 }}>
                How Age keys work
              </Typography>
              <Typography variant="caption" component="ul" sx={{ m: 0, pl: 2, lineHeight: 1.5 }}>
                <li>
                  <strong>Recipients (<code>age1pq1...</code>)</strong> are public locks — safe to list here and store in Git/jj.
                </li>
                <li>
                  <strong>Primary Identity File</strong> is your private key on this machine — Void uses it to verify SHA-256 parity during migration and unlock your vault afterward.
                </li>
                <li>
                  <strong>Offline Recovery Key</strong> is a second backup key stored offline (USB/safe/paper) so you are never locked out.
                </li>
                <li>
                  <strong>Hardware plugins are optional:</strong> you do not need YubiKey, FIDO2, or TPM plugins to upgrade.
                </li>
              </Typography>
            </Alert>

            {capabilities && (!capabilities.ageAvailable || !capabilities.ageSupportsPQ) && (
              <Alert
                severity="warning"
                action={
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
                }
              >
                <Typography variant="caption">
                  {capabilities.ageAvailable
                    ? `age${capabilities.ageVersion ? ` v${capabilities.ageVersion}` : ''} needs an upgrade to v1.3+ for post-quantum (age1pq1...) key generation and migration.`
                    : 'Install age v1.3+ first to enable one-click PQ key generation and migration.'}
                </Typography>
              </Alert>
            )}

            <Box
              data-testid="one-click-key-setup"
              sx={{
                border: '1px solid var(--color-surface-variant)',
                borderRadius: '12px',
                p: 1.5,
                display: 'flex',
                flexDirection: 'column',
                gap: 1.25,
                backgroundColor: 'rgba(103, 80, 164, 0.025)',
              }}
            >
              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                One-Click Key Setup
              </Typography>
              <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                <Button
                  size="small"
                  variant="contained"
                  disabled={generatingKey !== null}
                  startIcon={
                    generatingKey === 'primary' ? (
                      <CircularProgress size={14} color="inherit" />
                    ) : (
                      <KeyIcon fontSize="small" />
                    )
                  }
                  onClick={() => handleGenerateKey('primary')}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  Generate Primary PQ Key
                </Button>
                <Button
                  size="small"
                  variant="outlined"
                  disabled={generatingKey !== null}
                  startIcon={
                    generatingKey === 'recovery' ? (
                      <CircularProgress size={14} />
                    ) : (
                      <ShieldIcon fontSize="small" />
                    )
                  }
                  onClick={() => handleGenerateKey('recovery')}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  Generate Offline Recovery Key
                </Button>
                <Button
                  size="small"
                  variant="outlined"
                  disabled={generatingKey !== null}
                  startIcon={
                    generatingKey === 'attach' ? (
                      <CircularProgress size={14} />
                    ) : (
                      <UploadFileIcon fontSize="small" />
                    )
                  }
                  onClick={handleAttachExistingIdentity}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  Attach Identity File
                </Button>
              </Box>

              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                {identityFile ? (
                  <Chip
                    size="small"
                    color="success"
                    variant="outlined"
                    data-testid="attached-identity-chip"
                    label={`Primary identity: ${identityFile.name}`}
                    onDelete={handleRemoveIdentityFile}
                  />
                ) : (
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    No primary identity file attached yet — generate one above or attach an existing key file.
                  </Typography>
                )}
              </Box>

              {infoNotice && (
                <Alert severity="success" onClose={() => setInfoNotice('')} sx={{ py: 0.25 }}>
                  <Typography variant="caption">{infoNotice}</Typography>
                </Alert>
              )}

              {recoveryNotice && (
                <Alert
                  severity="warning"
                  icon={<WarningIcon fontSize="small" />}
                  data-testid="recovery-key-notice"
                  onClose={() => setRecoveryNotice('')}
                  sx={{ py: 0.25 }}
                >
                  <Typography variant="caption">{recoveryNotice}</Typography>
                </Alert>
              )}
            </Box>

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
                {preflight.checks.map((check) => {
                  const toolId = check.actionToolId as InstallableToolId | undefined;
                  const fallbackUrl =
                    toolId === 'age'
                      ? AGE_RELEASES_URL
                      : toolId === 'jj'
                        ? JJ_RELEASES_URL
                        : toolId
                          ? PLUGIN_FALLBACK_URLS[toolId] || AGE_RELEASES_URL
                          : AGE_RELEASES_URL;
                  return (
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
                      action={
                        check.severity === 'fail' && toolId ? (
                          <Button
                            size="small"
                            color="inherit"
                            variant="outlined"
                            disabled={installingTool !== null}
                            startIcon={
                              installingTool === toolId ? (
                                <CircularProgress size={14} />
                              ) : (
                                <DownloadIcon fontSize="small" />
                              )
                            }
                            onClick={() => handleInstallTool(toolId, fallbackUrl)}
                            sx={{ textTransform: 'none', borderRadius: '8px', whiteSpace: 'nowrap' }}
                          >
                            {toolId === 'age' && capabilities?.ageAvailable
                              ? 'Upgrade age'
                              : `Install ${toolId}`}
                          </Button>
                        ) : undefined
                      }
                      sx={{ py: 0.25 }}
                    >
                      <Typography variant="caption" sx={{ display: 'block', fontWeight: 500 }}>
                        {check.message}
                      </Typography>
                    </Alert>
                  );
                })}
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
            <Button onClick={handleClose} variant="outlined">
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
