import React, { useCallback, useEffect, useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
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
  Radio,
  RadioGroup,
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
import UsbIcon from '@mui/icons-material/UsbOutlined';
import SecurityIcon from '@mui/icons-material/SecurityOutlined';
import TouchAppIcon from '@mui/icons-material/TouchAppOutlined';
import ExpandMoreIcon from '@mui/icons-material/ExpandMoreOutlined';
import ComputerIcon from '@mui/icons-material/ComputerOutlined';
import TerminalIcon from '@mui/icons-material/TerminalOutlined';
import SpeedIcon from '@mui/icons-material/SpeedOutlined';
import CloudSyncIcon from '@mui/icons-material/CloudSyncOutlined';
import { useTheme } from '@mui/material/styles';
import { VoidSingularity } from './motion';
import RemoteRepoSetupPanel from './RemoteRepoSetupPanel';
import VaultReadmeOptionCard from './VaultReadmeOptionCard';
import type {
  MigrationPreflightSummary,
  MigrationProgress,
  MigrationResult,
  MigrationTouchStrategy,
  SshAuthMode,
  SshKeyInfo,
  VaultDescriptor,
  VaultReadmeStatus,
  VcsCapabilities,
  VcsKind,
  YubiKeyAgeSlotInfo,
  YubiKeyListResult,
  YubiKeyProvisionEvent,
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

type SetupMode = 'yubikey' | 'software';

interface AttachedIdentityFile {
  token: string;
  name: string;
}

interface GeneratedKeyMeta {
  recipient: string;
  fileName: string;
  locationKey?: string;
}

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

function classifyMigrationError(msg: string): 'Touch Timeout' | 'Error' {
  return /timeout|timed\s*out/i.test(msg || '') ? 'Touch Timeout' : 'Error';
}

const GENERIC_SOURCE_ALIASES = new Set(['', 'root', 'default', 'all', 'password-store']);

function suggestMigrationAlias(
  sourceAlias: string | undefined,
  existingVaults: VaultDescriptor[]
): string {
  const raw = (sourceAlias || '').trim();
  const base = GENERIC_SOURCE_ALIASES.has(raw.toLowerCase()) ? 'personal' : raw;
  const baseSlug =
    base
      .toLowerCase()
      .replace(/[^a-z0-9-_]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'personal';
  const taken = new Set<string>();
  for (const v of existingVaults) {
    if (v.id) taken.add(v.id.trim().toLowerCase());
    if (v.alias) taken.add(v.alias.trim().toLowerCase());
  }
  if (!taken.has(baseSlug)) {
    return baseSlug;
  }
  for (let i = 2; i <= 50; i += 1) {
    const candidate = `${baseSlug}-${i}`;
    if (!taken.has(candidate)) {
      return candidate;
    }
  }
  return `${baseSlug}-new`;
}

function supportsTagPqBinary(caps: VcsCapabilities | null): boolean {
  if (!caps?.ageAvailable || !caps.ageSupportsPQ) return false;
  if (!caps.ageVersion) return true;
  const m = caps.ageVersion.match(/v?(\d+)\.(\d+)/);
  if (!m) return true;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  if ((caps.ageBinary || '').toLowerCase().includes('rage')) {
    return major > 0 || minor >= 13;
  }
  return major > 1 || (major === 1 && minor >= 4);
}

export interface MigrationWizardModalProps {
  open: boolean;
  onClose: () => void;
  vaults: VaultDescriptor[];
  initialSourceVaultId?: string;
  onComplete?: (targetVaultId: string, switchedDefault: boolean) => Promise<void> | void;
}

const STEPS = ['Setup & Target', 'Guided Key Setup', 'Migrate & Verify', 'Finish & Lock Down'];

const HNDL_EXPLANATION =
  'Migrating into a fresh jj/Git repository is strongly recommended over in-place migration. ' +
  'Rewriting files in an existing repository leaves classical GPG ciphertexts inside older Git history, ' +
  'which remain vulnerable to Harvest-Now-Decrypt-Later (HNDL) attacks.';

export default function MigrationWizardModal({
  open,
  onClose,
  vaults,
  initialSourceVaultId,
  onComplete,
}: MigrationWizardModalProps) {
  const gopassVaults = vaults.filter((v) => v.kind === 'gopass');

  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [step, setStep] = useState(0);
  const [setupMode, setSetupMode] = useState<SetupMode>('yubikey');
  const [capabilities, setCapabilities] = useState<VcsCapabilities | null>(null);
  const [sourceVaultId, setSourceVaultId] = useState('');
  const [targetKind, setTargetKind] = useState<'void-native' | 'age-git'>('void-native');
  const [targetAlias, setTargetAlias] = useState('');
  const [targetPath, setTargetPath] = useState('');
  const [userCustomizedAlias, setUserCustomizedAlias] = useState(false);
  const [userCustomizedPath, setUserCustomizedPath] = useState(false);
  const [vcs, setVcs] = useState<VcsKind>('jj');
  const [recipientsText, setRecipientsText] = useState('');
  const [backupConfirmed, setBackupConfirmed] = useState(false);

  const [primaryKeyMeta, setPrimaryKeyMeta] = useState<GeneratedKeyMeta | null>(null);
  const [recoveryKeyMeta, setRecoveryKeyMeta] = useState<GeneratedKeyMeta | null>(null);
  const [identityFile, setIdentityFile] = useState<AttachedIdentityFile | null>(null);
  const [yubiKeyIdentity, setYubiKeyIdentity] = useState<AttachedIdentityFile | null>(null);
  const [yubiKeyRecipient, setYubiKeyRecipient] = useState<string>('');

  const [yubiKeyList, setYubiKeyList] = useState<YubiKeyListResult | null>(null);
  const [yubiKeyScanning, setYubiKeyScanning] = useState(false);
  const [yubiKeyBusy, setYubiKeyBusy] = useState(false);
  const [provisionEvent, setProvisionEvent] = useState<YubiKeyProvisionEvent | null>(null);
  const [provisionInput, setProvisionInput] = useState('');
  const [provisionActive, setProvisionActive] = useState(false);
  const [provisionCompletedSteps, setProvisionCompletedSteps] = useState<string[]>([]);
  const [phaseElapsedSec, setPhaseElapsedSec] = useState(0);

  const [preflight, setPreflight] = useState<MigrationPreflightSummary | null>(null);
  const [preflightLoading, setPreflightLoading] = useState(false);
  const [progress, setProgress] = useState<MigrationProgress | null>(null);
  const [result, setResult] = useState<MigrationResult | null>(null);
  const [createdVault, setCreatedVault] = useState<VaultDescriptor | null>(null);
  const [error, setError] = useState('');
  const [infoNotice, setInfoNotice] = useState('');
  const [isMigrating, setIsMigrating] = useState(false);
  const [switching, setSwitching] = useState(false);
  const [installingTool, setInstallingTool] = useState<InstallableToolId | null>(null);
  const [refreshingCapabilities, setRefreshingCapabilities] = useState(false);
  const [generatingKey, setGeneratingKey] = useState<'primary' | 'recovery' | 'attach' | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);

  const [unlockTestBusy, setUnlockTestBusy] = useState(false);
  const [unlockTestResult, setUnlockTestResult] = useState<{ ok: boolean; testedPath?: string; error?: string } | null>(null);

  const [touchStrategy, setTouchStrategy] = useState<MigrationTouchStrategy>('direct');
  const [userPickedTouchStrategy, setUserPickedTouchStrategy] = useState(false);
  const [yubikeyAdminPin, setYubikeyAdminPin] = useState('');
  const [backupGpgKey, setBackupGpgKey] = useState<AttachedIdentityFile | null>(null);
  const [selectedFolders, setSelectedFolders] = useState<string[]>([]);
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreAdminPin, setRestoreAdminPin] = useState('');
  const [restoreResult, setRestoreResult] = useState<{ ok: boolean; policy?: string; error?: string } | null>(null);
  const [partialFinalizing, setPartialFinalizing] = useState(false);
  const [discardingSession, setDiscardingSession] = useState(false);
  const [partialFinalizedNotice, setPartialFinalizedNotice] = useState<string>('');
  const [remoteUrl, setRemoteUrl] = useState('');
  const [sshAuthMode, setSshAuthMode] = useState<SshAuthMode>('void-managed');
  const [sshKey, setSshKey] = useState<SshKeyInfo | null>(null);
  const [pushAfterMigration, setPushAfterMigration] = useState(true);
  const [remoteSaveBusy, setRemoteSaveBusy] = useState(false);
  const [remoteSaveMsg, setRemoteSaveMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [writeReadmeOnMigration, setWriteReadmeOnMigration] = useState(true);
  const [setupReadmePreview, setSetupReadmePreview] = useState<VaultReadmeStatus | null>(null);
  const [finishReadmeStatus, setFinishReadmeStatus] = useState<VaultReadmeStatus | null>(null);
  const [finishReadmeBusy, setFinishReadmeBusy] = useState(false);
  const [finishReadmeMsg, setFinishReadmeMsg] = useState<{
    severity: 'success' | 'warning' | 'error' | 'info';
    text: string;
  } | null>(null);
  const [writeReadmeWithRemote, setWriteReadmeWithRemote] = useState(false);

  const releaseToken = useCallback((token: string | undefined) => {
    if (token && window.fileTokens?.release) {
      window.fileTokens.release(token).catch(() => {});
    }
  }, []);

  const handleClose = useCallback(() => {
    if (isMigrating) {
      return;
    }
    if (provisionActive) {
      void window.vault?.cancelYubiKeyProvision?.();
    }
    if (result?.retryableSessionId && !createdVault) {
      void window.vault?.discardMigrationSession?.({ sessionId: result.retryableSessionId });
    }
    if (identityFile?.token && !createdVault) {
      releaseToken(identityFile.token);
    }
    if (yubiKeyIdentity?.token && !createdVault) {
      releaseToken(yubiKeyIdentity.token);
    }
    if (backupGpgKey?.token) {
      releaseToken(backupGpgKey.token);
    }
    setIdentityFile(null);
    setYubiKeyIdentity(null);
    setBackupGpgKey(null);
    setYubikeyAdminPin('');
    setRestoreAdminPin('');
    setPartialFinalizing(false);
    setDiscardingSession(false);
    setPartialFinalizedNotice('');
    setRemoteUrl('');
    setSshAuthMode('void-managed');
    setSshKey(null);
    setPushAfterMigration(true);
    setRemoteSaveBusy(false);
    setRemoteSaveMsg(null);
    setWriteReadmeOnMigration(true);
    setSetupReadmePreview(null);
    setFinishReadmeStatus(null);
    setFinishReadmeBusy(false);
    setFinishReadmeMsg(null);
    setWriteReadmeWithRemote(false);
    setProvisionActive(false);
    setProvisionEvent(null);
    setProvisionInput('');
    setProvisionCompletedSteps([]);
    onClose();
  }, [isMigrating, provisionActive, result, identityFile, yubiKeyIdentity, backupGpgKey, createdVault, releaseToken, onClose]);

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

  const scanYubiKey = useCallback(async () => {
    if (!window.vault?.listYubiKeySlots) {
      return;
    }
    setYubiKeyScanning(true);
    try {
      const res = await window.vault.listYubiKeySlots();
      setYubiKeyList(res);
    } catch {
      setYubiKeyList({ available: false, connected: false, slots: [] });
    } finally {
      setYubiKeyScanning(false);
    }
  }, []);

  useEffect(() => {
    if (!open) {
      return;
    }
    setStep(0);
    setSetupMode('yubikey');
    setPreflight(null);
    setProgress(null);
    setResult(null);
    setCreatedVault(null);
    setError('');
    setInfoNotice('');
    setIsMigrating(false);
    setBackupConfirmed(false);
    setPrimaryKeyMeta(null);
    setRecoveryKeyMeta(null);
    setIdentityFile(null);
    setYubiKeyIdentity(null);
    setYubiKeyRecipient('');
    setYubiKeyList(null);
    setProvisionEvent(null);
    setProvisionInput('');
    setProvisionActive(false);
    setGeneratingKey(null);
    setAdvancedOpen(false);
    setUnlockTestResult(null);
    setRecipientsText('');
    setTouchStrategy('direct');
    setUserPickedTouchStrategy(false);
    setYubikeyAdminPin('');
    setBackupGpgKey(null);
    setSelectedFolders([]);
    setRestoreBusy(false);
    setRestoreAdminPin('');
    setRestoreResult(null);
    setPartialFinalizing(false);
    setDiscardingSession(false);
    setPartialFinalizedNotice('');
    setRemoteUrl('');
    setSshAuthMode('void-managed');
    setSshKey(null);
    setPushAfterMigration(true);
    setRemoteSaveBusy(false);
    setRemoteSaveMsg(null);
    setWriteReadmeOnMigration(true);
    setSetupReadmePreview(null);
    setFinishReadmeStatus(null);
    setFinishReadmeBusy(false);
    setFinishReadmeMsg(null);
    setWriteReadmeWithRemote(false);

    const defaultSource =
      (initialSourceVaultId && gopassVaults.some((v) => v.id === initialSourceVaultId)
        ? initialSourceVaultId
        : gopassVaults[0]?.id) || '';
    setSourceVaultId(defaultSource);
    const sourceDesc = gopassVaults.find((v) => v.id === defaultSource);
    setUserCustomizedAlias(false);
    setUserCustomizedPath(false);
    setTargetPath('');
    setTargetAlias(suggestMigrationAlias(sourceDesc?.alias, vaults));
    setTargetKind('void-native');
    void loadCapabilities();
  }, [open, initialSourceVaultId, loadCapabilities]);

  // Auto-fill default repository path (~/.void/vaults/<alias>) until user customizes or browses.
  useEffect(() => {
    if (!open || userCustomizedPath || !window.vault?.getDefaultVaultPath) {
      return;
    }
    let cancelled = false;
    const aliasForPath = targetAlias.trim() || 'personal';
    window.vault
      .getDefaultVaultPath(aliasForPath)
      .then((res) => {
        if (!cancelled && res?.path) {
          setTargetPath(res.path);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [open, targetAlias, userCustomizedPath]);

  useEffect(() => {
    if (open && step === 1 && setupMode === 'yubikey') {
      void scanYubiKey();
    }
  }, [open, step, setupMode, scanYubiKey]);

  useEffect(() => {
    if (!open || step !== 3 || !createdVault || !window.vault?.getReadmeStatus) {
      return;
    }
    let cancelled = false;
    window.vault
      .getReadmeStatus(createdVault.id)
      .then((status) => {
        if (cancelled) return;
        setFinishReadmeStatus(status);
        setWriteReadmeWithRemote(!status.exists);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [open, step, createdVault?.id]);

  useEffect(() => {
    if (!open || !window.vault?.onYubiKeyProvisionEvent) {
      return;
    }
    const unsub = window.vault.onYubiKeyProvisionEvent((ev) => {
      setProvisionEvent(ev);
      if (ev.type === 'completed') {
        setProvisionActive(false);
        setProvisionInput('');
        setYubiKeyRecipient(ev.recipient);
        if (ev.fileToken) {
          setYubiKeyIdentity((prev) => {
            if (prev?.token && prev.token !== ev.fileToken) {
              releaseToken(prev.token);
            }
            return { token: ev.fileToken!, name: ev.fileName };
          });
        }
        setRecipientsText((prev) =>
          appendUniqueRecipientLine(prev, ev.recipient, 'YubiKey PQ (Daily Unlock)')
        );
        setInfoNotice(`Connected YubiKey PQ key (${ev.fileName}) as your daily unlock key.`);
        setPreflight(null);
        void scanYubiKey();
      } else if (ev.type === 'cancelled' || ev.type === 'error') {
        setProvisionActive(false);
        setProvisionInput('');
      }
    });
    return () => {
      unsub?.();
    };
  }, [open, releaseToken, scanYubiKey]);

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

  const yubikeyPluginInstalled = Boolean(
    capabilities?.plugins?.some((p) => p.name === 'yubikey' && p.available)
  );
  const ageNeedsUpgradeForMode = Boolean(
    capabilities &&
      (!capabilities.ageAvailable ||
        !capabilities.ageSupportsPQ ||
        (setupMode === 'yubikey' && !supportsTagPqBinary(capabilities)))
  );

  useEffect(() => {
    if (
      !open ||
      isMigrating ||
      installingTool !== null ||
      !capabilities ||
      (!ageNeedsUpgradeForMode && capabilities.jjInstalled && (setupMode !== 'yubikey' || yubikeyPluginInstalled))
    ) {
      return;
    }
    const handleFocus = () => {
      void loadCapabilities();
      if (step === 1 && setupMode === 'yubikey') {
        void scanYubiKey();
      }
    };
    window.addEventListener('focus', handleFocus);
    return () => {
      window.removeEventListener('focus', handleFocus);
    };
  }, [open, step, setupMode, isMigrating, installingTool, capabilities, ageNeedsUpgradeForMode, yubikeyPluginInstalled, loadCapabilities, scanYubiKey]);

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
      await loadCapabilities();
      if (toolId === 'age-plugin-yubikey') {
        void scanYubiKey();
      }
    } catch (err: any) {
      setError(err?.message || `Failed to install ${toolId}.`);
    } finally {
      setInstallingTool(null);
    }
  };

  const handleGenerateKey = async (kind: 'primary' | 'recovery') => {
    if (!window.vault?.generateAgePqKey) {
      setError('Key generation service is unavailable. Ensure age v1.4+ is installed.');
      return;
    }
    setGeneratingKey(kind);
    setError('');
    setInfoNotice('');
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
          releaseToken(identityFile.token);
        }
        if (res.fileToken && res.fileName) {
          setIdentityFile({ token: res.fileToken, name: res.fileName });
        }
        setPrimaryKeyMeta({
          recipient: res.recipient,
          fileName: res.fileName || 'primary.agekey',
          locationKey: res.locationKey,
        });
        const label = setupMode === 'yubikey' ? 'USB #1 Primary PQ backup' : 'Primary PQ key';
        setRecipientsText((prev) => appendUniqueRecipientLine(prev, res.recipient!, label));
        setInfoNotice(
          setupMode === 'yubikey'
            ? `Saved "${res.fileName || 'primary.agekey'}" to USB #1. Leave it plugged in for Step 3 verification.`
            : `Generated primary PQ key "${res.fileName || 'primary.agekey'}" and attached it for verification.`
        );
      } else {
        setRecoveryKeyMeta({
          recipient: res.recipient,
          fileName: res.fileName || 'offline-recovery.agekey.txt',
          locationKey: res.locationKey,
        });
        const label = setupMode === 'yubikey' ? 'USB #2 Offline recovery' : 'Offline recovery key';
        setRecipientsText((prev) => appendUniqueRecipientLine(prev, res.recipient!, label));
        setInfoNotice(
          `Saved Offline Recovery Kit "${res.fileName || 'offline-recovery.agekey.txt'}". Store this separately from your primary key.`
        );
      }
      setPreflight(null);
    } catch (err: any) {
      setError(err?.message || `Failed to generate ${kind} PQ key.`);
    } finally {
      setGeneratingKey(null);
    }
  };

  const handleUseExistingYubiKeySlot = async (slot: YubiKeyAgeSlotInfo) => {
    if (!window.vault?.useExistingYubiKeySlot) {
      return;
    }
    setYubiKeyBusy(true);
    setError('');
    try {
      const res = await window.vault.useExistingYubiKeySlot({
        serial: slot.serial,
        slot: slot.slot,
        recipient: slot.recipient,
      });
      if (!res.ok || !res.recipient) {
        setError(res.error || 'Failed to connect existing YubiKey slot.');
        return;
      }
      if (yubiKeyIdentity?.token && yubiKeyIdentity.token !== res.fileToken) {
        releaseToken(yubiKeyIdentity.token);
      }
      if (res.fileToken && res.fileName) {
        setYubiKeyIdentity({ token: res.fileToken, name: res.fileName });
      }
      setYubiKeyRecipient(res.recipient);
      setRecipientsText((prev) =>
        appendUniqueRecipientLine(prev, res.recipient!, `YubiKey PQ (Slot ${slot.slot || 'PQ'})`)
      );
      setInfoNotice(`Connected YubiKey PQ slot (${res.fileName || slot.slot}) as your daily unlock key.`);
      setPreflight(null);
    } catch (err: any) {
      setError(err?.message || 'Failed to connect YubiKey slot.');
    } finally {
      setYubiKeyBusy(false);
    }
  };

  const handleStartYubiKeyProvision = async () => {
    if (!window.vault?.startYubiKeyProvision) {
      setError('In-app YubiKey setup is unavailable.');
      return;
    }
    setError('');
    setProvisionInput('');
    setProvisionCompletedSteps([]);
    setProvisionEvent({ type: 'status', message: 'Starting YubiKey PQ key setup…' });
    setProvisionActive(true);
    const res = await window.vault.startYubiKeyProvision({
      name: `${targetAlias.trim() || 'Void'} PQ`,
    });
    if (!res.ok) {
      setProvisionActive(false);
      setProvisionEvent({
        type: 'error',
        message: res.error || 'Could not start YubiKey setup.',
      });
    }
  };

  const handleProvisionRespond = async (value: string) => {
    if (!window.vault?.respondYubiKeyProvision) return;
    const stepLabel =
      provisionEvent?.type === 'prompt-pin'
        ? 'PIV PIN submitted'
        : provisionEvent?.type === 'prompt-puk'
          ? 'Factory PUK submitted'
          : provisionEvent?.type === 'prompt-new-pin'
            ? 'New PIN submitted'
            : provisionEvent?.type === 'prompt-repeat-pin'
              ? 'New PIN confirmed'
              : null;
    if (stepLabel) {
      setProvisionCompletedSteps((prev) =>
        prev.includes(stepLabel) ? prev : [...prev, stepLabel]
      );
    }
    await window.vault.respondYubiKeyProvision(value);
    setProvisionInput('');
    setProvisionEvent({ type: 'status', message: 'Waiting for YubiKey…' });
  };

  const handleCancelProvision = async () => {
    await window.vault?.cancelYubiKeyProvision?.();
    setProvisionActive(false);
    setProvisionInput('');
    setProvisionCompletedSteps([]);
  };

  const handleTerminalFallback = async () => {
    await window.vault?.launchYubiKeyTerminalFallback?.({
      name: `${targetAlias.trim() || 'Void'} PQ`,
    });
    setInfoNotice(
      'Opened Terminal fallback. Complete the YubiKey prompt there, then click Refresh here to detect your new slot.'
    );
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
          releaseToken(selected.token);
          setError(inspected.error || 'Selected file is not a valid age identity file.');
          return;
        }
        if (identityFile?.token && identityFile.token !== selected.token) {
          releaseToken(identityFile.token);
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
        setInfoNotice(`Attached identity file "${inspected.fileName || selected.name}".`);
      } else {
        if (identityFile?.token && identityFile.token !== selected.token) {
          releaseToken(identityFile.token);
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

  const parsedRecipients = parseRecipientLines(recipientsText);
  const sameUsbLocation = Boolean(
    setupMode === 'yubikey' &&
      primaryKeyMeta?.locationKey &&
      recoveryKeyMeta?.locationKey &&
      primaryKeyMeta.locationKey === recoveryKeyMeta.locationKey
  );

  const handleRunPreflight = useCallback(async () => {
    if (!window.vault?.runMigrationPreflight || !sourceVaultId || !targetPath.trim()) {
      return;
    }
    const recipients = parseRecipientLines(recipientsText);
    if (recipients.length === 0) {
      setPreflight(null);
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
        recipients,
        hasBackupRecipientConfirmed: backupConfirmed,
        ...(identityFile?.token ? { identityFileToken: identityFile.token } : {}),
      });
      setPreflight(res);
      if (res.sourceTouchAssessment && !userPickedTouchStrategy) {
        setTouchStrategy(res.sourceTouchAssessment.recommendedStrategy);
      }
    } catch (err: any) {
      setError(err?.message || 'Failed to run migration pre-flight check.');
    } finally {
      setPreflightLoading(false);
    }
  }, [sourceVaultId, targetPath, targetKind, vcs, recipientsText, backupConfirmed, identityFile, userPickedTouchStrategy]);

  // Automatically re-run pre-flight in Step 2 whenever key setup inputs change.
  useEffect(() => {
    if (!open || step !== 1 || parsedRecipients.length === 0) {
      return;
    }
    const timer = setTimeout(() => {
      void handleRunPreflight();
    }, 150);
    return () => clearTimeout(timer);
  }, [open, step, recipientsText, identityFile, backupConfirmed, sourceVaultId, targetPath, targetKind, vcs]);

  const handleBrowseTarget = async () => {
    if (!window.windowControl?.selectDirectory) {
      return;
    }
    const dir = await window.windowControl.selectDirectory();
    if (dir) {
      setUserCustomizedPath(true);
      setTargetPath(dir);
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
        ...(setupMode === 'yubikey' && yubiKeyIdentity?.token
          ? { postMigrationIdentityFileToken: yubiKeyIdentity.token }
          : {}),
        ...(showSourceAccelerationCard ? { touchStrategy } : {}),
        ...(showSourceAccelerationCard && touchStrategy === 'auto-cache' && yubikeyAdminPin
          ? { yubikeyAdminPin }
          : {}),
        ...(showSourceAccelerationCard && touchStrategy === 'backup-key' && backupGpgKey?.token
          ? { backupGpgKeyToken: backupGpgKey.token }
          : {}),
        ...(selectedFolders.length > 0 ? { folderPrefixes: selectedFolders } : {}),
        ...(remoteUrl.trim()
          ? {
              remoteUrl: remoteUrl.trim(),
              sshAuthMode,
              ...(sshAuthMode === 'void-managed' && sshKey?.keyPath
                ? { sshKeyPath: sshKey.keyPath }
                : {}),
              pushAfterMigration,
            }
          : {}),
        ...(writeReadmeOnMigration ? { writeReadme: true, overwriteReadme: true } : {}),
      });
      if (response.result.ok && !response.result.cancelled) {
        setIdentityFile(null);
      }
      setBackupGpgKey(null);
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
      setYubikeyAdminPin('');
      setIsMigrating(false);
    }
  };

  const handleAttachBackupGpgKey = async () => {
    if (!window.fileTokens?.selectFile) {
      setError('File picker is unavailable.');
      return;
    }
    setError('');
    try {
      const selected = await window.fileTokens.selectFile();
      if (!selected) return;
      if (backupGpgKey?.token && backupGpgKey.token !== selected.token) {
        releaseToken(backupGpgKey.token);
      }
      setBackupGpgKey({ token: selected.token, name: selected.name });
      setInfoNotice(`Attached offline GPG backup key "${selected.name}" (will run in an isolated ephemeral GNUPGHOME and wipe immediately after).`);
    } catch (err: any) {
      setError(err?.message || 'Failed to attach offline GPG backup key.');
    }
  };

  const handleRestoreYubiKeyTouch = async () => {
    if (!window.vault?.restoreMigrationYubiKeyTouch) return;
    setRestoreBusy(true);
    setRestoreResult(null);
    try {
      const res = await window.vault.restoreMigrationYubiKeyTouch(
        restoreAdminPin ? { adminPin: restoreAdminPin } : undefined
      );
      setRestoreResult(res);
      if (res.ok) {
        setRestoreAdminPin('');
      }
    } catch (err: any) {
      setRestoreResult({ ok: false, error: err?.message || 'Failed to restore YubiKey touch policy.' });
    } finally {
      setRestoreBusy(false);
    }
  };

  const handleCancelMigration = async () => {
    await window.vault?.cancelMigration?.();
  };

  const handleRetryFailedEntries = async () => {
    const sessionId = result?.retryableSessionId;
    if (!sessionId || !window.vault?.retryFailedMigrationEntries) return;
    const failedCount = result.errors.length + result.mismatches.length;
    setStep(2);
    setIsMigrating(true);
    setError('');
    setPartialFinalizedNotice('');
    setProgress({
      total: failedCount,
      completed: 0,
      currentPath: '',
      failed: 0,
      binaryEntries: 0,
      status: 'migrating',
      phase: 'Retrying failed entries…',
      phaseKind: 'decrypting',
    });
    try {
      const response = await window.vault.retryFailedMigrationEntries({ sessionId });
      if (response.result.ok && !response.result.cancelled) {
        setIdentityFile(null);
      }
      setResult(response.result);
      setCreatedVault(response.targetVault || null);
      setStep(3);
    } catch (err: any) {
      setError(err?.message || 'Failed to retry migration entries.');
      setStep(3);
    } finally {
      setIsMigrating(false);
    }
  };

  const handleFinalizePartial = async () => {
    const sessionId = result?.retryableSessionId;
    if (!sessionId || !window.vault?.finalizePartialMigration) return;
    setPartialFinalizing(true);
    setError('');
    try {
      const res = await window.vault.finalizePartialMigration({ sessionId });
      if (res.ok) {
        setCreatedVault(res.targetVault || null);
        setResult((prev) =>
          prev
            ? {
                ...prev,
                retryableSessionId: undefined,
                targetCommitted: true,
              }
            : prev
        );
        setPartialFinalizedNotice(
          `Committed ${res.migratedEntries} of ${res.totalEntries} migrated entries. Any skipped entries remain safe and untouched inside your read-only legacy GPG vault.`
        );
      }
    } catch (err: any) {
      setError(err?.message || 'Failed to commit partial migration.');
    } finally {
      setPartialFinalizing(false);
    }
  };

  const handleDiscardSession = async () => {
    const sessionId = result?.retryableSessionId;
    setDiscardingSession(true);
    try {
      if (sessionId && window.vault?.discardMigrationSession) {
        await window.vault.discardMigrationSession({ sessionId });
      }
      setResult((prev) => (prev ? { ...prev, retryableSessionId: undefined } : prev));
      handleClose();
    } finally {
      setDiscardingSession(false);
    }
  };

  const handleTestYubiKeyUnlock = async () => {
    if (!createdVault || !window.vault?.testUnlock) return;
    setUnlockTestBusy(true);
    setUnlockTestResult(null);
    try {
      const res = await window.vault.testUnlock(createdVault.id);
      setUnlockTestResult(res);
    } catch (err: any) {
      setUnlockTestResult({
        ok: false,
        error: err?.message || 'YubiKey unlock test failed.',
      });
    } finally {
      setUnlockTestBusy(false);
    }
  };

  const handleSaveMigrationRemoteNow = async () => {
    if (!createdVault || !window.vault?.setRemote || !remoteUrl.trim()) return;
    setRemoteSaveBusy(true);
    setRemoteSaveMsg(null);
    try {
      const res = await window.vault.setRemote({
        vaultId: createdVault.id,
        remoteUrl: remoteUrl.trim(),
        sshAuthMode,
        ...(sshAuthMode === 'void-managed' && sshKey?.keyPath
          ? { sshKeyPath: sshKey.keyPath }
          : {}),
        pushNow: true,
        ...(writeReadmeWithRemote
          ? {
              writeReadme: true,
              ...(finishReadmeStatus?.exists ? { overwriteReadme: true } : {}),
            }
          : {}),
      });
      setCreatedVault(res.vault);
      if (res.readmeWritten && window.vault.getReadmeStatus) {
        window.vault
          .getReadmeStatus(createdVault.id)
          .then((status) => setFinishReadmeStatus(status))
          .catch(() => {});
      }
      if (res.syncError) {
        setRemoteSaveMsg({ ok: false, text: `Remote saved, but push failed: ${res.syncError}` });
      } else {
        setRemoteSaveMsg({
          ok: true,
          text: res.readmeWritten
            ? 'Remote connected, README.md written, and pushed successfully.'
            : 'Remote connected and pushed successfully.',
        });
      }
    } catch (err: any) {
      setRemoteSaveMsg({ ok: false, text: err?.message || 'Failed to connect remote repository.' });
    } finally {
      setRemoteSaveBusy(false);
    }
  };

  const handleWriteMigrationReadmeNow = async (options: { overwrite: boolean; syncAfter: boolean }) => {
    if (!createdVault || !window.vault?.writeReadme) return;
    setFinishReadmeBusy(true);
    setFinishReadmeMsg(null);
    try {
      const res = await window.vault.writeReadme({
        vaultId: createdVault.id,
        overwrite: options.overwrite,
        commit: true,
        syncAfter: options.syncAfter,
      });
      if (window.vault.getReadmeStatus) {
        const updated = await window.vault.getReadmeStatus(createdVault.id).catch(() => null);
        if (updated) {
          setFinishReadmeStatus(updated);
          setWriteReadmeWithRemote(false);
        }
      }
      if (res.syncError) {
        setFinishReadmeMsg({ severity: 'warning', text: `README.md written, but sync failed: ${res.syncError}` });
      } else if (res.commitError) {
        setFinishReadmeMsg({ severity: 'warning', text: `README.md written, but commit failed: ${res.commitError}` });
      } else if (res.written) {
        setFinishReadmeMsg({
          severity: 'success',
          text: options.syncAfter
            ? `README.md ${res.overwrote ? 'overwritten' : 'written'} and synced.`
            : `README.md ${res.overwrote ? 'overwritten' : 'written'} at vault root${res.committed ? ' and committed' : ''}.`,
        });
      } else if (res.skippedExisting) {
        setFinishReadmeMsg({ severity: 'info', text: 'Existing README.md was kept unchanged.' });
      }
    } catch (err: any) {
      setFinishReadmeMsg({ severity: 'error', text: err?.message || 'Failed to write README.md.' });
    } finally {
      setFinishReadmeBusy(false);
    }
  };

  const handleSwitchDefault = async () => {
    if (!createdVault) {
      onClose();
      return;
    }
    setSwitching(true);
    try {
      await window.vault?.setDefaultVault?.(createdVault.id);
      await onComplete?.(createdVault.id, true);
      onClose();
    } catch (err: any) {
      setError(err?.message || 'Failed to switch default vault.');
    } finally {
      setSwitching(false);
    }
  };

  const pqSlots = (yubiKeyList?.slots || []).filter((s) => s.isPostQuantum);
  const classicalOnlySlots = (yubiKeyList?.slots || []).filter((s) => !s.isPostQuantum);
  const yubikeyStepComplete = Boolean(yubiKeyRecipient && yubiKeyIdentity);
  const sourceTouchAssessment = preflight?.sourceTouchAssessment;
  const showSourceAccelerationCard = Boolean(
    sourceTouchAssessment?.hardwareCardDetected &&
      sourceTouchAssessment.entryCount > 5 &&
      sourceTouchAssessment.decPolicy !== 'off'
  );
  const accelerationSatisfied =
    !showSourceAccelerationCard ||
    sourceTouchAssessment?.decPolicy === 'cached' ||
    sourceTouchAssessment?.decPolicy === 'cached-fixed' ||
    touchStrategy === 'manual-tap' ||
    touchStrategy === 'direct' ||
    (touchStrategy === 'auto-cache' &&
      (!sourceTouchAssessment?.ykmanAvailable || yubikeyAdminPin.length >= 6)) ||
    (touchStrategy === 'backup-key' && Boolean(backupGpgKey?.token));
  const canStartMigration = Boolean(
    preflight?.ok &&
      (setupMode === 'software' || yubikeyStepComplete || advancedOpen) &&
      accelerationSatisfied
  );

  // Reset and tick elapsed timer while migrating so large files visibly show activity.
  useEffect(() => {
    if (!open || step !== 2 || !isMigrating) {
      setPhaseElapsedSec(0);
      return;
    }
    setPhaseElapsedSec(0);
    const id = setInterval(() => {
      setPhaseElapsedSec((s) => s + 1);
    }, 1000);
    return () => clearInterval(id);
  }, [open, step, isMigrating, progress?.currentPath, progress?.phase]);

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

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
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

        {/* STEP 1: Setup Mode & Target Vault */}
        {step === 0 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 1 }}>
                How do you want to unlock your vault?
              </Typography>
              <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 1.5 }}>
                <Box
                  role="button"
                  tabIndex={0}
                  data-testid="setup-mode-yubikey"
                  aria-pressed={setupMode === 'yubikey'}
                  onClick={() => setSetupMode('yubikey')}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSetupMode('yubikey');
                    }
                  }}
                  sx={{
                    p: 1.5,
                    borderRadius: '12px',
                    cursor: 'pointer',
                    border:
                      setupMode === 'yubikey'
                        ? '2px solid var(--color-primary)'
                        : '1px solid var(--color-surface-variant)',
                    backgroundColor:
                      setupMode === 'yubikey' ? 'rgba(103, 80, 164, 0.06)' : 'transparent',
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, mb: 0.5 }}>
                    <SecurityIcon fontSize="small" color={setupMode === 'yubikey' ? 'primary' : 'inherit'} />
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      With YubiKey
                    </Typography>
                    <Chip size="small" color="primary" label="Recommended" sx={{ height: 18, fontSize: '0.65rem' }} />
                  </Box>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', display: 'block', lineHeight: 1.4 }}>
                    Daily unlocks require your physical YubiKey (<code>age1tagpq1...</code>). Two offline PQ recovery keys live on separate USB drives — zero private keys left on this PC.
                  </Typography>
                </Box>

                <Box
                  role="button"
                  tabIndex={0}
                  data-testid="setup-mode-software"
                  aria-pressed={setupMode === 'software'}
                  onClick={() => setSetupMode('software')}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSetupMode('software');
                    }
                  }}
                  sx={{
                    p: 1.5,
                    borderRadius: '12px',
                    cursor: 'pointer',
                    border:
                      setupMode === 'software'
                        ? '2px solid var(--color-primary)'
                        : '1px solid var(--color-surface-variant)',
                    backgroundColor:
                      setupMode === 'software' ? 'rgba(103, 80, 164, 0.06)' : 'transparent',
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, mb: 0.5 }}>
                    <ComputerIcon fontSize="small" color={setupMode === 'software' ? 'primary' : 'inherit'} />
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      Without YubiKey
                    </Typography>
                  </Box>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', display: 'block', lineHeight: 1.4 }}>
                    Saves a hybrid PQ key (<code>age1pq1...</code>) on this PC plus an offline recovery key on a USB drive or safe. Best if you don&apos;t have a YubiKey.
                  </Typography>
                </Box>
              </Box>
            </Box>

            <Alert
              severity="success"
              icon={<CheckCircleIcon fontSize="small" />}
              data-testid="migration-safety-explainer"
            >
              <Typography variant="caption" sx={{ display: 'block', lineHeight: 1.45 }}>
                <strong>100% Non-Destructive:</strong> Your existing GPG/gopass vault is <strong>never deleted or overwritten</strong> (kept read-only in Void), and your YubiKey OpenPGP keys are <strong>never deleted or modified</strong>.
              </Typography>
            </Alert>

            <Alert
              severity="info"
              icon={<ShieldIcon fontSize="small" />}
              data-testid="hndl-explanation"
            >
              <Typography variant="caption" sx={{ display: 'block', lineHeight: 1.45 }}>
                <strong>Why a fresh repository?</strong> {HNDL_EXPLANATION}
              </Typography>
            </Alert>

            {capabilities && (ageNeedsUpgradeForMode || (setupMode === 'yubikey' && !yubikeyPluginInstalled)) && (
              <Alert
                severity="warning"
                action={
                  <Box sx={{ display: 'flex', gap: 0.75, alignItems: 'center', flexWrap: 'wrap' }}>
                    {ageNeedsUpgradeForMode && (
                      <Button
                        size="small"
                        color="inherit"
                        variant="outlined"
                        disabled={installingTool !== null}
                        startIcon={installingTool === 'age' ? <CircularProgress size={14} /> : <DownloadIcon fontSize="small" />}
                        onClick={() => handleInstallTool('age', AGE_RELEASES_URL)}
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        {capabilities.ageAvailable ? 'Upgrade age' : 'Install age'}
                      </Button>
                    )}
                    {setupMode === 'yubikey' && !yubikeyPluginInstalled && (
                      <Button
                        size="small"
                        color="inherit"
                        variant="outlined"
                        disabled={installingTool !== null}
                        startIcon={
                          installingTool === 'age-plugin-yubikey' ? (
                            <CircularProgress size={14} />
                          ) : (
                            <DownloadIcon fontSize="small" />
                          )
                        }
                        onClick={() =>
                          handleInstallTool('age-plugin-yubikey', PLUGIN_FALLBACK_URLS['age-plugin-yubikey'])
                        }
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        Install age-plugin-yubikey
                      </Button>
                    )}
                    <Button
                      size="small"
                      color="inherit"
                      disabled={refreshingCapabilities || installingTool !== null}
                      startIcon={refreshingCapabilities ? <CircularProgress size={14} /> : <RefreshIcon fontSize="small" />}
                      onClick={() => void loadCapabilities()}
                      sx={{ textTransform: 'none' }}
                    >
                      Refresh
                    </Button>
                  </Box>
                }
              >
                <Typography variant="caption">
                  {ageNeedsUpgradeForMode
                    ? capabilities.ageAvailable
                      ? `age${capabilities.ageVersion ? ` v${capabilities.ageVersion}` : ''} needs an upgrade to v1.4+ for full hybrid PQ (age1pq1... & age1tagpq1...) support.`
                      : 'age v1.4+ is required to migrate to an Age PQ vault.'
                    : 'Install age-plugin-yubikey so Void can connect your YubiKey.'}
                </Typography>
              </Alert>
            )}

            <TextField
              select
              fullWidth
              size="small"
              label="Source Vault (GPG · Classical)"
              value={sourceVaultId}
              onChange={(e) => {
                const nextId = e.target.value;
                setSourceVaultId(nextId);
                if (!userCustomizedAlias) {
                  const nextSrc = gopassVaults.find((v) => v.id === nextId);
                  setTargetAlias(suggestMigrationAlias(nextSrc?.alias, vaults));
                }
              }}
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
                      startIcon={installingTool === 'jj' ? <CircularProgress size={12} /> : <DownloadIcon fontSize="small" />}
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
              onChange={(e) => {
                setUserCustomizedAlias(true);
                setTargetAlias(e.target.value);
              }}
              placeholder="e.g. personal"
            />

            <TextField
              size="small"
              label="Fresh Repository Path"
              value={targetPath}
              onChange={(e) => {
                setUserCustomizedPath(true);
                setTargetPath(e.target.value);
              }}
              placeholder="~/.void/vaults/personal (or click Browse...)"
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

            {window.vault?.testRemote && (
              <Accordion
                disableGutters
                elevation={0}
                sx={{
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '10px !important',
                  '&:before': { display: 'none' },
                }}
              >
                <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <CloudSyncIcon fontSize="small" color="primary" />
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>
                      Remote Sync Repository (Optional)
                    </Typography>
                    {remoteUrl.trim() && (
                      <Chip size="small" color="success" variant="outlined" label="Configured" sx={{ height: 18, fontSize: '0.64rem' }} />
                    )}
                  </Box>
                </AccordionSummary>
                <AccordionDetails sx={{ display: 'flex', flexDirection: 'column', gap: 1.5, pt: 0 }}>
                  <RemoteRepoSetupPanel
                    remoteUrl={remoteUrl}
                    onRemoteUrlChange={setRemoteUrl}
                    sshAuthMode={sshAuthMode}
                    onSshAuthModeChange={setSshAuthMode}
                    sshKey={sshKey}
                    onSshKeyChange={setSshKey}
                    keyId={targetAlias.trim() || 'migrated-vault'}
                    keyLabel={`Void Vault (${targetAlias.trim() || 'migrated-vault'})`}
                    testIdPrefix="migration-remote"
                  />
                  {remoteUrl.trim() && (
                    <FormControlLabel
                      control={
                        <Checkbox
                          size="small"
                          checked={pushAfterMigration}
                          onChange={(e) => setPushAfterMigration(e.target.checked)}
                        />
                      }
                      label={<Typography variant="body2">Push migrated vault to remote after parity passes</Typography>}
                    />
                  )}
                </AccordionDetails>
              </Accordion>
            )}

            <VaultReadmeOptionCard
              mode="checkbox"
              checked={writeReadmeOnMigration}
              onCheckedChange={setWriteReadmeOnMigration}
              readmeExists={Boolean(setupReadmePreview?.exists)}
              readmeIsVoidManaged={Boolean(setupReadmePreview?.isVoidManaged)}
              isNested={Boolean(setupReadmePreview?.isNested)}
              relativeSubdir={setupReadmePreview?.relativeSubdir}
              previewMarkdown={setupReadmePreview?.previewMarkdown}
              onLoadPreview={
                window.vault?.previewReadme
                  ? async () => {
                      const status = await window.vault!.previewReadme!({
                        alias: targetAlias.trim() || 'personal',
                        kind: targetKind,
                        vcs,
                        path: targetPath.trim() || undefined,
                        remoteUrl: remoteUrl.trim() || null,
                      });
                      setSetupReadmePreview(status);
                      return status.previewMarkdown;
                    }
                  : undefined
              }
              testIdPrefix="migration-setup-readme"
            />
          </Box>
        )}

        {/* STEP 2: Guided Key Setup Checklist */}
        {step === 1 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            {infoNotice && (
              <Alert severity="success" onClose={() => setInfoNotice('')} sx={{ py: 0.25 }}>
                <Typography variant="caption">{infoNotice}</Typography>
              </Alert>
            )}

            {/* CARD 1: Primary PQ Key (USB #1 or local) */}
            <Box
              data-testid="step-card-primary"
              sx={{
                border: identityFile ? '1px solid rgba(46, 125, 50, 0.45)' : '1px solid var(--color-surface-variant)',
                borderRadius: '12px',
                p: 1.5,
                display: 'flex',
                flexDirection: 'column',
                gap: 1,
                backgroundColor: identityFile ? 'rgba(46, 125, 50, 0.03)' : 'transparent',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                  {identityFile ? <CheckCircleIcon fontSize="small" color="success" /> : <UsbIcon fontSize="small" color="primary" />}
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {setupMode === 'yubikey' ? '1. USB Drive #1 — Primary PQ Key' : '1. Primary PQ Key (This Machine)'}
                  </Typography>
                </Box>
                {identityFile && (
                  <Chip size="small" color="success" variant="outlined" label={identityFile.name} data-testid="attached-identity-chip" />
                )}
              </Box>
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.45 }}>
                {setupMode === 'yubikey'
                  ? 'Insert USB Drive #1 and save your primary hybrid PQ key (age1pq1...) there. Leave it plugged in during Step 3 so Void can verify every migrated entry quickly — you will unplug it and store it offline in Step 4.'
                  : 'Generate a hybrid Post-Quantum key (age1pq1...) on this machine. Void will use it to verify SHA-256 parity and unlock your vault.'}
              </Typography>
              <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                <Button
                  size="small"
                  variant={identityFile ? 'outlined' : 'contained'}
                  disabled={generatingKey !== null}
                  startIcon={generatingKey === 'primary' ? <CircularProgress size={14} color="inherit" /> : <KeyIcon fontSize="small" />}
                  onClick={() => handleGenerateKey('primary')}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  {setupMode === 'yubikey' ? 'Generate Primary PQ Key on USB #1' : 'Generate Primary PQ Key'}
                </Button>
              </Box>
            </Box>

            {/* CARD 2: Offline Recovery Key (USB #2) */}
            <Box
              data-testid="step-card-recovery"
              sx={{
                border: recoveryKeyMeta ? '1px solid rgba(46, 125, 50, 0.45)' : '1px solid var(--color-surface-variant)',
                borderRadius: '12px',
                p: 1.5,
                display: 'flex',
                flexDirection: 'column',
                gap: 1,
                backgroundColor: recoveryKeyMeta ? 'rgba(46, 125, 50, 0.03)' : 'transparent',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                  {recoveryKeyMeta ? <CheckCircleIcon fontSize="small" color="success" /> : <ShieldIcon fontSize="small" color="primary" />}
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {setupMode === 'yubikey' ? '2. USB Drive #2 — Offline Recovery Key' : '2. Offline Recovery Key (USB Drive / Safe)'}
                  </Typography>
                </Box>
                {recoveryKeyMeta && (
                  <Chip size="small" color="success" variant="outlined" label={recoveryKeyMeta.fileName} />
                )}
              </Box>
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.45 }}>
                {setupMode === 'yubikey'
                  ? 'Insert a second, different USB drive and save your Offline Recovery Kit there. Void never stores this file in app config.'
                  : 'Save a second backup key to a USB drive, safe, or printed copy so losing your computer never locks you out.'}
              </Typography>
              {sameUsbLocation && (
                <Alert severity="warning" icon={<WarningIcon fontSize="small" />} data-testid="same-usb-warning" sx={{ py: 0.25 }}>
                  <Typography variant="caption">
                    This looks like the same drive/folder as USB #1. For best practice, copy your recovery kit onto a separate physical USB drive.
                  </Typography>
                </Alert>
              )}
              <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                <Button
                  size="small"
                  variant={recoveryKeyMeta ? 'outlined' : identityFile ? 'contained' : 'outlined'}
                  disabled={generatingKey !== null}
                  startIcon={generatingKey === 'recovery' ? <CircularProgress size={14} /> : <ShieldIcon fontSize="small" />}
                  onClick={() => handleGenerateKey('recovery')}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  {setupMode === 'yubikey' ? 'Generate Recovery Key on USB #2' : 'Generate Offline Recovery Key'}
                </Button>
              </Box>
            </Box>

            {/* CARD 3: YubiKey Setup (With-YubiKey Mode) */}
            {setupMode === 'yubikey' && (
              <Box
                data-testid="step-card-yubikey"
                sx={{
                  border: yubikeyStepComplete
                    ? '1px solid rgba(46, 125, 50, 0.45)'
                    : '1px solid var(--color-surface-variant)',
                  borderRadius: '12px',
                  p: 1.5,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 1,
                  backgroundColor: yubikeyStepComplete ? 'rgba(46, 125, 50, 0.03)' : 'transparent',
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, flexWrap: 'wrap' }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                    {yubikeyStepComplete ? (
                      <CheckCircleIcon fontSize="small" color="success" />
                    ) : (
                      <SecurityIcon fontSize="small" color="primary" />
                    )}
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      3. Connect Your YubiKey (age1tagpq1...)
                    </Typography>
                  </Box>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                    {yubikeyStepComplete && (
                      <Chip size="small" color="success" variant="outlined" label="Connected" data-testid="yubikey-connected-chip" />
                    )}
                    <Button
                      size="small"
                      disabled={yubiKeyScanning || provisionActive}
                      startIcon={yubiKeyScanning ? <CircularProgress size={12} /> : <RefreshIcon fontSize="small" />}
                      onClick={() => void scanYubiKey()}
                      sx={{ textTransform: 'none', minWidth: 'auto', px: 1 }}
                    >
                      Refresh
                    </Button>
                  </Box>
                </Box>

                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.45 }}>
                  Plug in your YubiKey. Void sets up a hybrid PQ key on your YubiKey&apos;s PIV applet (completely separate from GPG/OpenPGP) — no terminal required.
                </Typography>

                {/* Inline invisible PTY prompt UI */}
                {provisionEvent && !yubikeyStepComplete && (
                  <Box
                    data-testid="yubikey-provision-ui"
                    sx={{
                      border: '1px solid var(--color-surface-variant)',
                      borderRadius: '10px',
                      p: 1.25,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 1,
                      backgroundColor: 'rgba(103, 80, 164, 0.04)',
                    }}
                  >
                    {provisionCompletedSteps.length > 0 && (
                      <Box
                        data-testid="yubikey-provision-progress"
                        sx={{ display: 'flex', flexDirection: 'column', gap: 0.25 }}
                      >
                        {provisionCompletedSteps.map((stepLabel) => (
                          <Box key={stepLabel} sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
                            <CheckCircleIcon sx={{ fontSize: 14 }} color="success" />
                            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                              {stepLabel}
                            </Typography>
                          </Box>
                        ))}
                      </Box>
                    )}

                    {provisionEvent.type === 'status' && (
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                        <CircularProgress size={16} />
                        <Typography variant="caption">{provisionEvent.message}</Typography>
                      </Box>
                    )}

                    {(provisionEvent.type === 'prompt-pin' ||
                      provisionEvent.type === 'prompt-new-pin' ||
                      provisionEvent.type === 'prompt-repeat-pin' ||
                      provisionEvent.type === 'prompt-puk') && (
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                        <Typography variant="caption" sx={{ fontWeight: 600 }}>
                          {provisionEvent.message}
                        </Typography>
                        {provisionEvent.detail ? (
                          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.4 }}>
                            {provisionEvent.detail}
                          </Typography>
                        ) : provisionEvent.type === 'prompt-pin' && provisionEvent.mentionsDefaultPin ? (
                          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                            Tip: A brand-new YubiKey PIV PIN defaults to <code>123456</code>.
                          </Typography>
                        ) : provisionEvent.type === 'prompt-puk' && provisionEvent.mentionsDefaultPuk ? (
                          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                            Tip: The factory default PIV PUK is <code>12345678</code>.
                          </Typography>
                        ) : null}
                        <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
                          <TextField
                            size="small"
                            type="password"
                            autoFocus
                            autoComplete="off"
                            label={
                              provisionEvent.type === 'prompt-new-pin'
                                ? 'New PIV PIN'
                                : provisionEvent.type === 'prompt-repeat-pin'
                                  ? 'Confirm New PIN'
                                  : provisionEvent.type === 'prompt-puk'
                                    ? 'PUK'
                                    : 'YubiKey PIV PIN'
                            }
                            value={provisionInput}
                            onChange={(e) => setProvisionInput(e.target.value)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' && provisionInput.length > 0) {
                                void handleProvisionRespond(provisionInput);
                              }
                            }}
                            sx={{ flex: 1 }}
                          />
                          <Button
                            size="small"
                            variant="contained"
                            disabled={provisionInput.length === 0}
                            onClick={() => void handleProvisionRespond(provisionInput)}
                            sx={{ textTransform: 'none', borderRadius: '8px' }}
                          >
                            Continue
                          </Button>
                          <Button
                            size="small"
                            variant="text"
                            onClick={() => void handleCancelProvision()}
                            sx={{ textTransform: 'none' }}
                          >
                            Cancel
                          </Button>
                        </Box>
                      </Box>
                    )}

                    {provisionEvent.type === 'prompt-confirm' && (
                      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, flexWrap: 'wrap' }}>
                        <Typography variant="caption" sx={{ fontWeight: 600 }}>
                          {provisionEvent.message}
                        </Typography>
                        <Box sx={{ display: 'flex', gap: 0.75 }}>
                          <Button
                            size="small"
                            variant="contained"
                            onClick={() => void handleProvisionRespond('y')}
                            sx={{ textTransform: 'none' }}
                          >
                            Yes
                          </Button>
                          <Button
                            size="small"
                            variant="outlined"
                            onClick={() => void handleProvisionRespond('n')}
                            sx={{ textTransform: 'none' }}
                          >
                            No
                          </Button>
                        </Box>
                      </Box>
                    )}

                    {provisionEvent.type === 'prompt-touch' && (
                      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
                          <Box
                            sx={{
                              position: 'relative',
                              width: 44,
                              height: 44,
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'center',
                              flexShrink: 0,
                            }}
                          >
                            <VoidSingularity
                              variant="singularity-pulse"
                              size={44}
                              isDarkMode={isDarkMode}
                              label="Waiting for YubiKey touch"
                            />
                            <TouchAppIcon
                              sx={{
                                position: 'absolute',
                                fontSize: 20,
                                color: '#f59e0b',
                                pointerEvents: 'none',
                              }}
                            />
                          </Box>
                          <Typography variant="body2" sx={{ fontWeight: 600 }}>
                            {provisionEvent.message}
                          </Typography>
                        </Box>
                        <Button size="small" variant="text" onClick={() => void handleCancelProvision()} sx={{ textTransform: 'none' }}>
                          Cancel
                        </Button>
                      </Box>
                    )}

                    {provisionEvent.type === 'error' && (
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                        <Alert severity="error" sx={{ py: 0.25 }}>
                          <Typography variant="caption">{provisionEvent.message}</Typography>
                        </Alert>
                        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                          <Button
                            size="small"
                            variant="contained"
                            onClick={() => void handleStartYubiKeyProvision()}
                            sx={{ textTransform: 'none', borderRadius: '8px' }}
                          >
                            Retry In-App Setup
                          </Button>
                          <Button
                            size="small"
                            variant="outlined"
                            startIcon={<TerminalIcon fontSize="small" />}
                            onClick={() => void handleTerminalFallback()}
                            sx={{ textTransform: 'none', borderRadius: '8px' }}
                          >
                            Run in Terminal instead (Fallback)
                          </Button>
                        </Box>
                      </Box>
                    )}
                  </Box>
                )}

                {!provisionActive && !yubikeyStepComplete && (
                  <>
                    {yubiKeyList && !yubiKeyList.available && (
                      <Alert
                        severity="warning"
                        action={
                          <Button
                            size="small"
                            color="inherit"
                            variant="outlined"
                            disabled={installingTool !== null}
                            onClick={() =>
                              handleInstallTool('age-plugin-yubikey', PLUGIN_FALLBACK_URLS['age-plugin-yubikey'])
                            }
                            sx={{ textTransform: 'none', borderRadius: '8px' }}
                          >
                            Install age-plugin-yubikey
                          </Button>
                        }
                        sx={{ py: 0.25 }}
                      >
                        <Typography variant="caption">
                          age-plugin-yubikey is required to connect your YubiKey.
                        </Typography>
                      </Alert>
                    )}

                    {pqSlots.length > 0 && (
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                        <Typography variant="caption" sx={{ fontWeight: 600 }}>
                          Existing YubiKey PQ slot(s) found:
                        </Typography>
                        {pqSlots.map((slot) => (
                          <Box
                            key={`${slot.serial}-${slot.slot}-${slot.recipient}`}
                            sx={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              gap: 1,
                              p: 1,
                              borderRadius: '8px',
                              border: '1px solid var(--color-surface-variant)',
                            }}
                          >
                            <Box sx={{ minWidth: 0 }}>
                              <Typography variant="caption" sx={{ fontWeight: 600, display: 'block' }}>
                                {slot.name || `Slot ${slot.slot}`} · Serial {slot.serial}
                              </Typography>
                              <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', fontSize: '0.68rem', color: 'var(--color-outline)' }}>
                                {slot.recipient.slice(0, 28)}… · PIN: {slot.pinPolicy || 'once'} · Touch: {slot.touchPolicy || 'always'}
                              </Typography>
                            </Box>
                            <Button
                              size="small"
                              variant="contained"
                              disabled={yubiKeyBusy}
                              onClick={() => void handleUseExistingYubiKeySlot(slot)}
                              sx={{ textTransform: 'none', borderRadius: '8px', whiteSpace: 'nowrap' }}
                            >
                              Use Existing YubiKey PQ Key
                            </Button>
                          </Box>
                        ))}
                      </Box>
                    )}

                    {classicalOnlySlots.length > 0 && pqSlots.length === 0 && (
                      <Alert severity="warning" sx={{ py: 0.25 }}>
                        <Typography variant="caption">
                          Only classical YubiKey slot(s) (<code>age1yubikey1...</code> / <code>age1tag1...</code>) were found. Adding a classical key weakens Post-Quantum protection — create a fresh hybrid PQ (<code>age1tagpq1...</code>) slot below instead.
                        </Typography>
                      </Alert>
                    )}

                    <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                      <Button
                        size="small"
                        variant={pqSlots.length > 0 ? 'outlined' : 'contained'}
                        disabled={yubiKeyBusy || (yubiKeyList !== null && !yubiKeyList.available)}
                        startIcon={<SecurityIcon fontSize="small" />}
                        onClick={() => void handleStartYubiKeyProvision()}
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        Set Up YubiKey PQ Key
                      </Button>
                    </Box>
                  </>
                )}

                <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontSize: '0.7rem', lineHeight: 1.35 }}>
                  Note: Current YubiKey silicon lacks native ML-KEM, so <code>age1tagpq1...</code> stores its ML-KEM seed PIN-protected on the YubiKey — still far safer than leaving a plaintext key on your PC.
                </Typography>
              </Box>
            )}

            {/* Source GPG YubiKey Speed-Up Card */}
            {showSourceAccelerationCard && sourceTouchAssessment && (
              <Box
                data-testid="source-yubikey-acceleration-card"
                sx={{
                  border: '1px solid rgba(103, 80, 164, 0.35)',
                  borderRadius: '12px',
                  p: 1.5,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 1,
                  backgroundColor: 'rgba(103, 80, 164, 0.04)',
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                  <SpeedIcon fontSize="small" color="primary" />
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    Source GPG YubiKey Speed-Up
                  </Typography>
                  <Chip
                    size="small"
                    variant="outlined"
                    label={`DEC: ${sourceTouchAssessment.decPolicy}`}
                    sx={{ height: 20, fontSize: '0.68rem', fontFamily: 'var(--font-mono)' }}
                  />
                </Box>

                {(sourceTouchAssessment.decPolicy === 'cached' ||
                  sourceTouchAssessment.decPolicy === 'cached-fixed') && (
                  <Alert severity="success" data-testid="cached-burst-ready-alert" sx={{ py: 0.25 }}>
                    <Typography variant="caption">
                      15-second hardware touch caching is already active on your YubiKey. Void&apos;s two-phase batch decrypts dozens to hundreds of entries per tap (~{sourceTouchAssessment.estimatedTapsAccelerated} tap{sourceTouchAssessment.estimatedTapsAccelerated === 1 ? '' : 's'} for {sourceTouchAssessment.entryCount} entries).
                    </Typography>
                  </Alert>
                )}

                {sourceTouchAssessment.decPolicy === 'on' && (
                  <>
                    <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.45 }}>
                      {sourceTouchAssessment.entryCount} entries · ~{sourceTouchAssessment.estimatedTapsDirect} taps normally →{' '}
                      <strong>
                        {sourceTouchAssessment.ykmanAvailable
                          ? `~${sourceTouchAssessment.estimatedTapsAccelerated} tap${sourceTouchAssessment.estimatedTapsAccelerated === 1 ? '' : 's'}`
                          : '0 taps'}
                      </strong>{' '}
                      with Fast-Track.
                    </Typography>
                    <RadioGroup
                      value={touchStrategy}
                      onChange={(e) => {
                        setUserPickedTouchStrategy(true);
                        setTouchStrategy(e.target.value as MigrationTouchStrategy);
                      }}
                    >
                      <FormControlLabel
                        value="auto-cache"
                        control={<Radio size="small" />}
                        label={
                          <Typography variant="caption" sx={{ fontWeight: 600 }}>
                            Fast-Track (Recommended) — temporarily {sourceTouchAssessment.ykmanAvailable ? 'cache touch (15s)' : 'pause touch via scdaemon'} &amp; auto-restore &quot;on&quot;
                          </Typography>
                        }
                      />
                      {touchStrategy === 'auto-cache' && sourceTouchAssessment.ykmanAvailable && (
                        <Box sx={{ pl: 3.5, pb: 0.75, display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                          <TextField
                            size="small"
                            type="password"
                            autoComplete="off"
                            label="YubiKey OpenPGP Admin PIN"
                            value={yubikeyAdminPin}
                            onChange={(e) => setYubikeyAdminPin(e.target.value)}
                            helperText="Used strictly in RAM to switch DEC to 15s cached mode and automatically restore it to on. Never saved or logged."
                            inputProps={{ 'data-testid': 'yubikey-admin-pin-input' }}
                          />
                        </Box>
                      )}
                      {touchStrategy === 'auto-cache' && !sourceTouchAssessment.ykmanAvailable && (
                        <Typography variant="caption" sx={{ pl: 3.5, pb: 0.75, color: 'var(--color-on-surface-variant)' }}>
                          Void will pause OpenPGP touch via <code>scdaemon</code> (prompting once via Void Pinentry) and automatically restore it to <code>on</code> right after migration.
                        </Typography>
                      )}

                      <FormControlLabel
                        value="backup-key"
                        control={<Radio size="small" />}
                        label={
                          <Typography variant="caption" sx={{ fontWeight: 600 }}>
                            Use Offline GPG Backup Key (0 taps)
                          </Typography>
                        }
                      />
                      {touchStrategy === 'backup-key' && (
                        <Box sx={{ pl: 3.5, pb: 0.75, display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                            <Button
                              size="small"
                              variant="outlined"
                              startIcon={<UploadFileIcon fontSize="small" />}
                              onClick={() => void handleAttachBackupGpgKey()}
                              sx={{ textTransform: 'none', borderRadius: '8px' }}
                            >
                              Attach Offline GPG Backup Key
                            </Button>
                            {backupGpgKey && (
                              <Chip
                                size="small"
                                color="success"
                                variant="outlined"
                                label={backupGpgKey.name}
                                data-testid="backup-gpg-key-chip"
                              />
                            )}
                          </Box>
                          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                            Imported into an isolated temporary <code>GNUPGHOME</code> and wiped immediately when migration completes.
                          </Typography>
                        </Box>
                      )}

                      <FormControlLabel
                        value="manual-tap"
                        control={<Radio size="small" />}
                        label={
                          <Typography variant="caption">
                            Tap manually per entry ({sourceTouchAssessment.entryCount} taps)
                          </Typography>
                        }
                      />
                    </RadioGroup>
                  </>
                )}

                {sourceTouchAssessment.decPolicy === 'fixed' && (
                  <>
                    <Alert severity="warning" sx={{ py: 0.25 }}>
                      <Typography variant="caption">
                        Your YubiKey OpenPGP <code>DEC</code> touch policy is permanently hardware-locked to <code>fixed</code> ({sourceTouchAssessment.entryCount} taps on this card). Choose an offline backup key for 0-tap migration, or migrate incrementally folder by folder.
                      </Typography>
                    </Alert>
                    <RadioGroup
                      value={touchStrategy}
                      onChange={(e) => {
                        setUserPickedTouchStrategy(true);
                        setTouchStrategy(e.target.value as MigrationTouchStrategy);
                      }}
                    >
                      <FormControlLabel
                        value="backup-key"
                        control={<Radio size="small" />}
                        label={
                          <Typography variant="caption" sx={{ fontWeight: 600 }}>
                            Use Offline GPG Backup Key (0 taps — Recommended)
                          </Typography>
                        }
                      />
                      {touchStrategy === 'backup-key' && (
                        <Box sx={{ pl: 3.5, pb: 0.75, display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                            <Button
                              size="small"
                              variant="outlined"
                              startIcon={<UploadFileIcon fontSize="small" />}
                              onClick={() => void handleAttachBackupGpgKey()}
                              sx={{ textTransform: 'none', borderRadius: '8px' }}
                            >
                              Attach Offline GPG Backup Key
                            </Button>
                            {backupGpgKey && (
                              <Chip
                                size="small"
                                color="success"
                                variant="outlined"
                                label={backupGpgKey.name}
                                data-testid="backup-gpg-key-chip"
                              />
                            )}
                          </Box>
                          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                            Imported into an isolated temporary <code>GNUPGHOME</code> and wiped immediately when migration completes.
                          </Typography>
                        </Box>
                      )}

                      <FormControlLabel
                        value="manual-tap"
                        control={<Radio size="small" />}
                        label={
                          <Typography variant="caption">
                            Incremental Folder Batch / Manual Tap
                          </Typography>
                        }
                      />
                    </RadioGroup>
                  </>
                )}

                {touchStrategy === 'manual-tap' &&
                  preflight?.sourceFolders &&
                  preflight.sourceFolders.length > 1 && (
                    <Box
                      data-testid="folder-batch-selector"
                      sx={{
                        pl: 3.5,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 0.25,
                      }}
                    >
                      <Typography variant="caption" sx={{ fontWeight: 600 }}>
                        Optional: Select folders for this batch (leave unchecked for all)
                      </Typography>
                      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                        {preflight.sourceFolders.map((folder) => {
                          const checked = selectedFolders.includes(folder);
                          return (
                            <FormControlLabel
                              key={folder}
                              control={
                                <Checkbox
                                  size="small"
                                  checked={checked}
                                  onChange={(e) => {
                                    setSelectedFolders((prev) =>
                                      e.target.checked
                                        ? [...prev, folder]
                                        : prev.filter((f) => f !== folder)
                                    );
                                  }}
                                />
                              }
                              label={<Typography variant="caption">{folder}</Typography>}
                            />
                          );
                        })}
                      </Box>
                    </Box>
                  )}
              </Box>
            )}

            {/* Automatic Pre-flight Status */}
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                {preflightLoading && <CircularProgress size={14} />}
                {preflight && (
                  <Chip
                    size="small"
                    data-testid="preflight-status-badge"
                    color={preflight.ok ? 'success' : 'error'}
                    label={preflight.ok ? 'Ready to Migrate' : 'Action Required'}
                  />
                )}
                {!preflight && !preflightLoading && (
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                    Complete the steps above to run automatic pre-flight verification.
                  </Typography>
                )}
              </Box>
              {parsedRecipients.length > 0 && (
                <Button
                  size="small"
                  onClick={() => void handleRunPreflight()}
                  disabled={preflightLoading}
                  sx={{ textTransform: 'none' }}
                >
                  Re-check
                </Button>
              )}
            </Box>

            {preflight && (
              <Box
                data-testid="preflight-checks"
                sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}
              >
                {preflight.checks
                  .filter(
                    (c) =>
                      c.severity !== 'pass' &&
                      !(showSourceAccelerationCard && c.id === 'source-yubikey-touch')
                  )
                  .map((check) => {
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
                            : check.severity === 'info'
                              ? 'info'
                              : 'warning'
                        }
                        action={
                          check.severity === 'fail' && toolId ? (
                            <Button
                              size="small"
                              color="inherit"
                              variant="outlined"
                              disabled={installingTool !== null}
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
                        <Typography variant="caption">{check.message}</Typography>
                      </Alert>
                    );
                  })}
              </Box>
            )}

            {/* Collapsed Advanced Drawer */}
            <Accordion
              expanded={advancedOpen}
              onChange={(_, expanded) => setAdvancedOpen(expanded)}
              variant="outlined"
              sx={{ borderRadius: '10px !important', '&:before': { display: 'none' } }}
            >
              <AccordionSummary expandIcon={<ExpandMoreIcon fontSize="small" />}>
                <Typography variant="caption" sx={{ fontWeight: 600 }}>
                  Advanced: Edit raw recipients / attach existing key file
                </Typography>
              </AccordionSummary>
              <AccordionDetails sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
                <Box sx={{ display: 'flex', gap: 1 }}>
                  <Button
                    size="small"
                    variant="outlined"
                    disabled={generatingKey !== null}
                    startIcon={<UploadFileIcon fontSize="small" />}
                    onClick={handleAttachExistingIdentity}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                  >
                    Attach Existing Identity File
                  </Button>
                </Box>
                <TextField
                  multiline
                  minRows={3}
                  fullWidth
                  size="small"
                  label="Target age Recipients (one per line)"
                  placeholder={'age1pq1... # Primary PQ key\nage1pq1... # Offline recovery key\nage1tagpq1... # YubiKey PQ'}
                  value={recipientsText}
                  onChange={(e) => {
                    setRecipientsText(e.target.value);
                    setPreflight(null);
                  }}
                  InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '0.78rem' } }}
                />
                {parsedRecipients.length === 1 && (
                  <Alert severity="warning" icon={<WarningIcon fontSize="small" />} sx={{ py: 0.25 }}>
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
              </AccordionDetails>
            </Accordion>
          </Box>
        )}

        {/* STEP 3: Progress */}
        {step === 2 && (
          <Box
            data-testid="migration-progress-step"
            sx={{ display: 'flex', flexDirection: 'column', gap: 2, py: 2 }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <CircularProgress size={16} />
              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                {progress?.phaseKind === 'decrypting'
                  ? 'Phase 1 of 2: Decrypting entries from GPG (fast batch)…'
                  : progress?.phaseKind === 'encrypting' ||
                      progress?.phaseKind === 'verifying' ||
                      progress?.status === 'verifying'
                    ? 'Phase 2 of 2: Re-encrypting to Age PQ & verifying SHA-256 parity (0 YubiKey taps)…'
                    : progress?.phaseKind === 'committing'
                      ? 'Committing new Age PQ vault…'
                      : progress?.phaseKind === 'restoring-yubikey'
                        ? 'Restoring YubiKey OpenPGP touch protection to "on"…'
                        : 'Migrating and re-encrypting entries strictly in RAM...'}
              </Typography>
            </Box>
            {progress?.waitingForTouch ? (
              <Box
                data-testid="migration-tap-now-banner"
                sx={{
                  border: '2px solid #f59e0b',
                  borderRadius: '12px',
                  p: 1.75,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 1.5,
                  backgroundColor: 'rgba(245, 158, 11, 0.14)',
                  '@keyframes voidTapPulse': {
                    '0%': { boxShadow: '0 0 0 0 rgba(245, 158, 11, 0.55)' },
                    '70%': { boxShadow: '0 0 0 12px rgba(245, 158, 11, 0)' },
                    '100%': { boxShadow: '0 0 0 0 rgba(245, 158, 11, 0)' },
                  },
                  animation: 'voidTapPulse 1.4s ease-out infinite',
                }}
              >
                <Box
                  sx={{
                    position: 'relative',
                    width: 52,
                    height: 52,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                  }}
                >
                  <VoidSingularity
                    variant="singularity-pulse"
                    size={52}
                    isDarkMode={isDarkMode}
                    label="Waiting for YubiKey touch"
                  />
                  <TouchAppIcon
                    sx={{
                      position: 'absolute',
                      fontSize: 22,
                      color: '#f59e0b',
                      pointerEvents: 'none',
                    }}
                  />
                </Box>
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.25 }}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 700, color: '#f59e0b' }}>
                    {progress.retryAttempt && progress.retryAttempt > 1
                      ? `Touch Timed Out — Tap Your YubiKey Now to Retry (${progress.retryAttempt}/${progress.maxRetryAttempts ?? progress.retryAttempt})`
                      : 'TAP YOUR YUBIKEY NOW'}
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface)' }}>
                    Waiting for tap ({progress.touchWaitSeconds ?? 1}s) — touch the gold contact on your YubiKey to continue.
                  </Typography>
                </Box>
              </Box>
            ) : (
              progress?.phaseKind === 'decrypting' &&
              (touchStrategy === 'cached-burst' ||
                touchStrategy === 'manual-tap' ||
                (touchStrategy === 'auto-cache' && sourceTouchAssessment?.ykmanAvailable)) && (
                <Typography
                  variant="caption"
                  data-testid="migration-fast-batch-status"
                  sx={{ color: 'var(--color-on-surface-variant)' }}
                >
                  Fast batch active — Void will alert you immediately when a YubiKey tap is needed.
                </Typography>
              )
            )}
            <LinearProgress variant="determinate" value={pct} sx={{ borderRadius: 4, height: 8 }} />
            <Box sx={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
              <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                {progress ? `${progress.completed} / ${progress.total} entries` : 'Preparing...'}
              </Typography>
              <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                Binary: {progress?.binaryEntries ?? 0} · Failed: {progress?.failed ?? 0}
              </Typography>
            </Box>
            {(progress?.currentPath || progress?.phase) && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.25 }}>
                {progress?.currentPath && (
                  <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', color: 'var(--color-on-surface-variant)' }}>
                    Current: {progress.currentPath}
                  </Typography>
                )}
                {progress?.phase && (
                  <Typography
                    variant="caption"
                    data-testid="migration-phase-label"
                    sx={{ color: 'var(--color-outline)' }}
                  >
                    {progress.phase}
                    {phaseElapsedSec >= 2 ? ` (${phaseElapsedSec}s)` : ''}
                  </Typography>
                )}
              </Box>
            )}
            <Alert severity="info">
              Your original GPG vault remains completely untouched and read-only during migration.
            </Alert>
          </Box>
        )}

        {/* STEP 4: Summary & Lock It Down */}
        {step === 3 && result && (
          <Box
            data-testid="migration-summary-step"
            sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}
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
            ) : partialFinalizedNotice ? (
              <Alert severity="success" data-testid="partial-finalized-alert">
                <Typography variant="caption" sx={{ fontWeight: 600 }}>
                  {partialFinalizedNotice}
                </Typography>
              </Alert>
            ) : result.retryableSessionId && result.migratedEntries > 0 ? (
              <Alert severity="warning" data-testid="migration-partial-summary">
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  {result.migratedEntries} of {result.totalEntries} entries safely staged ·{' '}
                  {result.errors.length + result.mismatches.length} failed
                </Typography>
                <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
                  Your new vault has not been finalized yet and your default vault has not changed. The {result.migratedEntries} migrated entries are already staged — click{' '}
                  <strong>Retry Failed Entries</strong> to re-decrypt only the failed entries below (no duplicates and no re-tapping for entries that already succeeded).
                </Typography>
              </Alert>
            ) : (
              <Alert severity="error" data-testid="migration-rollback-note">
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  Migration did not finish — {result.errors.length} error(s)
                  {result.mismatches.length > 0 ? ` and ${result.mismatches.length} mismatch(es)` : ''}.
                </Typography>
                <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
                  No new vault was created and your default vault has not changed. Nothing was written to your target folder (it remains empty), and your original GPG vault is completely untouched. You can safely retry without creating duplicates.
                </Typography>
              </Alert>
            )}

            {result.touchPolicyChanged && (result.touchPolicyRestored || restoreResult?.ok) && (
              <Alert
                severity="success"
                icon={<VerifiedUserIcon fontSize="small" />}
                data-testid="yubikey-touch-restored-badge"
              >
                <Typography variant="caption" sx={{ fontWeight: 600 }}>
                  YubiKey OpenPGP touch policy restored to <code>on</code>.
                </Typography>
              </Alert>
            )}

            {result.touchPolicyChanged && !result.touchPolicyRestored && !restoreResult?.ok && (
              <Alert
                severity="error"
                data-testid="yubikey-touch-restore-failed"
                sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}
              >
                <Typography variant="caption" sx={{ display: 'block', fontWeight: 600 }}>
                  Action required: YubiKey OpenPGP touch policy could not be automatically restored to <code>on</code>.
                </Typography>
                {(restoreResult?.error || result.touchRestoreError) && (
                  <Typography variant="caption" sx={{ display: 'block' }}>
                    {restoreResult?.error || result.touchRestoreError}
                  </Typography>
                )}
                <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap', mt: 0.75 }}>
                  <TextField
                    size="small"
                    type="password"
                    autoComplete="off"
                    placeholder="Admin PIN (optional if using Pinentry)"
                    value={restoreAdminPin}
                    onChange={(e) => setRestoreAdminPin(e.target.value)}
                    sx={{ minWidth: 220 }}
                  />
                  <Button
                    size="small"
                    variant="contained"
                    color="error"
                    disabled={restoreBusy}
                    onClick={() => void handleRestoreYubiKeyTouch()}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                  >
                    {restoreBusy ? 'Restoring…' : 'Restore YubiKey Touch Policy Now'}
                  </Button>
                </Box>
              </Alert>
            )}

            {result.verifiedParity && setupMode === 'yubikey' && yubiKeyIdentity && createdVault && (
              <Box
                data-testid="yubikey-verify-card"
                sx={{
                  border: unlockTestResult?.ok
                    ? '1px solid rgba(46, 125, 50, 0.5)'
                    : '1px solid var(--color-surface-variant)',
                  borderRadius: '12px',
                  p: 1.5,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 1,
                }}
              >
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  Verify Your YubiKey Unlock Before Unplugging USBs
                </Typography>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Your new vault&apos;s daily unlock identity is bound to <strong>{yubiKeyIdentity.name}</strong> (your YubiKey) — not USB #1. Run a quick test to verify PIN + touch decryption right now.
                </Typography>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                  <Button
                    size="small"
                    variant={unlockTestResult?.ok ? 'outlined' : 'contained'}
                    disabled={unlockTestBusy}
                    startIcon={
                      unlockTestBusy ? (
                        <VoidSingularity
                          variant="singularity-pulse"
                          size={18}
                          isDarkMode={isDarkMode}
                          label="Waiting for YubiKey touch"
                        />
                      ) : (
                        <TouchAppIcon fontSize="small" />
                      )
                    }
                    onClick={() => void handleTestYubiKeyUnlock()}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                  >
                    {unlockTestBusy ? 'Waiting for YubiKey…' : 'Test YubiKey Unlock'}
                  </Button>
                  {unlockTestResult?.ok && (
                    <Chip
                      size="small"
                      color="success"
                      data-testid="yubikey-unlock-verified-chip"
                      icon={<CheckCircleIcon fontSize="small" />}
                      label="YubiKey unlock verified!"
                    />
                  )}
                </Box>
                {unlockTestResult && !unlockTestResult.ok && (
                  <Alert severity="error" sx={{ py: 0.25 }}>
                    <Typography variant="caption">{unlockTestResult.error || 'YubiKey unlock failed.'}</Typography>
                  </Alert>
                )}
              </Box>
            )}

            {result.verifiedParity && setupMode === 'yubikey' && (
              <Alert severity="info" icon={<UsbIcon fontSize="small" />} data-testid="usb-eject-checklist">
                <Typography variant="caption" sx={{ display: 'block', fontWeight: 600, mb: 0.25 }}>
                  Before you finish — Lock It Down
                </Typography>
                <Typography variant="caption" component="ul" sx={{ m: 0, pl: 2, lineHeight: 1.5 }}>
                  <li>Safely eject <strong>USB Drive #1</strong> and store it offline.</li>
                  <li>Safely eject <strong>USB Drive #2</strong> and store it in a separate physical location.</li>
                  <li>From now on, Void only needs your YubiKey to unlock daily!</li>
                </Typography>
              </Alert>
            )}

            {result.sourceDigest && (
              <Box
                sx={{
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '10px',
                  p: 1.25,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 0.5,
                }}
              >
                <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all', fontSize: '0.68rem' }}>
                  Source SHA-256: {result.sourceDigest}
                </Typography>
                <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all', fontSize: '0.68rem' }}>
                  Target SHA-256: {result.targetDigest}
                </Typography>
              </Box>
            )}

            {result.verifiedParity && (
              <Alert severity="info">
                Your legacy GPG vault has been preserved as <strong>read-only</strong> and untouched. You can safely inspect both vaults before switching your default.
              </Alert>
            )}

            {createdVault && window.vault?.writeReadme && (
              <VaultReadmeOptionCard
                mode="action"
                readmeExists={Boolean(finishReadmeStatus?.exists)}
                readmeIsVoidManaged={Boolean(finishReadmeStatus?.isVoidManaged)}
                isNested={Boolean(finishReadmeStatus?.isNested)}
                relativeSubdir={finishReadmeStatus?.relativeSubdir}
                previewMarkdown={finishReadmeStatus?.previewMarkdown}
                onLoadPreview={
                  window.vault?.getReadmeStatus
                    ? async () => {
                        const status = await window.vault!.getReadmeStatus!(createdVault.id);
                        setFinishReadmeStatus(status);
                        return status.previewMarkdown;
                      }
                    : undefined
                }
                hasRemote={Boolean(createdVault.remoteUrl)}
                busy={finishReadmeBusy}
                onWrite={(opts) => handleWriteMigrationReadmeNow(opts)}
                statusMessage={finishReadmeMsg}
                testIdPrefix="migration-finish-readme"
              />
            )}

            {createdVault && window.vault?.setRemote && (
              <Accordion
                disableGutters
                elevation={0}
                defaultExpanded={!createdVault.remoteUrl}
                sx={{
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '10px !important',
                  '&:before': { display: 'none' },
                }}
              >
                <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <CloudSyncIcon fontSize="small" color="primary" />
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {createdVault.remoteUrl ? 'Remote Sync Configured' : 'Connect Remote & Push Now'}
                    </Typography>
                    {createdVault.remoteUrl && (
                      <Chip size="small" color="success" variant="outlined" label="Connected" sx={{ height: 18, fontSize: '0.64rem' }} />
                    )}
                  </Box>
                </AccordionSummary>
                <AccordionDetails sx={{ display: 'flex', flexDirection: 'column', gap: 1.5, pt: 0 }}>
                  <RemoteRepoSetupPanel
                    remoteUrl={remoteUrl || createdVault.remoteUrl || ''}
                    onRemoteUrlChange={setRemoteUrl}
                    sshAuthMode={sshAuthMode}
                    onSshAuthModeChange={setSshAuthMode}
                    sshKey={sshKey}
                    onSshKeyChange={setSshKey}
                    keyId={createdVault.id}
                    keyLabel={`Void Vault (${createdVault.alias})`}
                    disabled={remoteSaveBusy}
                    testIdPrefix="migration-finish-remote"
                  />
                  {!createdVault.readOnly && (remoteUrl.trim() || createdVault.remoteUrl) && (
                    <FormControlLabel
                      sx={{ m: 0 }}
                      control={
                        <Checkbox
                          size="small"
                          checked={writeReadmeWithRemote}
                          disabled={remoteSaveBusy}
                          onChange={(e) => setWriteReadmeWithRemote(e.target.checked)}
                          inputProps={{ 'data-testid': 'migration-remote-readme-checkbox' } as React.InputHTMLAttributes<HTMLInputElement>}
                        />
                      }
                      label={
                        <Typography variant="body2">
                          {finishReadmeStatus?.exists
                            ? 'Overwrite README.md before pushing'
                            : 'Write a Void README.md before pushing'}
                        </Typography>
                      }
                    />
                  )}
                  {remoteSaveMsg && (
                    <Alert severity={remoteSaveMsg.ok ? 'success' : 'warning'} sx={{ py: 0.25 }}>
                      <Typography variant="caption">{remoteSaveMsg.text}</Typography>
                    </Alert>
                  )}
                  <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
                    <Button
                      size="small"
                      variant="contained"
                      disabled={remoteSaveBusy || !(remoteUrl.trim() || createdVault.remoteUrl)}
                      startIcon={remoteSaveBusy ? <CircularProgress size={14} /> : <CloudSyncIcon fontSize="small" />}
                      onClick={() => void handleSaveMigrationRemoteNow()}
                      sx={{ textTransform: 'none', borderRadius: '8px' }}
                      data-testid="migration-connect-remote-btn"
                    >
                      {remoteSaveBusy ? 'Pushing…' : createdVault.remoteUrl ? 'Update Remote & Sync Now' : 'Connect Remote & Push Now'}
                    </Button>
                  </Box>
                </AccordionDetails>
              </Accordion>
            )}

            {result.errors.length > 0 && (
              <Box
                sx={{
                  maxHeight: 160,
                  overflowY: 'auto',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 0.75,
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '10px',
                  p: 1,
                }}
              >
                {result.errors.map((e, i) => {
                  const category = classifyMigrationError(e.message);
                  return (
                    <Box key={i} sx={{ display: 'flex', alignItems: 'flex-start', gap: 0.75 }}>
                      <Chip
                        size="small"
                        color={category === 'Touch Timeout' ? 'warning' : 'error'}
                        label={category}
                        sx={{ height: 20, fontSize: '0.66rem', flexShrink: 0 }}
                      />
                      <Typography variant="caption" sx={{ wordBreak: 'break-word' }}>
                        <strong>{e.path || e.id}</strong>: {e.message}
                      </Typography>
                    </Box>
                  );
                })}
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
              disabled={!canStartMigration}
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
            {result && !result.verifiedParity && !result.cancelled && result.retryableSessionId && result.migratedEntries > 0 ? (
              <>
                <Button
                  color="error"
                  variant="outlined"
                  data-testid="discard-migration-btn"
                  disabled={discardingSession || partialFinalizing}
                  onClick={() => void handleDiscardSession()}
                >
                  {discardingSession ? 'Discarding…' : 'Discard & Cancel'}
                </Button>
                <Button
                  variant="outlined"
                  data-testid="finalize-partial-btn"
                  disabled={partialFinalizing || discardingSession}
                  onClick={() => void handleFinalizePartial()}
                >
                  {partialFinalizing
                    ? 'Committing…'
                    : `Finish with ${result.migratedEntries} / ${result.totalEntries}`}
                </Button>
                <Button
                  variant="contained"
                  color="primary"
                  data-testid="retry-failed-entries-btn"
                  disabled={partialFinalizing || discardingSession}
                  onClick={() => void handleRetryFailedEntries()}
                >
                  {(() => {
                    const n = result.errors.length + result.mismatches.length;
                    return `Retry ${n} Failed ${n === 1 ? 'Entry' : 'Entries'}`;
                  })()}
                </Button>
              </>
            ) : (
              <>
                {result && !result.verifiedParity && !createdVault && (
                  <Button onClick={() => setStep(1)} variant="outlined">
                    Back to Setup
                  </Button>
                )}
                <Button
                  onClick={async () => {
                    if (createdVault) {
                      await onComplete?.(createdVault.id, false);
                    }
                    onClose();
                  }}
                  variant="outlined"
                >
                  {result?.verifiedParity || createdVault ? 'Keep Current Default' : 'Close'}
                </Button>
                {(result?.verifiedParity || createdVault) && createdVault && (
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
          </>
        )}
      </DialogActions>
    </Dialog>
  );
}
