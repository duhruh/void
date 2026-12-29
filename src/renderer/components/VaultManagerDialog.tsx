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
  IconButton,
  InputAdornment,
  List,
  ListItem,
  ListItemText,
  MenuItem,
  Tab,
  Tabs,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import DeleteIcon from '@mui/icons-material/DeleteOutlineOutlined';
import StarIcon from '@mui/icons-material/StarOutlined';
import StarBorderIcon from '@mui/icons-material/StarBorderOutlined';
import UpgradeIcon from '@mui/icons-material/UpgradeOutlined';
import DownloadIcon from '@mui/icons-material/DownloadOutlined';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import ExpandMoreIcon from '@mui/icons-material/ExpandMoreOutlined';
import CloudSyncIcon from '@mui/icons-material/CloudSyncOutlined';
import AttachFileIcon from '@mui/icons-material/AttachFileOutlined';
import DescriptionIcon from '@mui/icons-material/DescriptionOutlined';
import type {
  CloneVaultResult,
  SshAuthMode,
  SshKeyInfo,
  VaultDescriptor,
  VaultKind,
  VaultReadmeStatus,
  VcsCapabilities,
  VcsKind,
} from '../../main/core/types';
import type { InstallableToolId } from '../../main/toolInstaller';
import IdentityManagerPanel from './IdentityManagerPanel';
import RemoteRepoSetupPanel from './RemoteRepoSetupPanel';
import VaultReadmeOptionCard from './VaultReadmeOptionCard';

function deriveAliasClient(remoteUrl: string): string {
  const trimmed = (remoteUrl || '').trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  const last = trimmed.split(/[/:]/).filter(Boolean).pop() || '';
  return last
    .replace(/\.git$/i, '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

const AGE_RELEASES_URL = 'https://github.com/FiloSottile/age/releases/latest';
const JJ_RELEASES_URL = 'https://github.com/jj-vcs/jj/releases/latest';

export interface VaultManagerDialogProps {
  open: boolean;
  onClose: () => void;
  vaults: VaultDescriptor[];
  onRefresh: () => Promise<void>;
  onStartMigration: (sourceVaultId: string) => void;
  onNotify?: (message: string, severity?: 'info' | 'success' | 'warning' | 'error') => void;
  initialTab?: number;
}

export function getVaultKindBadge(kind: VaultKind): {
  label: string;
  color: 'success' | 'warning' | 'info';
} {
  switch (kind) {
    case 'void-native':
      return { label: 'Void Native · Age PQ', color: 'success' };
    case 'age-git':
      return { label: 'Age Git · Age PQ', color: 'info' };
    case 'gopass':
    default:
      return { label: 'GPG · Classical', color: 'warning' };
  }
}

export default function VaultManagerDialog({
  open,
  onClose,
  vaults,
  onRefresh,
  onStartMigration,
  onNotify,
  initialTab = 0,
}: VaultManagerDialogProps) {
  const [tab, setTab] = useState(initialTab);
  const [capabilities, setCapabilities] = useState<VcsCapabilities | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [installingTool, setInstallingTool] = useState<InstallableToolId | null>(null);
  const [refreshingCapabilities, setRefreshingCapabilities] = useState(false);

  // Create New Vault form state (defaults to Void Native + jj)
  const [createKind, setCreateKind] = useState<VaultKind>('void-native');
  const [createAlias, setCreateAlias] = useState('');
  const [createPath, setCreatePath] = useState('');
  const [createPathCustomized, setCreatePathCustomized] = useState(false);
  const [createVcs, setCreateVcs] = useState<VcsKind>('jj');
  const [createRecipients, setCreateRecipients] = useState('');
  const [createRemoteUrl, setCreateRemoteUrl] = useState('');
  const [createSshAuthMode, setCreateSshAuthMode] = useState<SshAuthMode>('void-managed');
  const [createSshKey, setCreateSshKey] = useState<SshKeyInfo | null>(null);
  const [createPushOnCreate, setCreatePushOnCreate] = useState(true);
  const [createWriteReadme, setCreateWriteReadme] = useState(true);
  const [createReadmeTouched, setCreateReadmeTouched] = useState(false);
  const [createReadmeStatus, setCreateReadmeStatus] = useState<VaultReadmeStatus | null>(null);

  // Mount Existing Vault form state
  const [mountKind, setMountKind] = useState<VaultKind>('void-native');
  const [mountAlias, setMountAlias] = useState('');
  const [mountPath, setMountPath] = useState('');
  const [mountVcs, setMountVcs] = useState<VcsKind>('jj');
  const [mountReadOnly, setMountReadOnly] = useState(false);

  // Configure Remote sub-dialog state (for existing vaults)
  const [remoteTargetVault, setRemoteTargetVault] = useState<VaultDescriptor | null>(null);
  const [editRemoteUrl, setEditRemoteUrl] = useState('');
  const [editSshAuthMode, setEditSshAuthMode] = useState<SshAuthMode>('void-managed');
  const [editSshKey, setEditSshKey] = useState<SshKeyInfo | null>(null);
  const [editRemoteBusy, setEditRemoteBusy] = useState(false);
  const [editRemoteError, setEditRemoteError] = useState('');
  const [editWriteReadme, setEditWriteReadme] = useState(false);
  const [editReadmeStatus, setEditReadmeStatus] = useState<VaultReadmeStatus | null>(null);

  // Dedicated README sub-dialog state (for Mounted Vaults Tab 0)
  const [readmeTargetVault, setReadmeTargetVault] = useState<VaultDescriptor | null>(null);
  const [readmeDialogStatus, setReadmeDialogStatus] = useState<VaultReadmeStatus | null>(null);
  const [readmeDialogBusy, setReadmeDialogBusy] = useState(false);
  const [readmeDialogMsg, setReadmeDialogMsg] = useState<{
    severity: 'success' | 'warning' | 'error' | 'info';
    text: string;
  } | null>(null);

  // Clone from Remote tab state (Tab 4)
  const [cloneRemoteUrl, setCloneRemoteUrl] = useState('');
  const [cloneSshAuthMode, setCloneSshAuthMode] = useState<SshAuthMode>('void-managed');
  const [cloneSshKey, setCloneSshKey] = useState<SshKeyInfo | null>(null);
  const [cloneAlias, setCloneAlias] = useState('');
  const [cloneAliasCustomized, setCloneAliasCustomized] = useState(false);
  const [clonePath, setClonePath] = useState('');
  const [clonePathCustomized, setClonePathCustomized] = useState(false);
  const [cloneVcs, setCloneVcs] = useState<VcsKind>('jj');
  const [cloneReadOnly, setCloneReadOnly] = useState(false);
  const [cloneBusy, setCloneBusy] = useState(false);
  const [cloneResult, setCloneResult] = useState<CloneVaultResult | null>(null);

  const loadCapabilities = useCallback(async () => {
    if (!window.vault?.getVcsCapabilities) {
      return;
    }
    setRefreshingCapabilities(true);
    try {
      const caps = await window.vault.getVcsCapabilities();
      setCapabilities(caps);
      setCreateVcs(caps.jjInstalled ? 'jj' : 'git');
      setMountVcs(caps.jjInstalled ? 'jj' : 'git');
      setCloneVcs(caps.jjInstalled ? 'jj' : 'git');
    } catch {
      setCapabilities(null);
      setCreateVcs('git');
      setMountVcs('git');
      setCloneVcs('git');
    } finally {
      setRefreshingCapabilities(false);
    }
  }, []);

  useEffect(() => {
    if (!open) {
      return;
    }
    setError('');
    setTab(initialTab);
    setCreateKind('void-native');
    setCreatePathCustomized(false);
    void loadCapabilities();
  }, [open, initialTab, loadCapabilities]);

  useEffect(() => {
    if (!open || tab !== 1 || createPathCustomized || !window.vault?.getDefaultVaultPath) {
      return;
    }
    let cancelled = false;
    window.vault
      .getDefaultVaultPath(createAlias.trim() || 'personal')
      .then((res) => {
        if (!cancelled && res?.path) {
          setCreatePath(res.path);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [open, tab, createAlias, createPathCustomized]);

  useEffect(() => {
    if (!open || tab !== 1 || !window.vault?.previewReadme) {
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      window.vault
        ?.previewReadme?.({
          alias: createAlias.trim() || 'personal',
          kind: createKind,
          vcs: createKind !== 'gopass' ? createVcs : 'git',
          path: createPath.trim() || undefined,
          remoteUrl: createRemoteUrl.trim() || null,
        })
        .then((status) => {
          if (cancelled || !status) return;
          setCreateReadmeStatus(status);
          if (status.exists && !createReadmeTouched) {
            setCreateWriteReadme(false);
          }
        })
        .catch(() => {});
    }, 150);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [open, tab, createAlias, createKind, createVcs, createPath, createRemoteUrl, createReadmeTouched]);

  useEffect(() => {
    if (!open || tab !== 4 || cloneAliasCustomized) return;
    const derived = deriveAliasClient(cloneRemoteUrl);
    if (derived) {
      setCloneAlias(derived);
    }
  }, [open, tab, cloneRemoteUrl, cloneAliasCustomized]);

  useEffect(() => {
    if (!open || tab !== 4 || clonePathCustomized || !window.vault?.getDefaultVaultPath) {
      return;
    }
    let cancelled = false;
    window.vault
      .getDefaultVaultPath(cloneAlias.trim() || 'vault')
      .then((res) => {
        if (!cancelled && res?.path) {
          setClonePath(res.path);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [open, tab, cloneAlias, clonePathCustomized]);

  useEffect(() => {
    if (
      !open ||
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
  }, [open, installingTool, capabilities, loadCapabilities]);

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
      onNotify?.(res.message || `Installed ${toolId}.`, 'success');
      loadCapabilities();
    } catch (err: any) {
      setError(err?.message || `Failed to install ${toolId}.`);
    } finally {
      setInstallingTool(null);
    }
  };

  const legacyGopassAllowed = Boolean(capabilities?.gopassAvailable && capabilities?.gpgAvailable);
  const jjInstalled = capabilities ? capabilities.jjInstalled : true;

  const handleBrowse = async (setter: (dir: string) => void) => {
    if (!window.windowControl?.selectDirectory) {
      return;
    }
    const dir = await window.windowControl.selectDirectory();
    if (dir) {
      setter(dir);
    }
  };

  const parsedCreateRecipients = createRecipients
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !s.startsWith('#'));

  const handleAttachIdentityFile = async (vault: VaultDescriptor) => {
    if (!window.fileTokens?.selectFile || !window.vault?.setIdentityFile) {
      return;
    }
    setBusy(true);
    setError('');
    try {
      const selected = await window.fileTokens.selectFile();
      if (!selected) {
        return;
      }
      await window.vault.setIdentityFile(vault.id, selected.token);
      await onRefresh();
      onNotify?.(`Attached identity file "${selected.name}" to "${vault.alias}".`, 'success');
    } catch (err: any) {
      setError(err?.message || 'Failed to attach identity file.');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateVault = async () => {
    if (!createAlias.trim() || !createPath.trim()) {
      setError('Please provide both a vault alias and a directory path.');
      return;
    }
    if (createKind === 'void-native' && parsedCreateRecipients.length === 0) {
      setError('Void Native vaults require at least one age recipient (one per line).');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (window.vault?.createVault) {
        await window.vault.createVault({
          alias: createAlias.trim(),
          kind: createKind,
          path: createPath.trim(),
          ...(createKind !== 'gopass' ? { vcs: createVcs, recipients: parsedCreateRecipients } : {}),
          ...(createRemoteUrl.trim()
            ? {
                remoteUrl: createRemoteUrl.trim(),
                sshAuthMode: createSshAuthMode,
                ...(createSshAuthMode === 'void-managed' && createSshKey?.keyPath
                  ? { sshKeyPath: createSshKey.keyPath }
                  : {}),
                pushOnCreate: createPushOnCreate,
              }
            : {}),
          ...(createWriteReadme
            ? {
                writeReadme: true,
                ...(createReadmeStatus?.exists ? { overwriteReadme: true } : {}),
              }
            : {}),
        });
      } else if (createKind === 'gopass' && window.gopass?.addMount) {
        await window.gopass.addMount(createAlias.trim(), createPath.trim());
      } else {
        throw new Error('Vault creation API is unavailable.');
      }
      setCreateAlias('');
      setCreatePath('');
      setCreatePathCustomized(false);
      setCreateRecipients('');
      setCreateRemoteUrl('');
      setCreateSshKey(null);
      setCreateWriteReadme(true);
      setCreateReadmeTouched(false);
      setCreateReadmeStatus(null);
      await onRefresh();
      onNotify?.('Vault created successfully.', 'success');
      setTab(0);
    } catch (err: any) {
      setError(err?.message || 'Failed to create vault.');
    } finally {
      setBusy(false);
    }
  };

  const handleMountVault = async () => {
    if (!mountAlias.trim() || !mountPath.trim()) {
      setError('Please provide both an alias and a directory path.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (window.vault?.mountVault) {
        await window.vault.mountVault({
          alias: mountAlias.trim(),
          kind: mountKind,
          path: mountPath.trim(),
          readOnly: mountReadOnly,
          ...(mountKind !== 'gopass' ? { vcs: mountVcs } : {}),
        });
      } else if (window.gopass?.addMount) {
        await window.gopass.addMount(mountAlias.trim(), mountPath.trim());
      } else {
        throw new Error('Vault mounting API is unavailable.');
      }
      setMountAlias('');
      setMountPath('');
      setMountReadOnly(false);
      await onRefresh();
      onNotify?.('Vault mounted successfully.', 'success');
      setTab(0);
    } catch (err: any) {
      setError(err?.message || 'Failed to mount vault.');
    } finally {
      setBusy(false);
    }
  };

  const handleUnmount = async (vault: VaultDescriptor) => {
    setBusy(true);
    setError('');
    try {
      if (window.vault?.unmountVault) {
        await window.vault.unmountVault(vault.id);
      } else if (window.gopass?.removeMount) {
        await window.gopass.removeMount(vault.alias);
      }
      await onRefresh();
      onNotify?.(`Unmounted "${vault.alias}". Files on disk were left untouched.`, 'info');
    } catch (err: any) {
      setError(err?.message || 'Failed to unmount vault.');
    } finally {
      setBusy(false);
    }
  };

  const handleSetDefault = async (vault: VaultDescriptor) => {
    if (!window.vault?.setDefaultVault) {
      return;
    }
    setBusy(true);
    setError('');
    try {
      await window.vault.setDefaultVault(vault.id);
      await onRefresh();
      onNotify?.(`"${vault.alias}" is now the default vault.`, 'success');
    } catch (err: any) {
      setError(err?.message || 'Failed to set default vault.');
    } finally {
      setBusy(false);
    }
  };

  const handleOpenConfigureRemote = async (vault: VaultDescriptor) => {
    setRemoteTargetVault(vault);
    setEditRemoteUrl(vault.remoteUrl || '');
    setEditSshAuthMode(vault.sshAuthMode || 'void-managed');
    setEditSshKey(null);
    setEditRemoteError('');
    setEditWriteReadme(false);
    setEditReadmeStatus(null);
    if (window.vault?.getRemote) {
      try {
        const info = await window.vault.getRemote(vault.id);
        setEditRemoteUrl(info.remoteUrl || '');
        setEditSshAuthMode(info.sshAuthMode || 'void-managed');
        if (info.readmeExists !== undefined || info.isNested !== undefined) {
          setEditReadmeStatus({
            exists: Boolean(info.readmeExists),
            isVoidManaged: Boolean(info.readmeIsVoidManaged),
            isNested: Boolean(info.isNested),
            ...(info.relativeSubdir ? { relativeSubdir: info.relativeSubdir } : {}),
            previewMarkdown: '',
          });
        }
        // Default checked when attaching a remote to a writable local vault with no README yet.
        setEditWriteReadme(Boolean(!vault.readOnly && !info.remoteUrl && info.readmeExists === false));
      } catch (err: any) {
        setEditRemoteError(err?.message || 'Could not inspect existing remote configuration.');
      }
    }
  };

  const handleSaveRemote = async (pushNow: boolean, remove = false) => {
    if (!remoteTargetVault || !window.vault?.setRemote) return;
    setEditRemoteBusy(true);
    setEditRemoteError('');
    try {
      const shouldWriteReadme = !remove && !remoteTargetVault.readOnly && editWriteReadme;
      const res = await window.vault.setRemote({
        vaultId: remoteTargetVault.id,
        remoteUrl: remove ? null : editRemoteUrl.trim() || null,
        sshAuthMode: editSshAuthMode,
        ...(editSshAuthMode === 'void-managed' && editSshKey?.keyPath
          ? { sshKeyPath: editSshKey.keyPath }
          : {}),
        pushNow: !remove && pushNow,
        ...(shouldWriteReadme
          ? {
              writeReadme: true,
              ...(editReadmeStatus?.exists ? { overwriteReadme: true } : {}),
            }
          : {}),
      });
      await onRefresh();
      if (res.syncError) {
        setEditRemoteError(`Remote saved, but sync failed: ${res.syncError}`);
        onNotify?.(`Remote saved for "${remoteTargetVault.alias}", but sync failed.`, 'warning');
        return;
      }
      onNotify?.(
        remove
          ? `Removed remote from "${remoteTargetVault.alias}".`
          : pushNow
            ? res.readmeWritten
              ? `Saved remote, wrote README.md, and synced "${remoteTargetVault.alias}".`
              : `Saved remote and synced "${remoteTargetVault.alias}".`
            : res.readmeWritten
              ? `Updated remote and wrote README.md for "${remoteTargetVault.alias}".`
              : `Updated remote for "${remoteTargetVault.alias}".`,
        'success'
      );
      setRemoteTargetVault(null);
    } catch (err: any) {
      setEditRemoteError(err?.message || 'Failed to update remote repository.');
    } finally {
      setEditRemoteBusy(false);
    }
  };

  const handleOpenReadmeDialog = async (vault: VaultDescriptor) => {
    setReadmeTargetVault(vault);
    setReadmeDialogStatus(null);
    setReadmeDialogMsg(null);
    if (window.vault?.getReadmeStatus) {
      try {
        const status = await window.vault.getReadmeStatus(vault.id);
        setReadmeDialogStatus(status);
      } catch (err: any) {
        setReadmeDialogMsg({
          severity: 'error',
          text: err?.message || 'Failed to inspect README.md status.',
        });
      }
    }
  };

  const handleWriteVaultReadme = async (options: { overwrite: boolean; syncAfter: boolean }) => {
    if (!readmeTargetVault || !window.vault?.writeReadme) return;
    setReadmeDialogBusy(true);
    setReadmeDialogMsg(null);
    try {
      const res = await window.vault.writeReadme({
        vaultId: readmeTargetVault.id,
        overwrite: options.overwrite,
        commit: true,
        syncAfter: options.syncAfter,
      });
      if (window.vault.getReadmeStatus) {
        const updated = await window.vault.getReadmeStatus(readmeTargetVault.id).catch(() => null);
        if (updated) setReadmeDialogStatus(updated);
      }
      if (res.syncError) {
        setReadmeDialogMsg({ severity: 'warning', text: `README.md written, but sync failed: ${res.syncError}` });
      } else if (res.commitError) {
        setReadmeDialogMsg({ severity: 'warning', text: `README.md written, but commit failed: ${res.commitError}` });
      } else if (res.written) {
        setReadmeDialogMsg({
          severity: 'success',
          text: options.syncAfter
            ? `README.md ${res.overwrote ? 'overwritten' : 'written'} and synced.`
            : `README.md ${res.overwrote ? 'overwritten' : 'written'} at vault root${res.committed ? ' and committed' : ''}.`,
        });
      } else if (res.skippedExisting) {
        setReadmeDialogMsg({ severity: 'info', text: 'Existing README.md was kept unchanged.' });
      }
    } catch (err: any) {
      setReadmeDialogMsg({ severity: 'error', text: err?.message || 'Failed to write README.md.' });
    } finally {
      setReadmeDialogBusy(false);
    }
  };

  const handleCloneVault = async () => {
    if (!window.vault?.cloneVault) {
      setError('Clone API is unavailable.');
      return;
    }
    if (!cloneRemoteUrl.trim() || !clonePath.trim()) {
      setError('Please provide both a remote repository URL and a destination directory.');
      return;
    }
    setCloneBusy(true);
    setError('');
    setCloneResult(null);
    try {
      const res = await window.vault.cloneVault({
        remoteUrl: cloneRemoteUrl.trim(),
        alias: cloneAlias.trim() || undefined,
        targetPath: clonePath.trim(),
        vcs: cloneVcs,
        readOnly: cloneReadOnly,
        sshAuthMode: cloneSshAuthMode,
        ...(cloneSshAuthMode === 'void-managed' && cloneSshKey?.keyPath
          ? { sshKeyPath: cloneSshKey.keyPath }
          : {}),
      });
      setCloneResult(res);
      await onRefresh();
      onNotify?.(`Cloned "${res.vault.alias}" (${getVaultKindBadge(res.detectedKind).label}).`, 'success');
    } catch (err: any) {
      setError(err?.message || 'Failed to clone remote vault.');
    } finally {
      setCloneBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="md"
      fullWidth
      data-testid="vault-manager-dialog"
    >
      <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, pb: 0 }}>
        Manage Vaults & Mounts
      </DialogTitle>

      <Box sx={{ borderBottom: 1, borderColor: 'divider', px: 3 }}>
        <Tabs value={tab} onChange={(_, val) => setTab(val)} variant="scrollable" scrollButtons="auto">
          <Tab label="Mounted Vaults" sx={{ textTransform: 'none' }} />
          <Tab label="Create New Vault" sx={{ textTransform: 'none' }} />
          <Tab label="Mount Existing Vault" sx={{ textTransform: 'none' }} />
          <Tab label="Identities & Keys" sx={{ textTransform: 'none' }} />
          <Tab label="Clone from Remote" sx={{ textTransform: 'none' }} data-testid="clone-vault-tab" />
        </Tabs>
      </Box>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 3, pb: 2.5, minHeight: 380 }}>
        {error && (
          <Alert severity="error" onClose={() => setError('')}>
            {error}
          </Alert>
        )}

        {/* TAB 0: Mounted Vaults */}
        {tab === 0 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.75 }}>
            {vaults.length === 0 ? (
              <Typography variant="body2" sx={{ color: 'var(--color-outline)', py: 4, textAlign: 'center' }}>
                No vaults mounted yet. Create a new Void Native (Age PQ) vault or mount an existing store.
              </Typography>
            ) : (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.75 }}>
                {vaults.map((v) => {
                  const badge = getVaultKindBadge(v.kind);
                  return (
                    <Box
                      key={v.id}
                      data-testid={`vault-row-${v.id}`}
                      sx={{
                        border: '1px solid var(--color-surface-variant)',
                        borderRadius: '14px',
                        p: 2.25,
                        backgroundColor: 'rgba(255, 255, 255, 0.015)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 1.5,
                      }}
                    >
                      {/* Header Row: Title + Chips | Right-aligned Primary Actions */}
                      <Box
                        sx={{
                          display: 'flex',
                          alignItems: 'flex-start',
                          justifyContent: 'space-between',
                          gap: 1.5,
                          flexWrap: 'wrap',
                        }}
                      >
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap', minWidth: 0, flex: 1 }}>
                          <Typography variant="subtitle1" sx={{ fontWeight: 600, lineHeight: 1.3, mr: 0.5 }}>
                            {v.alias === 'root' ? 'Root Store (root)' : v.alias}
                          </Typography>
                          <Chip
                            size="small"
                            label={badge.label}
                            color={badge.color}
                            sx={{ height: 22, fontSize: '0.7rem', fontWeight: 600 }}
                          />
                          {v.vcs && (
                            <Chip
                              size="small"
                              variant="outlined"
                              label={v.vcs}
                              sx={{ height: 22, fontSize: '0.7rem', fontFamily: 'var(--font-mono)' }}
                            />
                          )}
                          {v.isDefault && (
                            <Chip size="small" variant="outlined" color="primary" label="Default" sx={{ height: 22, fontSize: '0.7rem' }} />
                          )}
                          {v.readOnly && (
                            <Chip size="small" variant="outlined" color="default" label="Read-Only" sx={{ height: 22, fontSize: '0.7rem' }} />
                          )}
                          {v.needsRotation && (
                            <Chip size="small" color="warning" label="Rotation required" sx={{ height: 22, fontSize: '0.7rem' }} />
                          )}
                        </Box>

                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexShrink: 0 }}>
                          {v.kind === 'gopass' && (
                            <Button
                              size="small"
                              variant="outlined"
                              color="primary"
                              startIcon={<UpgradeIcon fontSize="small" />}
                              onClick={() => onStartMigration(v.id)}
                              sx={{ textTransform: 'none', borderRadius: '8px', whiteSpace: 'nowrap' }}
                            >
                              Upgrade to Age PQ
                            </Button>
                          )}
                          {window.vault?.setDefaultVault && (
                            <Tooltip title={v.isDefault ? 'Default vault' : 'Set as default vault'}>
                              <span>
                                <IconButton
                                  size="small"
                                  disabled={busy || Boolean(v.isDefault)}
                                  aria-label={`Set ${v.alias} as default`}
                                  onClick={() => handleSetDefault(v)}
                                >
                                  {v.isDefault ? (
                                    <StarIcon fontSize="small" color="primary" />
                                  ) : (
                                    <StarBorderIcon fontSize="small" />
                                  )}
                                </IconButton>
                              </span>
                            </Tooltip>
                          )}
                          <Tooltip title="Unmount vault (does not delete files on disk)">
                            <IconButton
                              size="small"
                              color="error"
                              disabled={busy}
                              aria-label={`Unmount ${v.alias}`}
                              onClick={() => handleUnmount(v)}
                            >
                              <DeleteIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        </Box>
                      </Box>

                      {/* Metadata Grid */}
                      <Box
                        sx={{
                          display: 'grid',
                          gridTemplateColumns: 'auto 1fr',
                          columnGap: 2,
                          rowGap: 0.75,
                          alignItems: 'baseline',
                        }}
                      >
                        <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.04em', fontSize: '0.66rem' }}>
                          Path
                        </Typography>
                        <Typography
                          variant="caption"
                          sx={{
                            fontFamily: 'var(--font-mono)',
                            fontSize: '0.76rem',
                            wordBreak: 'break-all',
                            color: 'var(--color-on-surface-variant)',
                          }}
                        >
                          {v.path || 'Default system store'}
                        </Typography>

                        <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.04em', fontSize: '0.66rem' }}>
                          Remote
                        </Typography>
                        <Typography
                          variant="caption"
                          sx={{
                            fontFamily: v.remoteUrl ? 'var(--font-mono)' : 'inherit',
                            fontSize: '0.76rem',
                            wordBreak: 'break-all',
                            color: v.remoteUrl ? 'var(--color-on-surface-variant)' : 'var(--color-outline)',
                            fontStyle: v.remoteUrl ? 'normal' : 'italic',
                          }}
                        >
                          {v.remoteUrl || 'Local only'}
                        </Typography>

                        {v.identityFileNames && v.identityFileNames.length > 0 && (
                          <>
                            <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.04em', fontSize: '0.66rem' }}>
                              Identities
                            </Typography>
                            <Typography
                              variant="caption"
                              sx={{
                                fontFamily: 'var(--font-mono)',
                                fontSize: '0.76rem',
                                wordBreak: 'break-all',
                                color: 'var(--color-on-surface-variant)',
                              }}
                            >
                              {v.identityFileNames.join(', ')}
                            </Typography>
                          </>
                        )}
                      </Box>

                      {/* Action Footer */}
                      {(window.vault?.setRemote ||
                        (!v.readOnly && window.vault?.writeReadme) ||
                        (v.kind !== 'gopass' && window.fileTokens?.selectFile && window.vault?.setIdentityFile)) && (
                        <Box
                          sx={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: 1,
                            flexWrap: 'wrap',
                            pt: 1.25,
                            borderTop: '1px solid var(--color-surface-variant)',
                          }}
                        >
                          {window.vault?.setRemote && (
                            <Button
                              size="small"
                              variant="outlined"
                              disabled={busy}
                              startIcon={<CloudSyncIcon fontSize="small" />}
                              onClick={() => void handleOpenConfigureRemote(v)}
                              sx={{ textTransform: 'none', borderRadius: '8px' }}
                              data-testid={`configure-remote-btn-${v.id}`}
                            >
                              Configure Remote
                            </Button>
                          )}
                          {!v.readOnly && window.vault?.writeReadme && (
                            <Button
                              size="small"
                              variant="outlined"
                              disabled={busy}
                              startIcon={<DescriptionIcon fontSize="small" />}
                              onClick={() => void handleOpenReadmeDialog(v)}
                              sx={{ textTransform: 'none', borderRadius: '8px' }}
                              data-testid={`vault-readme-btn-${v.id}`}
                            >
                              README
                            </Button>
                          )}
                          {v.kind !== 'gopass' && window.fileTokens?.selectFile && window.vault?.setIdentityFile && (
                            <Button
                              size="small"
                              variant="outlined"
                              disabled={busy}
                              startIcon={<AttachFileIcon fontSize="small" />}
                              onClick={() => handleAttachIdentityFile(v)}
                              sx={{ textTransform: 'none', borderRadius: '8px' }}
                            >
                              Attach Identity File
                            </Button>
                          )}
                        </Box>
                      )}
                    </Box>
                  );
                })}
              </Box>
            )}
            <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
              Unmounting a vault only removes it from Void&apos;s registry; files on disk are never deleted.
            </Typography>
          </Box>
        )}

        {/* TAB 1: Create New Vault */}
        {tab === 1 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <TextField
              select
              fullWidth
              size="small"
              label="Vault Format"
              value={createKind}
              onChange={(e) => setCreateKind(e.target.value as VaultKind)}
              inputProps={{ 'data-testid': 'create-vault-kind' }}
            >
              <MenuItem value="void-native">Void Native (Age PQ — Recommended)</MenuItem>
              <MenuItem value="age-git">Age Git (Age PQ)</MenuItem>
              {legacyGopassAllowed && (
                <MenuItem value="gopass">gopass / GPG (Legacy)</MenuItem>
              )}
            </TextField>

            {createKind !== 'gopass' &&
              capabilities &&
              (!capabilities.ageAvailable || !capabilities.ageSupportsPQ) && (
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
                      : 'age is required to create Void Native or Age Git vaults.'}
                  </Typography>
                </Alert>
              )}

            <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
              <TextField
                size="small"
                label="Vault Alias"
                placeholder="e.g. personal"
                value={createAlias}
                onChange={(e) => setCreateAlias(e.target.value)}
                sx={{ flex: 2, minWidth: 200 }}
              />
              {createKind !== 'gopass' && (
                <Box sx={{ flex: 1, minWidth: 180, display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                  <TextField
                    select
                    size="small"
                    label="Version Control"
                    value={createVcs}
                    onChange={(e) => setCreateVcs(e.target.value as VcsKind)}
                    helperText={
                      jjInstalled
                        ? 'Default: jj (Jujutsu)'
                        : 'jj not found — using git fallback'
                    }
                    inputProps={{ 'data-testid': 'create-vault-vcs' }}
                  >
                    <MenuItem value="jj" disabled={!jjInstalled}>
                      jj (Jujutsu)
                    </MenuItem>
                    <MenuItem value="git">git</MenuItem>
                  </TextField>
                  {capabilities && !jjInstalled && (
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
              )}
            </Box>

            <TextField
              size="small"
              label="Repository Directory Path"
              placeholder="Choose a new or empty directory"
              value={createPath}
              onChange={(e) => {
                setCreatePathCustomized(true);
                setCreatePath(e.target.value);
              }}
              InputProps={{
                endAdornment: (
                  <InputAdornment position="end">
                    <Button
                      size="small"
                      onClick={() =>
                        handleBrowse((dir) => {
                          setCreatePathCustomized(true);
                          setCreatePath(dir);
                        })
                      }
                      sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }}
                    >
                      Browse...
                    </Button>
                  </InputAdornment>
                ),
              }}
            />

            {createKind !== 'gopass' && (
              <TextField
                size="small"
                multiline
                minRows={2}
                required={createKind === 'void-native'}
                label={
                  createKind === 'void-native'
                    ? 'Initial age Recipients (required, one per line)'
                    : 'Initial age Recipients (optional, one per line)'
                }
                helperText={
                  createKind === 'void-native'
                    ? 'At least 1 valid age recipient is required to initialize index.age. Comments start with #.'
                    : 'One recipient per line. Comments start with #.'
                }
                placeholder={'age1pq1... # Primary key\nage1pq1... # Offline recovery key'}
                value={createRecipients}
                onChange={(e) => setCreateRecipients(e.target.value)}
                InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '0.8rem' } }}
              />
            )}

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
                    {createRemoteUrl.trim() && (
                      <Chip size="small" color="success" variant="outlined" label="Configured" sx={{ height: 18, fontSize: '0.64rem' }} />
                    )}
                  </Box>
                </AccordionSummary>
                <AccordionDetails sx={{ display: 'flex', flexDirection: 'column', gap: 1.5, pt: 0 }}>
                  <RemoteRepoSetupPanel
                    remoteUrl={createRemoteUrl}
                    onRemoteUrlChange={setCreateRemoteUrl}
                    sshAuthMode={createSshAuthMode}
                    onSshAuthModeChange={setCreateSshAuthMode}
                    sshKey={createSshKey}
                    onSshKeyChange={setCreateSshKey}
                    keyId={createAlias.trim() || 'new-vault'}
                    keyLabel={`Void Vault (${createAlias.trim() || 'new-vault'})`}
                    disabled={busy}
                    onNotify={onNotify}
                    testIdPrefix="create-remote"
                  />
                  {createRemoteUrl.trim() && (
                    <FormControlLabel
                      control={
                        <Checkbox
                          size="small"
                          checked={createPushOnCreate}
                          onChange={(e) => setCreatePushOnCreate(e.target.checked)}
                        />
                      }
                      label={<Typography variant="body2">Push initial vault to remote now</Typography>}
                    />
                  )}
                </AccordionDetails>
              </Accordion>
            )}

            <VaultReadmeOptionCard
              mode="checkbox"
              checked={createWriteReadme}
              onCheckedChange={(val) => {
                setCreateReadmeTouched(true);
                setCreateWriteReadme(val);
              }}
              readmeExists={Boolean(createReadmeStatus?.exists)}
              readmeIsVoidManaged={Boolean(createReadmeStatus?.isVoidManaged)}
              isNested={Boolean(createReadmeStatus?.isNested)}
              relativeSubdir={createReadmeStatus?.relativeSubdir}
              previewMarkdown={createReadmeStatus?.previewMarkdown}
              onLoadPreview={
                window.vault?.previewReadme
                  ? async () => {
                      const status = await window.vault!.previewReadme!({
                        alias: createAlias.trim() || 'personal',
                        kind: createKind,
                        vcs: createKind !== 'gopass' ? createVcs : 'git',
                        path: createPath.trim() || undefined,
                        remoteUrl: createRemoteUrl.trim() || null,
                      });
                      setCreateReadmeStatus(status);
                      return status.previewMarkdown;
                    }
                  : undefined
              }
              disabled={busy}
              testIdPrefix="create-readme"
            />

            <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
              <Button
                variant="contained"
                disabled={
                  busy ||
                  (createKind === 'void-native' && parsedCreateRecipients.length === 0)
                }
                onClick={handleCreateVault}
                sx={{ textTransform: 'none', borderRadius: '8px' }}
              >
                Create Vault
              </Button>
            </Box>
          </Box>
        )}

        {/* TAB 2: Mount Existing Vault */}
        {tab === 2 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <TextField
              select
              fullWidth
              size="small"
              label="Vault Format"
              value={mountKind}
              onChange={(e) => setMountKind(e.target.value as VaultKind)}
            >
              <MenuItem value="void-native">Void Native (Age PQ)</MenuItem>
              <MenuItem value="age-git">Age Git (Age PQ)</MenuItem>
              <MenuItem value="gopass">gopass / GPG (Classical)</MenuItem>
            </TextField>

            <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
              <TextField
                size="small"
                label="Vault Alias"
                placeholder="e.g. work"
                value={mountAlias}
                onChange={(e) => setMountAlias(e.target.value)}
                sx={{ flex: 2, minWidth: 200 }}
              />
              {mountKind !== 'gopass' && (
                <TextField
                  select
                  size="small"
                  label="Version Control"
                  value={mountVcs}
                  onChange={(e) => setMountVcs(e.target.value as VcsKind)}
                  sx={{ flex: 1, minWidth: 160 }}
                >
                  <MenuItem value="jj">jj (Jujutsu)</MenuItem>
                  <MenuItem value="git">git</MenuItem>
                </TextField>
              )}
            </Box>

            <TextField
              size="small"
              label="Existing Directory Path"
              placeholder="Absolute path to vault directory"
              value={mountPath}
              onChange={(e) => setMountPath(e.target.value)}
              InputProps={{
                endAdornment: (
                  <InputAdornment position="end">
                    <Button
                      size="small"
                      onClick={() => handleBrowse(setMountPath)}
                      sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }}
                    >
                      Browse...
                    </Button>
                  </InputAdornment>
                ),
              }}
            />

            <FormControlLabel
              control={
                <Checkbox
                  size="small"
                  checked={mountReadOnly}
                  onChange={(e) => setMountReadOnly(e.target.checked)}
                />
              }
              label={<Typography variant="body2">Mount as Read-Only</Typography>}
            />

            <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
              <Button
                variant="contained"
                disabled={busy}
                onClick={handleMountVault}
                sx={{ textTransform: 'none', borderRadius: '8px' }}
              >
                Mount Vault
              </Button>
            </Box>
          </Box>
        )}

        {/* TAB 3: Identities & Keys */}
        {tab === 3 && (
          <IdentityManagerPanel
            vaults={vaults}
            open={open && tab === 3}
            onRecipientsChanged={() => {
              void loadCapabilities();
              onRefresh();
            }}
          />
        )}

        {/* TAB 4: Clone from Remote */}
        {tab === 4 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
            <Box
              sx={{
                border: '1px solid var(--color-surface-variant)',
                borderRadius: '14px',
                p: 2.25,
                display: 'flex',
                flexDirection: 'column',
                gap: 2,
                backgroundColor: 'rgba(255, 255, 255, 0.015)',
              }}
            >
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  Repository & SSH Access
                </Typography>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.5 }}>
                  Paste an existing Git/SSH repository URL. Void clones it and automatically detects whether it is a <strong>Void Native (Age PQ)</strong>, <strong>Age Git</strong>, or <strong>gopass (GPG)</strong> vault.
                </Typography>
              </Box>

              <RemoteRepoSetupPanel
                remoteUrl={cloneRemoteUrl}
                onRemoteUrlChange={setCloneRemoteUrl}
                sshAuthMode={cloneSshAuthMode}
                onSshAuthModeChange={setCloneSshAuthMode}
                sshKey={cloneSshKey}
                onSshKeyChange={setCloneSshKey}
                keyId={cloneAlias.trim() || deriveAliasClient(cloneRemoteUrl) || 'cloned-vault'}
                keyLabel={`Void Vault (${cloneAlias.trim() || deriveAliasClient(cloneRemoteUrl) || 'clone'})`}
                disabled={cloneBusy}
                onNotify={onNotify}
                testIdPrefix="clone-remote"
              />
            </Box>

            <Box
              sx={{
                border: '1px solid var(--color-surface-variant)',
                borderRadius: '14px',
                p: 2.25,
                display: 'flex',
                flexDirection: 'column',
                gap: 2,
                backgroundColor: 'rgba(255, 255, 255, 0.015)',
              }}
            >
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                Local Vault Destination
              </Typography>

              <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>
                <TextField
                  size="small"
                  label="Vault Alias"
                  placeholder="e.g. personal"
                  value={cloneAlias}
                  onChange={(e) => {
                    setCloneAliasCustomized(true);
                    setCloneAlias(e.target.value);
                  }}
                  sx={{ flex: 2, minWidth: 220 }}
                  inputProps={{ 'data-testid': 'clone-vault-alias' }}
                />
                <TextField
                  select
                  size="small"
                  label="Version Control"
                  value={cloneVcs}
                  onChange={(e) => setCloneVcs(e.target.value as VcsKind)}
                  sx={{ flex: 1, minWidth: 180 }}
                >
                  <MenuItem value="jj" disabled={!jjInstalled}>
                    jj (Jujutsu)
                  </MenuItem>
                  <MenuItem value="git">git</MenuItem>
                </TextField>
              </Box>

              <TextField
                size="small"
                label="Destination Directory Path"
                placeholder="Choose a new or empty directory"
                value={clonePath}
                onChange={(e) => {
                  setClonePathCustomized(true);
                  setClonePath(e.target.value);
                }}
                inputProps={{ 'data-testid': 'clone-vault-path' }}
                InputProps={{
                  endAdornment: (
                    <InputAdornment position="end">
                      <Button
                        size="small"
                        onClick={() =>
                          handleBrowse((dir) => {
                            setClonePathCustomized(true);
                            setClonePath(dir);
                          })
                        }
                        sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }}
                      >
                        Browse...
                      </Button>
                    </InputAdornment>
                  ),
                }}
              />

              <FormControlLabel
                control={
                  <Checkbox
                    size="small"
                    checked={cloneReadOnly}
                    onChange={(e) => setCloneReadOnly(e.target.checked)}
                  />
                }
                label={<Typography variant="body2">Mount as Read-Only</Typography>}
              />
            </Box>

            {cloneResult && (
              <Alert
                severity="success"
                data-testid="clone-vault-result"
                action={
                  cloneResult.needsIdentityAttachment &&
                  window.fileTokens?.selectFile &&
                  window.vault?.setIdentityFile ? (
                    <Button
                      size="small"
                      color="inherit"
                      variant="outlined"
                      onClick={() => void handleAttachIdentityFile(cloneResult.vault)}
                      sx={{ textTransform: 'none', borderRadius: '8px' }}
                    >
                      Attach Identity File
                    </Button>
                  ) : undefined
                }
              >
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  Cloned &ldquo;{cloneResult.vault.alias}&rdquo; as {getVaultKindBadge(cloneResult.detectedKind).label}
                </Typography>
                {cloneResult.needsIdentityAttachment && (
                  <Typography variant="caption" sx={{ display: 'block' }}>
                    Attach your YubiKey identity stub or Age key file to unlock this vault.
                  </Typography>
                )}
              </Alert>
            )}

            <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1 }}>
              {cloneResult && (
                <Button
                  variant="outlined"
                  onClick={() => setTab(0)}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  View Mounted Vaults
                </Button>
              )}
              <Button
                variant="contained"
                disabled={cloneBusy || !cloneRemoteUrl.trim() || !clonePath.trim()}
                startIcon={cloneBusy ? <CircularProgress size={16} /> : <CloudSyncIcon fontSize="small" />}
                onClick={() => void handleCloneVault()}
                sx={{ textTransform: 'none', borderRadius: '8px' }}
                data-testid="clone-vault-submit-btn"
              >
                {cloneBusy ? 'Cloning & Detecting…' : 'Clone & Auto-Detect Vault'}
              </Button>
            </Box>
          </Box>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} variant="outlined">
          Close
        </Button>
      </DialogActions>

      {/* Configure Remote Sub-Dialog */}
      <Dialog
        open={Boolean(remoteTargetVault)}
        onClose={() => !editRemoteBusy && setRemoteTargetVault(null)}
        maxWidth="sm"
        fullWidth
        data-testid="configure-remote-dialog"
      >
        <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
          Configure Remote — {remoteTargetVault?.alias}
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
          {editRemoteError && (
            <Alert severity="error" onClose={() => setEditRemoteError('')}>
              {editRemoteError}
            </Alert>
          )}
          {remoteTargetVault && (
            <>
              <RemoteRepoSetupPanel
                remoteUrl={editRemoteUrl}
                onRemoteUrlChange={setEditRemoteUrl}
                sshAuthMode={editSshAuthMode}
                onSshAuthModeChange={setEditSshAuthMode}
                sshKey={editSshKey}
                onSshKeyChange={setEditSshKey}
                keyId={remoteTargetVault.id}
                keyLabel={`Void Vault (${remoteTargetVault.alias})`}
                disabled={editRemoteBusy}
                onNotify={onNotify}
                testIdPrefix="edit-remote"
              />
              {!remoteTargetVault.readOnly && editRemoteUrl.trim() && (
                <VaultReadmeOptionCard
                  mode="checkbox"
                  checked={editWriteReadme}
                  onCheckedChange={setEditWriteReadme}
                  readmeExists={Boolean(editReadmeStatus?.exists)}
                  readmeIsVoidManaged={Boolean(editReadmeStatus?.isVoidManaged)}
                  isNested={Boolean(editReadmeStatus?.isNested)}
                  relativeSubdir={editReadmeStatus?.relativeSubdir}
                  previewMarkdown={editReadmeStatus?.previewMarkdown || undefined}
                  onLoadPreview={
                    window.vault?.getReadmeStatus
                      ? async () => {
                          const status = await window.vault!.getReadmeStatus!(remoteTargetVault.id);
                          setEditReadmeStatus(status);
                          return status.previewMarkdown;
                        }
                      : undefined
                  }
                  disabled={editRemoteBusy}
                  testIdPrefix="edit-remote-readme"
                />
              )}
            </>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2, justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
          <Button
            color="error"
            variant="text"
            disabled={editRemoteBusy || !remoteTargetVault?.remoteUrl}
            onClick={() => void handleSaveRemote(false, true)}
            sx={{ textTransform: 'none' }}
          >
            Remove Remote
          </Button>
          <Box sx={{ display: 'flex', gap: 1 }}>
            <Button
              variant="outlined"
              disabled={editRemoteBusy}
              onClick={() => setRemoteTargetVault(null)}
              sx={{ textTransform: 'none' }}
            >
              Cancel
            </Button>
            <Button
              variant="outlined"
              disabled={editRemoteBusy || !editRemoteUrl.trim()}
              onClick={() => void handleSaveRemote(false, false)}
              sx={{ textTransform: 'none' }}
            >
              Save
            </Button>
            <Button
              variant="contained"
              disabled={editRemoteBusy || !editRemoteUrl.trim()}
              onClick={() => void handleSaveRemote(true, false)}
              sx={{ textTransform: 'none' }}
              data-testid="save-and-sync-remote-btn"
            >
              {editRemoteBusy ? 'Saving…' : 'Save & Sync Now'}
            </Button>
          </Box>
        </DialogActions>
      </Dialog>

      {/* Repository README Sub-Dialog (Tab 0) */}
      <Dialog
        open={Boolean(readmeTargetVault)}
        onClose={() => !readmeDialogBusy && setReadmeTargetVault(null)}
        maxWidth="sm"
        fullWidth
        data-testid="vault-readme-dialog"
      >
        <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
          README.md — {readmeTargetVault?.alias}
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1 }}>
          {readmeTargetVault && (
            <VaultReadmeOptionCard
              mode="action"
              readmeExists={Boolean(readmeDialogStatus?.exists)}
              readmeIsVoidManaged={Boolean(readmeDialogStatus?.isVoidManaged)}
              isNested={Boolean(readmeDialogStatus?.isNested)}
              relativeSubdir={readmeDialogStatus?.relativeSubdir}
              previewMarkdown={readmeDialogStatus?.previewMarkdown}
              onLoadPreview={
                window.vault?.getReadmeStatus
                  ? async () => {
                      const status = await window.vault!.getReadmeStatus!(readmeTargetVault.id);
                      setReadmeDialogStatus(status);
                      return status.previewMarkdown;
                    }
                  : undefined
              }
              hasRemote={Boolean(readmeTargetVault.remoteUrl)}
              busy={readmeDialogBusy}
              onWrite={(opts) => handleWriteVaultReadme(opts)}
              statusMessage={readmeDialogMsg}
              testIdPrefix="vault-dialog-readme"
            />
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button
            onClick={() => setReadmeTargetVault(null)}
            disabled={readmeDialogBusy}
            variant="outlined"
            sx={{ textTransform: 'none' }}
          >
            Close
          </Button>
        </DialogActions>
      </Dialog>
    </Dialog>
  );
}
