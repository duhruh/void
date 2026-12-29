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
import type {
  VaultDescriptor,
  VaultKind,
  VcsCapabilities,
  VcsKind,
} from '../../main/core/types';
import type { InstallableToolId } from '../../main/toolInstaller';
import IdentityManagerPanel from './IdentityManagerPanel';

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

  // Mount Existing Vault form state
  const [mountKind, setMountKind] = useState<VaultKind>('void-native');
  const [mountAlias, setMountAlias] = useState('');
  const [mountPath, setMountPath] = useState('');
  const [mountVcs, setMountVcs] = useState<VcsKind>('jj');
  const [mountReadOnly, setMountReadOnly] = useState(false);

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
    } catch {
      setCapabilities(null);
      setCreateVcs('git');
      setMountVcs('git');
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
        </Tabs>
      </Box>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 2.5, minHeight: 340 }}>
        {error && (
          <Alert severity="error" onClose={() => setError('')}>
            {error}
          </Alert>
        )}

        {/* TAB 0: Mounted Vaults */}
        {tab === 0 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            {vaults.length === 0 ? (
              <Typography variant="body2" sx={{ color: 'var(--color-outline)', py: 3, textAlign: 'center' }}>
                No vaults mounted yet. Create a new Void Native (Age PQ) vault or mount an existing store.
              </Typography>
            ) : (
              <List sx={{ border: '1px solid var(--color-surface-variant)', borderRadius: '12px', p: 0 }}>
                {vaults.map((v) => {
                  const badge = getVaultKindBadge(v.kind);
                  return (
                    <ListItem
                      key={v.id}
                      data-testid={`vault-row-${v.id}`}
                      sx={{
                        borderBottom: '1px solid var(--color-surface-variant)',
                        '&:last-child': { borderBottom: 'none' },
                        flexWrap: 'wrap',
                        gap: 1,
                      }}
                      secondaryAction={
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                          {v.kind === 'gopass' && (
                            <Button
                              size="small"
                              variant="outlined"
                              color="primary"
                              startIcon={<UpgradeIcon fontSize="small" />}
                              onClick={() => onStartMigration(v.id)}
                              sx={{ textTransform: 'none', borderRadius: '8px' }}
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
                      }
                    >
                      <ListItemText
                        primary={
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap', pr: 24 }}>
                            <Typography variant="body2" sx={{ fontWeight: 600 }}>
                              {v.alias === 'root' ? 'Root Store (root)' : v.alias}
                            </Typography>
                            <Chip
                              size="small"
                              label={badge.label}
                              color={badge.color}
                              sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
                            />
                            {v.vcs && (
                              <Chip
                                size="small"
                                variant="outlined"
                                label={v.vcs}
                                sx={{ height: 20, fontSize: '0.68rem', fontFamily: 'var(--font-mono)' }}
                              />
                            )}
                            {v.isDefault && (
                              <Chip size="small" variant="outlined" color="primary" label="Default" sx={{ height: 20, fontSize: '0.68rem' }} />
                            )}
                            {v.readOnly && (
                              <Chip size="small" variant="outlined" color="default" label="Read-Only" sx={{ height: 20, fontSize: '0.68rem' }} />
                            )}
                            {v.needsRotation && (
                              <Chip size="small" color="warning" label="Rotation required" sx={{ height: 20, fontSize: '0.68rem' }} />
                            )}
                            {v.kind !== 'gopass' && window.fileTokens?.selectFile && window.vault?.setIdentityFile && (
                              <Button
                                size="small"
                                variant="text"
                                disabled={busy}
                                onClick={() => handleAttachIdentityFile(v)}
                                sx={{ textTransform: 'none', fontSize: '0.68rem', py: 0, px: 0.5, minWidth: 'auto' }}
                              >
                                Attach Identity File
                              </Button>
                            )}
                          </Box>
                        }
                        secondary={
                          <>
                            {v.path || 'Default system store'}
                            {v.identityFileNames && v.identityFileNames.length > 0
                              ? ` · Identities: ${v.identityFileNames.join(', ')}`
                              : ''}
                          </>
                        }
                        secondaryTypographyProps={{
                          style: { wordBreak: 'break-all', fontFamily: 'var(--font-mono)', fontSize: '0.72rem' },
                        }}
                      />
                    </ListItem>
                  );
                })}
              </List>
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
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} variant="outlined">
          Close
        </Button>
      </DialogActions>
    </Dialog>
  );
}
