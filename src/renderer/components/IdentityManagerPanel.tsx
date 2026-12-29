import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  IconButton,
  MenuItem,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import ContentCopyIcon from '@mui/icons-material/ContentCopyOutlined';
import CheckIcon from '@mui/icons-material/CheckOutlined';
import DeleteIcon from '@mui/icons-material/DeleteOutlineOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import SyncLockIcon from '@mui/icons-material/SyncLockOutlined';
import SecurityIcon from '@mui/icons-material/SecurityOutlined';
import WarningIcon from '@mui/icons-material/WarningAmberOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import DownloadIcon from '@mui/icons-material/DownloadOutlined';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import type {
  IdentityInventory,
  RecipientInfo,
  VaultDescriptor,
} from '../../main/core/types';
import type { InstallableToolId } from '../../main/toolInstaller';

const AGE_RELEASES_URL = 'https://github.com/FiloSottile/age/releases/latest';
const PLUGIN_FALLBACK_URLS: Record<string, string> = {
  'age-plugin-yubikey': 'https://github.com/str4d/age-plugin-yubikey/releases/latest',
  'age-plugin-fido2-hmac': 'https://github.com/olastor/age-plugin-fido2-hmac/releases/latest',
  'age-plugin-tpm': 'https://github.com/Foxboron/age-plugin-tpm/releases/latest',
  'age-plugin-se': 'https://github.com/remko/age-plugin-se/releases/latest',
};

export interface IdentityManagerPanelProps {
  vaults?: VaultDescriptor[];
  selectedVaultId?: string;
  open?: boolean;
  onRecipientsChanged?: () => void;
}

const DEFAULT_YUBIKEY_CAVEAT =
  'Current YubiKey silicon lacks native ML-KEM support. Hybrid post-quantum (age1pq1...) ' +
  'recipients with age-plugin-yubikey use a PIN-protected software-hybrid secret until ' +
  'native ML-KEM YubiKey silicon ships.';

function truncateRecipientId(id: string): string {
  if (id.length <= 56) {
    return id;
  }
  return `${id.slice(0, 28)}…${id.slice(-14)}`;
}

function getRecipientBadge(recipient: RecipientInfo): {
  label: string;
  color: 'success' | 'info' | 'warning' | 'default';
} {
  if (recipient.isPostQuantum || recipient.kind === 'age-pq') {
    return { label: 'Age PQ', color: 'success' };
  }
  if (recipient.isHardwareBacked || recipient.kind === 'age-plugin') {
    return { label: recipient.algorithm ? `Plugin · ${recipient.algorithm}` : 'Hardware', color: 'info' };
  }
  if (recipient.kind === 'openpgp') {
    return { label: 'OpenPGP', color: 'warning' };
  }
  return { label: 'X25519', color: 'default' };
}

export default function IdentityManagerPanel({
  vaults = [],
  selectedVaultId: propVaultId,
  open = true,
  onRecipientsChanged,
}: IdentityManagerPanelProps) {
  const ageVaults = vaults.filter((v) => v.kind === 'void-native' || v.kind === 'age-git');
  const [selectedVaultId, setSelectedVaultId] = useState<string>(
    propVaultId && ageVaults.some((v) => v.id === propVaultId)
      ? propVaultId
      : ageVaults[0]?.id || ''
  );

  const [inventory, setInventory] = useState<IdentityInventory | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [statusMessage, setStatusMessage] = useState('');
  const [recipients, setRecipients] = useState<RecipientInfo[]>([]);
  const [newRecipient, setNewRecipient] = useState('');
  const [mutating, setMutating] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);
  const [installingTool, setInstallingTool] = useState<InstallableToolId | null>(null);
  const [fallbackDownloadUrl, setFallbackDownloadUrl] = useState<string | null>(null);

  useEffect(() => {
    if (propVaultId && ageVaults.some((v) => v.id === propVaultId)) {
      setSelectedVaultId(propVaultId);
    } else if (!selectedVaultId && ageVaults.length > 0) {
      setSelectedVaultId(ageVaults[0].id);
    } else if (selectedVaultId && !ageVaults.some((v) => v.id === selectedVaultId)) {
      setSelectedVaultId(ageVaults[0]?.id || '');
    }
  }, [propVaultId, vaults]);

  const loadInventory = useCallback(async () => {
    if (!window.vault?.listIdentities) {
      return;
    }
    setLoading(true);
    setError('');
    try {
      const next = await window.vault.listIdentities();
      setInventory(next);
    } catch (err: any) {
      setError(err?.message || 'Failed to inspect identities and plugins.');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadRecipients = useCallback(async (vaultId: string) => {
    if (!vaultId || !window.vault?.getRecipients) {
      setRecipients([]);
      return;
    }
    try {
      const list = await window.vault.getRecipients(vaultId);
      setRecipients(list);
    } catch (err: any) {
      setError(err?.message || 'Failed to load vault recipients.');
    }
  }, []);

  useEffect(() => {
    if (open) {
      loadInventory();
    }
  }, [open, loadInventory]);

  useEffect(() => {
    if (open && selectedVaultId) {
      loadRecipients(selectedVaultId);
    }
  }, [open, selectedVaultId, loadRecipients]);

  const handleCopy = async (id: string, command: string) => {
    try {
      if (window.clipboard?.writeText) {
        await window.clipboard.writeText(command, false);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(command);
      }
      setCopiedCmd(id);
      setTimeout(() => {
        setCopiedCmd((prev) => (prev === id ? null : prev));
      }, 1500);
    } catch {
      // Ignore clipboard failures in UI.
    }
  };

  const handleAddRecipient = async () => {
    const trimmed = newRecipient.trim();
    if (!trimmed || !selectedVaultId || !window.vault?.addRecipient) {
      return;
    }
    setMutating(true);
    setError('');
    setStatusMessage('');
    try {
      const updated = await window.vault.addRecipient(selectedVaultId, trimmed);
      setRecipients(updated);
      setNewRecipient('');
      setStatusMessage('Recipient added. Run Rotate & Re-encrypt to update existing entries.');
      onRecipientsChanged?.();
    } catch (err: any) {
      setError(err?.message || 'Failed to add recipient.');
    } finally {
      setMutating(false);
    }
  };

  const handleRemoveRecipient = async (recipientId: string) => {
    if (!selectedVaultId || !window.vault?.removeRecipient) {
      return;
    }
    setMutating(true);
    setError('');
    setStatusMessage('');
    try {
      const updated = await window.vault.removeRecipient(selectedVaultId, recipientId);
      setRecipients(updated);
      setStatusMessage('Recipient removed. Run Rotate & Re-encrypt to revoke access on existing entries.');
      onRecipientsChanged?.();
    } catch (err: any) {
      setError(err?.message || 'Failed to remove recipient.');
    } finally {
      setMutating(false);
    }
  };

  const handleRotate = async () => {
    if (!selectedVaultId || !window.vault?.rotateRecipients) {
      return;
    }
    setMutating(true);
    setError('');
    setStatusMessage('');
    try {
      const res = await window.vault.rotateRecipients(selectedVaultId);
      setRecipients(res.recipients);
      setStatusMessage(
        `Re-encrypted ${res.rotatedEntries} entries (${res.binaryEntries} binary) under ${res.recipients.length} recipient(s).`
      );
      onRecipientsChanged?.();
    } catch (err: any) {
      setError(err?.message || 'Failed to rotate and re-encrypt vault.');
    } finally {
      setMutating(false);
    }
  };

  const handleAttachIdentityFile = async () => {
    if (!selectedVaultId || !window.fileTokens?.selectFile || !window.vault?.setIdentityFile) {
      return;
    }
    setMutating(true);
    setError('');
    setStatusMessage('');
    try {
      const selected = await window.fileTokens.selectFile();
      if (!selected) {
        return;
      }
      await window.vault.setIdentityFile(selectedVaultId, selected.token);
      setStatusMessage(`Attached identity file "${selected.name}".`);
      onRecipientsChanged?.();
    } catch (err: any) {
      setError(err?.message || 'Failed to attach identity file.');
    } finally {
      setMutating(false);
    }
  };

  const handleOpenExternal = async (url: string) => {
    try {
      await window.windowControl?.openExternal(url);
    } catch {
      // Ignore external link failures in UI.
    }
  };

  const handleInstallTool = async (toolId: InstallableToolId, fallbackUrl?: string) => {
    if (!window.security?.installTool) {
      if (fallbackUrl) {
        await handleOpenExternal(fallbackUrl);
      }
      return;
    }
    setInstallingTool(toolId);
    setError('');
    setStatusMessage('');
    setFallbackDownloadUrl(null);
    try {
      const res = await window.security.installTool(toolId);
      if (!res.ok) {
        setError(res.error || `Failed to install ${toolId}.`);
        setFallbackDownloadUrl(res.fallbackUrl || fallbackUrl || null);
        return;
      }
      setStatusMessage(res.message || `Installed ${toolId}.`);
      await loadInventory();
      onRecipientsChanged?.();
    } catch (err: any) {
      setError(err?.message || `Failed to install ${toolId}.`);
      setFallbackDownloadUrl(fallbackUrl || null);
    } finally {
      setInstallingTool(null);
    }
  };

  const selectedVault = ageVaults.find((v) => v.id === selectedVaultId) || null;
  const caveatText = inventory?.age.yubikeyPqCaveat || DEFAULT_YUBIKEY_CAVEAT;

  return (
    <Box
      data-testid="identity-manager-panel"
      sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <KeyIcon fontSize="small" sx={{ color: 'var(--color-primary)' }} />
          <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
            Identity & Key Manager
          </Typography>
        </Box>
        <Button
          size="small"
          variant="outlined"
          startIcon={loading ? <CircularProgress size={14} /> : <RefreshIcon fontSize="small" />}
          onClick={() => {
            loadInventory();
            if (selectedVaultId) loadRecipients(selectedVaultId);
          }}
          disabled={loading}
          sx={{ textTransform: 'none', borderRadius: '8px' }}
        >
          Refresh
        </Button>
      </Box>

      {error && (
        <Alert
          severity="error"
          onClose={() => {
            setError('');
            setFallbackDownloadUrl(null);
          }}
          action={
            fallbackDownloadUrl ? (
              <Button
                color="inherit"
                size="small"
                endIcon={<OpenInNewIcon fontSize="small" />}
                onClick={() => handleOpenExternal(fallbackDownloadUrl)}
                sx={{ textTransform: 'none' }}
              >
                Download Page
              </Button>
            ) : undefined
          }
        >
          {error}
        </Alert>
      )}
      {statusMessage && (
        <Alert severity="success" onClose={() => setStatusMessage('')}>
          {statusMessage}
        </Alert>
      )}

      {/* AGE & HARDWARE PLUGINS */}
      <Box
        sx={{
          border: '1px solid var(--color-surface-variant)',
          borderRadius: '14px',
          p: 2,
          display: 'flex',
          flexDirection: 'column',
          gap: 1.5,
          backgroundColor: 'rgba(103, 80, 164, 0.025)',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <SecurityIcon fontSize="small" sx={{ color: 'var(--color-primary)' }} />
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              age & Hardware Plugins
            </Typography>
          </Box>
          {inventory && (
            <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap', alignItems: 'center' }}>
              <Chip
                size="small"
                color={inventory.age.available ? 'success' : 'error'}
                label={
                  inventory.age.available
                    ? `${inventory.age.binary || 'age'}${inventory.age.version ? ` v${inventory.age.version}` : ''}`
                    : 'age missing'
                }
              />
              <Chip
                size="small"
                variant="outlined"
                color={inventory.age.supportsPQ ? 'success' : 'warning'}
                label={inventory.age.supportsPQ ? 'PQ Ready (age1pq1)' : 'Upgrade to age v1.3+'}
              />
              {(!inventory.age.available || !inventory.age.supportsPQ) && (
                <>
                  <Button
                    size="small"
                    variant="contained"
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
                    {inventory.age.available ? 'Upgrade age' : 'Install age'}
                  </Button>
                  <Button
                    size="small"
                    variant="text"
                    endIcon={<OpenInNewIcon fontSize="small" />}
                    onClick={() => handleOpenExternal(AGE_RELEASES_URL)}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                  >
                    Download Page
                  </Button>
                </>
              )}
            </Box>
          )}
        </Box>

        <Alert
          severity="warning"
          icon={<WarningIcon fontSize="small" />}
          data-testid="yubikey-pq-caveat"
          sx={{ py: 0.5 }}
        >
          <Typography variant="caption" sx={{ display: 'block', lineHeight: 1.45 }}>
            <strong>YubiKey PQ Caveat:</strong> {caveatText}
          </Typography>
        </Alert>

        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.5 }}>
          Optional hardware plugins for <strong>age</strong> vaults — not required for classic gopass/GPG vaults or standard <code>age1pq1...</code> software keys.{' '}
          <code>age-plugin-yubikey</code> uses your YubiKey&apos;s separate <strong>PIV</strong> applet and never modifies or resets your existing GPG/OpenPGP keys.
          Interactive in-app hardware PIN prompts are planned for <strong>Void Gatekeeper (Milestone 3)</strong>, so a local <code>age1pq1...</code> identity file is recommended for in-app decryption today.
        </Typography>

        {/* Plugin Matrix */}
        {inventory && (
          <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 1 }}>
            {inventory.age.plugins.map((plugin) => {
              const pluginUrl = plugin.downloadUrl || PLUGIN_FALLBACK_URLS[plugin.binary];
              const isInstalling = installingTool === plugin.binary;
              return (
                <Box
                  key={plugin.name}
                  data-testid={`plugin-card-${plugin.name}`}
                  sx={{
                    border: '1px solid var(--color-surface-variant)',
                    borderRadius: '10px',
                    p: 1.25,
                    backgroundColor: 'var(--color-surface)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 0.5,
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 0.5 }}>
                    <Typography variant="body2" sx={{ fontWeight: 600, fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>
                      {plugin.binary}
                    </Typography>
                    <Chip
                      size="small"
                      color={plugin.available ? 'success' : 'default'}
                      variant={plugin.available ? 'filled' : 'outlined'}
                      label={
                        plugin.available
                          ? plugin.version
                            ? `Installed v${plugin.version}`
                            : 'Installed'
                          : plugin.platformSupported
                            ? 'Optional · Not installed'
                            : 'Unsupported OS'
                      }
                      sx={{ height: 20, fontSize: '0.68rem' }}
                    />
                  </Box>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontFamily: 'var(--font-mono)', fontSize: '0.68rem' }}>
                    Prefix: {plugin.recipientPrefix}...
                  </Typography>
                  {!plugin.available && (
                    <>
                      <Typography variant="caption" sx={{ color: 'var(--color-outline)', lineHeight: 1.35 }}>
                        {plugin.setupGuide}
                      </Typography>
                      {plugin.platformSupported && (
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap', mt: 0.5 }}>
                          <Button
                            size="small"
                            variant="outlined"
                            disabled={installingTool !== null}
                            startIcon={isInstalling ? <CircularProgress size={14} /> : <DownloadIcon fontSize="small" />}
                            aria-label={`Install ${plugin.binary}`}
                            onClick={() =>
                              handleInstallTool(plugin.binary as InstallableToolId, pluginUrl)
                            }
                            sx={{ textTransform: 'none', borderRadius: '8px' }}
                          >
                            Install
                          </Button>
                          {pluginUrl && (
                            <Button
                              size="small"
                              variant="text"
                              endIcon={<OpenInNewIcon fontSize="small" />}
                              aria-label={`Download page for ${plugin.binary}`}
                              onClick={() => handleOpenExternal(pluginUrl)}
                              sx={{ textTransform: 'none', borderRadius: '8px' }}
                            >
                              Download Page
                            </Button>
                          )}
                        </Box>
                      )}
                    </>
                  )}
                </Box>
              );
            })}
          </Box>
        )}

        {/* Vault Recipients Lifecycle */}
        <Box sx={{ mt: 0.5, display: 'flex', flexDirection: 'column', gap: 1.25 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              Vault Recipients Lifecycle
            </Typography>
            {ageVaults.length > 0 && (
              <TextField
                select
                size="small"
                label="Target Vault"
                value={selectedVaultId}
                onChange={(e) => setSelectedVaultId(e.target.value)}
                sx={{ minWidth: 200 }}
              >
                {ageVaults.map((v) => (
                  <MenuItem key={v.id} value={v.id}>
                    {v.alias} ({v.kind === 'void-native' ? 'Void Native' : 'Age Git'})
                  </MenuItem>
                ))}
              </TextField>
            )}
          </Box>

          {ageVaults.length === 0 ? (
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              No Void Native or Age Git vaults mounted yet. Create or migrate a vault to manage age recipients directly.
            </Typography>
          ) : (
            <>
              {selectedVault?.needsRotation && (
                <Alert
                  severity="warning"
                  icon={<WarningIcon fontSize="small" />}
                  data-testid="rotation-required-banner"
                >
                  <Typography variant="caption" sx={{ fontWeight: 600 }}>
                    Rotation required:
                  </Typography>{' '}
                  <Typography variant="caption">
                    Recipients changed since the last re-encryption. Click &quot;Rotate &amp; Re-encrypt&quot; so all existing entries match the current recipient list.
                  </Typography>
                </Alert>
              )}

              {window.fileTokens?.selectFile && window.vault?.setIdentityFile && (
                <Box
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: 1,
                    p: 1,
                    borderRadius: '8px',
                    border: '1px solid var(--color-surface-variant)',
                    backgroundColor: 'var(--color-surface)',
                  }}
                >
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    <strong>Identity File Path:</strong>{' '}
                    {selectedVault?.identityFileNames && selectedVault.identityFileNames.length > 0
                      ? selectedVault.identityFileNames.join(', ')
                      : 'Default / none attached (select a file; raw secret keys are never pasted)'}
                  </Typography>
                  <Button
                    size="small"
                    variant="outlined"
                    disabled={mutating}
                    onClick={handleAttachIdentityFile}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                  >
                    Attach Identity File...
                  </Button>
                </Box>
              )}

              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                {recipients.length === 0 ? (
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    No recipients configured on this vault yet.
                  </Typography>
                ) : (
                  recipients.map((r) => {
                    const badge = getRecipientBadge(r);
                    const isLast = recipients.length <= 1;
                    const copyKeyId = `recipient-${r.id}`;
                    const isRecipientCopied = copiedCmd === copyKeyId;
                    return (
                      <Box
                        key={r.id}
                        data-testid={`recipient-row-${r.id}`}
                        sx={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 1.25,
                          p: 1.5,
                          borderRadius: '10px',
                          border: '1px solid var(--color-surface-variant)',
                          backgroundColor: 'var(--color-surface)',
                        }}
                      >
                        <Box sx={{ minWidth: 0, flex: 1 }}>
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                            <Chip size="small" label={badge.label} color={badge.color} sx={{ height: 20, fontSize: '0.68rem' }} />
                            {r.label && (
                              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                                {r.label}
                              </Typography>
                            )}
                          </Box>
                          <Tooltip title={r.id.length > 56 ? 'Full key hidden — use copy button to copy' : ''}>
                            <Typography
                              variant="caption"
                              noWrap
                              data-testid={`recipient-text-${r.id}`}
                              sx={{
                                fontFamily: 'var(--font-mono)',
                                color: 'var(--color-on-surface-variant)',
                                display: 'block',
                                mt: 0.5,
                              }}
                            >
                              {truncateRecipientId(r.id)}
                            </Typography>
                          </Tooltip>
                        </Box>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, flexShrink: 0 }}>
                          <Tooltip title={isRecipientCopied ? 'Copied!' : 'Copy full recipient key'}>
                            <IconButton
                              size="small"
                              aria-label={`Copy recipient ${r.id}`}
                              onClick={() => handleCopy(copyKeyId, r.id)}
                            >
                              {isRecipientCopied ? (
                                <CheckIcon fontSize="small" color="success" />
                              ) : (
                                <ContentCopyIcon fontSize="small" />
                              )}
                            </IconButton>
                          </Tooltip>
                          <Tooltip
                            title={
                              isLast
                                ? 'Cannot remove the last remaining recipient (lockout protection)'
                                : 'Remove recipient'
                            }
                          >
                            <span>
                              <IconButton
                                size="small"
                                color="error"
                                aria-label={`Remove recipient ${r.id}`}
                                disabled={mutating || isLast}
                                onClick={() => handleRemoveRecipient(r.id)}
                              >
                                <DeleteIcon fontSize="small" />
                              </IconButton>
                            </span>
                          </Tooltip>
                        </Box>
                      </Box>
                    );
                  })
                )}
              </Box>

              <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                <TextField
                  size="small"
                  fullWidth
                  label="Add age recipient"
                  placeholder="age1pq1... or age1yubikey1..."
                  value={newRecipient}
                  onChange={(e) => setNewRecipient(e.target.value)}
                  disabled={mutating}
                  InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '0.8rem' } }}
                  sx={{ flex: 1, minWidth: 240 }}
                />
                <Button
                  variant="contained"
                  size="small"
                  disabled={mutating || !newRecipient.trim()}
                  onClick={handleAddRecipient}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  Add Recipient
                </Button>
                <Button
                  variant="outlined"
                  size="small"
                  startIcon={mutating ? <CircularProgress size={14} /> : <SyncLockIcon fontSize="small" />}
                  disabled={mutating || recipients.length === 0}
                  onClick={handleRotate}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  Rotate & Re-encrypt
                </Button>
              </Box>
            </>
          )}
        </Box>
      </Box>

      {/* GPG & YUBIKEY OPENPGP (READ-ONLY) */}
      <Box
        data-testid="gpg-readonly-section"
        sx={{
          border: '1px solid var(--color-surface-variant)',
          borderRadius: '14px',
          p: 2,
          display: 'flex',
          flexDirection: 'column',
          gap: 1.25,
          backgroundColor: 'var(--color-surface)',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            GPG & YubiKey OpenPGP (Read-Only)
          </Typography>
          <Chip size="small" variant="outlined" color="warning" label="Read-Only Inspection" />
        </Box>

        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
          OpenPGP key mutations are kept in your CLI for safety. Use the copyable commands below to manage GPG or YubiKey policies.
        </Typography>

        {inventory?.gpg && (
          <>
            <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
              <Chip
                size="small"
                color={inventory.gpg.available ? 'default' : 'warning'}
                label={inventory.gpg.available ? inventory.gpg.version || 'GPG Available' : 'GPG Not Detected'}
              />
              {inventory.gpg.recipientCount !== null && (
                <Chip
                  size="small"
                  color={inventory.gpg.recipientCount >= 2 ? 'success' : 'warning'}
                  variant="outlined"
                  label={`Recipients: ${inventory.gpg.recipientCount}`}
                />
              )}
              {inventory.gpg.touchPolicy?.detected && (
                <Chip
                  size="small"
                  color={
                    inventory.gpg.touchPolicy.dec === 'on' || inventory.gpg.touchPolicy.dec === 'fixed'
                      ? 'success'
                      : 'error'
                  }
                  variant="outlined"
                  label={`UIF Touch · dec: ${inventory.gpg.touchPolicy.dec} · sig: ${inventory.gpg.touchPolicy.sig} · aut: ${inventory.gpg.touchPolicy.aut}`}
                />
              )}
            </Box>

            {inventory.gpg.keys.length > 0 ? (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                {inventory.gpg.keys.map((key) => (
                  <Box
                    key={key.keyId}
                    data-testid={`gpg-key-${key.keyId}`}
                    sx={{
                      p: 1.25,
                      borderRadius: '8px',
                      border: '1px solid var(--color-surface-variant)',
                      backgroundColor: 'rgba(0, 0, 0, 0.02)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 0.4,
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 0.75 }}>
                      <Typography variant="body2" sx={{ fontWeight: 600 }}>
                        {key.uid}
                      </Typography>
                      <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                        <Chip size="small" label={key.algorithm} sx={{ height: 20, fontSize: '0.68rem' }} />
                        {key.status && key.status !== 'valid' && key.status !== 'expired' && (
                          <Chip
                            size="small"
                            color="error"
                            label={key.status.charAt(0).toUpperCase() + key.status.slice(1)}
                            sx={{ height: 20, fontSize: '0.68rem' }}
                          />
                        )}
                        {key.expiration && (
                          <Chip
                            size="small"
                            variant="outlined"
                            color={key.expired ? 'error' : 'default'}
                            label={`Exp: ${key.expiration}`}
                            sx={{ height: 20, fontSize: '0.68rem' }}
                          />
                        )}
                        {key.encryptionSubkeyExpiration && (
                          <Chip
                            size="small"
                            variant="outlined"
                            color={key.encryptionSubkeyExpired ? 'error' : 'default'}
                            label={`Enc subkey: ${key.encryptionSubkeyExpiration}`}
                            sx={{ height: 20, fontSize: '0.68rem' }}
                          />
                        )}
                      </Box>
                    </Box>
                    <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', color: 'var(--color-outline)' }}>
                      Key ID: {key.keyId}
                    </Typography>
                  </Box>
                ))}
              </Box>
            ) : (
              <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                No local GPG secret keys detected.
              </Typography>
            )}

            {inventory.gpg.cliCommands.length > 0 && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75, mt: 0.5 }}>
                <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-on-surface-variant)' }}>
                  Copyable CLI Commands
                </Typography>
                {inventory.gpg.cliCommands.map((item, idx) => {
                  const cmdId = `gpg-cmd-${idx}`;
                  const isCopied = copiedCmd === cmdId;
                  return (
                    <Box
                      key={cmdId}
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 1,
                        px: 1.25,
                        py: 0.6,
                        borderRadius: '8px',
                        border: '1px solid var(--color-surface-variant)',
                        backgroundColor: 'rgba(0, 0, 0, 0.03)',
                      }}
                    >
                      <Box sx={{ minWidth: 0, flex: 1 }}>
                        <Typography variant="caption" sx={{ color: 'var(--color-outline)', display: 'block' }}>
                          {item.label}
                        </Typography>
                        <Typography
                          component="code"
                          sx={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', wordBreak: 'break-all' }}
                        >
                          {item.command}
                        </Typography>
                      </Box>
                      <Tooltip title={isCopied ? 'Copied' : 'Copy command'}>
                        <IconButton
                          size="small"
                          aria-label={`Copy command: ${item.label}`}
                          onClick={() => handleCopy(cmdId, item.command)}
                        >
                          {isCopied ? (
                            <CheckIcon fontSize="small" color="success" />
                          ) : (
                            <ContentCopyIcon fontSize="small" />
                          )}
                        </IconButton>
                      </Tooltip>
                    </Box>
                  );
                })}
              </Box>
            )}
          </>
        )}
      </Box>
    </Box>
  );
}
