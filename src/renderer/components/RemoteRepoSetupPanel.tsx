import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  MenuItem,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import ContentCopyIcon from '@mui/icons-material/ContentCopyOutlined';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import LinkIcon from '@mui/icons-material/LinkOutlined';
import type {
  GhCliStatus,
  GitHubRepoRef,
  SshAuthMode,
  SshKeyInfo,
  TestRemoteResult,
} from '../../main/core/types';

function parseGitHubUrlClient(remoteUrl: string): GitHubRepoRef | null {
  const trimmed = (remoteUrl || '').trim();
  if (!trimmed) return null;
  const patterns = [
    /^git@github\.com:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i,
    /^ssh:\/\/(?:git@)?github\.com(?::\d+)?\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i,
    /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i,
  ];
  for (const re of patterns) {
    const match = re.exec(trimmed);
    if (match) {
      const owner = match[1];
      const repo = match[2];
      return {
        owner,
        repo,
        sshUrl: `git@github.com:${owner}/${repo}.git`,
        deployKeysUrl: `https://github.com/${owner}/${repo}/settings/keys/new`,
      };
    }
  }
  return null;
}

export interface RemoteRepoSetupPanelProps {
  remoteUrl: string;
  onRemoteUrlChange: (url: string) => void;
  sshAuthMode: SshAuthMode;
  onSshAuthModeChange: (mode: SshAuthMode) => void;
  sshKey: SshKeyInfo | null;
  onSshKeyChange: (key: SshKeyInfo | null) => void;
  keyId: string;
  keyLabel?: string;
  disabled?: boolean;
  onNotify?: (message: string, severity?: 'info' | 'success' | 'warning' | 'error') => void;
  testIdPrefix?: string;
}

export default function RemoteRepoSetupPanel({
  remoteUrl,
  onRemoteUrlChange,
  sshAuthMode,
  onSshAuthModeChange,
  sshKey,
  onSshKeyChange,
  keyId,
  keyLabel,
  disabled = false,
  onNotify,
  testIdPrefix = 'remote-setup',
}: RemoteRepoSetupPanelProps) {
  const [keyLoading, setKeyLoading] = useState(false);
  const [keyError, setKeyError] = useState('');
  const [ghStatus, setGhStatus] = useState<GhCliStatus | null>(null);
  const [ghBusy, setGhBusy] = useState(false);
  const [ghResult, setGhResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [testBusy, setTestBusy] = useState(false);
  const [testResult, setTestResult] = useState<TestRemoteResult | null>(null);
  const [copied, setCopied] = useState(false);

  const githubRepo = parseGitHubUrlClient(remoteUrl);
  const isHttpsGitHub = /^https?:\/\/github\.com\//i.test(remoteUrl.trim());

  const ensureKey = useCallback(
    async (forceRegenerate = false) => {
      if (!window.vault?.ensureSshKey || !keyId.trim()) return;
      setKeyLoading(true);
      setKeyError('');
      setGhResult(null);
      try {
        const info = await window.vault.ensureSshKey({
          keyId: keyId.trim(),
          label: keyLabel || `void-vault-${keyId.trim()}`,
          forceRegenerate,
        });
        onSshKeyChange(info);
        if (forceRegenerate) {
          onNotify?.('Generated a fresh Ed25519 deploy key.', 'success');
        }
      } catch (err: any) {
        setKeyError(err?.message || 'Failed to prepare Ed25519 SSH key.');
      } finally {
        setKeyLoading(false);
      }
    },
    [keyId, keyLabel, onSshKeyChange, onNotify]
  );

  useEffect(() => {
    if (sshAuthMode !== 'void-managed') return;
    if (sshKey && sshKey.keyId === keyId.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '')) {
      return;
    }
    void ensureKey(false);
  }, [sshAuthMode, keyId]);

  useEffect(() => {
    if (!window.vault?.getGhCliStatus) return;
    let cancelled = false;
    window.vault
      .getGhCliStatus()
      .then((status) => {
        if (!cancelled) setGhStatus(status);
      })
      .catch(() => {
        if (!cancelled) setGhStatus({ available: false, authenticated: false });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    setTestResult(null);
    setGhResult(null);
  }, [remoteUrl, sshAuthMode]);

  const handleCopyPublicKey = async () => {
    if (!sshKey?.publicKey) return;
    try {
      if (window.clipboard?.writeText) {
        await window.clipboard.writeText(sshKey.publicKey, false);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(sshKey.publicKey);
      }
      setCopied(true);
      onNotify?.('Copied Ed25519 public key to clipboard.', 'success');
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setKeyError('Could not copy public key to clipboard.');
    }
  };

  const handleAddDeployKey = async () => {
    if (!window.vault?.addGitHubDeployKey || !sshKey?.publicKeyPath || !remoteUrl.trim()) return;
    setGhBusy(true);
    setGhResult(null);
    try {
      const targetUrl = isHttpsGitHub && githubRepo ? githubRepo.sshUrl : remoteUrl.trim();
      const res = await window.vault.addGitHubDeployKey({
        remoteUrl: targetUrl,
        publicKeyPath: sshKey.publicKeyPath,
        title: keyLabel || `Void Vault (${keyId || 'sync'})`,
      });
      setGhResult({ ok: res.ok, message: res.message || (res.ok ? 'Deploy key added.' : 'Failed to add deploy key.') });
      if (res.ok && isHttpsGitHub && githubRepo) {
        onRemoteUrlChange(githubRepo.sshUrl);
      }
    } catch (err: any) {
      setGhResult({ ok: false, message: err?.message || 'Failed to add deploy key via gh.' });
    } finally {
      setGhBusy(false);
    }
  };

  const handleTestConnection = async () => {
    if (!window.vault?.testRemote || !remoteUrl.trim()) return;
    setTestBusy(true);
    setTestResult(null);
    try {
      const res = await window.vault.testRemote({
        url: remoteUrl.trim(),
        sshAuthMode,
        ...(sshAuthMode === 'void-managed' && sshKey?.keyPath ? { sshKeyPath: sshKey.keyPath } : {}),
      });
      setTestResult(res);
    } catch (err: any) {
      setTestResult({
        ok: false,
        reachable: false,
        message: err?.message || 'Connection test failed.',
      });
    } finally {
      setTestBusy(false);
    }
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.25 }} data-testid={`${testIdPrefix}-panel`}>
      <TextField
        fullWidth
        size="small"
        disabled={disabled}
        label="Remote Repository URL"
        placeholder="git@github.com:you/void-vault.git"
        value={remoteUrl}
        onChange={(e) => onRemoteUrlChange(e.target.value)}
        inputProps={{ 'data-testid': `${testIdPrefix}-url-input` }}
        InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '0.82rem' } }}
      />

      {isHttpsGitHub && githubRepo && sshAuthMode === 'void-managed' && (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
          <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
            SSH deploy keys require the SSH URL format:
          </Typography>
          <Button
            size="small"
            variant="outlined"
            startIcon={<LinkIcon fontSize="small" />}
            disabled={disabled}
            onClick={() => onRemoteUrlChange(githubRepo.sshUrl)}
            sx={{ textTransform: 'none', borderRadius: '8px', py: 0.25 }}
          >
            Switch to {githubRepo.sshUrl}
          </Button>
        </Box>
      )}

      <TextField
        select
        fullWidth
        size="small"
        disabled={disabled}
        label="SSH Authentication"
        value={sshAuthMode}
        onChange={(e) => onSshAuthModeChange(e.target.value as SshAuthMode)}
        inputProps={{ 'data-testid': `${testIdPrefix}-auth-mode` }}
      >
        <MenuItem value="void-managed">
          Void Managed Ed25519 Key (Repo Deploy Key — Recommended)
        </MenuItem>
        <MenuItem value="system">System SSH Agent / ~/.ssh</MenuItem>
      </TextField>

      {sshAuthMode === 'void-managed' && (
        <Box
          sx={{
            p: 2,
            borderRadius: '12px',
            border: '1px solid var(--color-surface-variant)',
            display: 'flex',
            flexDirection: 'column',
            gap: 1.5,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, flexWrap: 'wrap' }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
              <KeyIcon fontSize="small" color="primary" />
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                Dedicated Ed25519 Deploy Key
              </Typography>
              <Chip
                size="small"
                variant="outlined"
                color="success"
                label="Single-Repo Write"
                sx={{ height: 18, fontSize: '0.64rem' }}
              />
            </Box>
            <Tooltip title="Generate a brand-new Ed25519 key (required if reusing a key across two GitHub repos)">
              <span>
                <Button
                  size="small"
                  variant="text"
                  disabled={disabled || keyLoading}
                  startIcon={keyLoading ? <CircularProgress size={12} /> : <RefreshIcon fontSize="small" />}
                  onClick={() => void ensureKey(true)}
                  sx={{ textTransform: 'none', py: 0, fontSize: '0.72rem' }}
                >
                  Regenerate
                </Button>
              </span>
            </Tooltip>
          </Box>

          {keyError && <Alert severity="error">{keyError}</Alert>}

          {sshKey && (
            <>
              <Typography
                variant="caption"
                sx={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.72rem',
                  color: 'var(--color-on-surface-variant)',
                  wordBreak: 'break-all',
                }}
              >
                {sshKey.fingerprint || sshKey.publicKey.slice(0, 64)}
              </Typography>

              <TextField
                fullWidth
                size="small"
                multiline
                maxRows={2}
                value={sshKey.publicKey}
                InputProps={{
                  readOnly: true,
                  sx: { fontFamily: 'var(--font-mono)', fontSize: '0.7rem' },
                }}
              />

              <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap', alignItems: 'center' }}>
                {githubRepo && ghStatus?.authenticated && window.vault?.addGitHubDeployKey && (
                  <Button
                    size="small"
                    variant="contained"
                    disabled={disabled || ghBusy}
                    startIcon={ghBusy ? <CircularProgress size={14} /> : <KeyIcon fontSize="small" />}
                    onClick={() => void handleAddDeployKey()}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                    data-testid={`${testIdPrefix}-add-deploy-key-btn`}
                  >
                    Add Deploy Key to GitHub
                  </Button>
                )}

                <Button
                  size="small"
                  variant="outlined"
                  disabled={disabled}
                  startIcon={copied ? <CheckCircleIcon fontSize="small" color="success" /> : <ContentCopyIcon fontSize="small" />}
                  onClick={() => void handleCopyPublicKey()}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                  data-testid={`${testIdPrefix}-copy-key-btn`}
                >
                  {copied ? 'Copied!' : 'Copy Public Key'}
                </Button>

                {githubRepo && (
                  <Button
                    size="small"
                    variant="text"
                    endIcon={<OpenInNewIcon fontSize="small" />}
                    onClick={() => void window.windowControl?.openExternal(githubRepo.deployKeysUrl)}
                    sx={{ textTransform: 'none' }}
                  >
                    Open GitHub Deploy Keys
                  </Button>
                )}
              </Box>

              {githubRepo && !ghStatus?.authenticated && (
                <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                  Copy the public key above, open GitHub Deploy Keys, and check <strong>Allow write access</strong>.
                  {ghStatus?.available
                    ? ' (Run `gh auth login` in your terminal to enable 1-click upload.)'
                    : ''}
                </Typography>
              )}

              {ghResult && (
                <Alert severity={ghResult.ok ? 'success' : 'warning'} sx={{ py: 0.25 }}>
                  <Typography variant="caption">{ghResult.message}</Typography>
                </Alert>
              )}
            </>
          )}
        </Box>
      )}

      {window.vault?.testRemote && (
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
          <Button
            size="small"
            variant="outlined"
            disabled={disabled || testBusy || !remoteUrl.trim()}
            startIcon={testBusy ? <CircularProgress size={14} /> : undefined}
            onClick={() => void handleTestConnection()}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
            data-testid={`${testIdPrefix}-test-btn`}
          >
            Test Connection
          </Button>
          {testResult && (
            <Typography
              variant="caption"
              color={testResult.ok ? 'success.main' : 'error.main'}
              sx={{ wordBreak: 'break-word' }}
              data-testid={`${testIdPrefix}-test-result`}
            >
              {testResult.message}
            </Typography>
          )}
        </Box>
      )}
    </Box>
  );
}
