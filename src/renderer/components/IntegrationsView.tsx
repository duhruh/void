import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  TextField,
  Typography,
} from '@mui/material';
import HubIcon from '@mui/icons-material/HubOutlined';
import ContentCopyIcon from '@mui/icons-material/ContentCopyOutlined';
import CheckIcon from '@mui/icons-material/CheckOutlined';
import FolderOpenIcon from '@mui/icons-material/FolderOpenOutlined';
import ExtensionIcon from '@mui/icons-material/ExtensionOutlined';
import SecurityIcon from '@mui/icons-material/SecurityOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import FolderSpecialIcon from '@mui/icons-material/FolderSpecialOutlined';
import PlayArrowIcon from '@mui/icons-material/PlayArrowOutlined';
import ArrowForwardIcon from '@mui/icons-material/ArrowForwardOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import type {
  IntegrationsStatusSnapshot,
  McpClientId,
} from '../../main/integrationsService';
import type { BrokerLease } from '../../main/broker/types';
import RepoOnboardingWizard from './RepoOnboardingWizard';

export interface IntegrationsViewProps {
  isDarkMode: boolean;
  onOpenVault: (message?: string) => void;
}

function formatLeaseRemaining(expiresAt: number, nowMs: number): string {
  const sec = Math.max(0, Math.ceil((expiresAt - nowMs) / 1000));
  if (sec === 0) return 'Expired';
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return m > 0 ? `${m}m ${String(s).padStart(2, '0')}s` : `${s}s`;
}

export default function IntegrationsView({ isDarkMode, onOpenVault }: IntegrationsViewProps) {
  const [status, setStatus] = useState<IntegrationsStatusSnapshot | null>(null);
  const [leases, setLeases] = useState<BrokerLease[]>([]);
  const [selectedClient, setSelectedClient] = useState<McpClientId>('antigravity');
  const [loading, setLoading] = useState(true);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [extensionIdInput, setExtensionIdInput] = useState('');
  const [bridgeBusy, setBridgeBusy] = useState(false);
  const [bridgeFeedback, setBridgeFeedback] = useState<{
    severity: 'success' | 'error' | 'info';
    message: string;
  } | null>(null);
  const [gatekeeperBusy, setGatekeeperBusy] = useState(false);
  const [gatekeeperFeedback, setGatekeeperFeedback] = useState<{
    severity: 'success' | 'info' | 'warning';
    message: string;
  } | null>(null);
  const [cliBusy, setCliBusy] = useState(false);
  const [cliFeedback, setCliFeedback] = useState<{
    severity: 'success' | 'error' | 'info';
    message: string;
  } | null>(null);
  const [repoWizardOpen, setRepoWizardOpen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      const [intStatus, activeLeases] = await Promise.all([
        window.integrations?.getStatus ? window.integrations.getStatus() : Promise.resolve(null),
        window.broker?.listLeases ? window.broker.listLeases().catch(() => []) : Promise.resolve([]),
      ]);
      if (intStatus) {
        setStatus(intStatus);
        if (intStatus.originBridgeHost.extensionId) {
          setExtensionIdInput((prev) => prev || intStatus.originBridgeHost.extensionId || '');
        }
      }
      setLeases(activeLeases);
      setNowMs(Date.now());
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    if (leases.length === 0) return;
    const t = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(t);
  }, [leases.length]);

  const copyText = async (id: string, text: string) => {
    try {
      if (window.clipboard?.writeText) {
        await window.clipboard.writeText(text, false);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // Non-fatal
    }
  };

  const handleTestGatekeeper = async () => {
    if (!window.integrations?.testGatekeeper) return;
    setGatekeeperBusy(true);
    setGatekeeperFeedback(null);
    try {
      const res = await window.integrations.testGatekeeper();
      if (res.ok && res.leaseGranted) {
        setGatekeeperFeedback({
          severity: 'success',
          message:
            'Approved! A 60-second demo lease was created below so you can inspect and revoke it — no real secret was touched.',
        });
      } else {
        setGatekeeperFeedback({
          severity: 'info',
          message: `Gatekeeper returned "${res.decision}". You stayed in full control and no lease was granted.`,
        });
      }
      await loadStatus();
    } catch (err: any) {
      setGatekeeperFeedback({
        severity: 'warning',
        message: err?.message || 'Unable to launch Gatekeeper walkthrough.',
      });
    } finally {
      setGatekeeperBusy(false);
    }
  };

  const handleRevokeLease = async (leaseId: string) => {
    if (!window.broker?.revokeLease) return;
    await window.broker.revokeLease(leaseId);
    setLeases((prev) => prev.filter((l) => l.leaseId !== leaseId));
  };

  const handleInstallCli = async () => {
    if (!window.integrations?.installCli) return;
    setCliBusy(true);
    setCliFeedback(null);
    try {
      const res = await window.integrations.installCli();
      setCliFeedback({
        severity: res.ok ? 'success' : 'error',
        message: res.error ? `${res.message} (${res.error})` : res.message,
      });
      await loadStatus();
    } catch (err: any) {
      setCliFeedback({
        severity: 'error',
        message: err?.message || 'Failed to install void CLI.',
      });
    } finally {
      setCliBusy(false);
    }
  };

  const handleOpenExtensionFolder = async () => {
    if (!window.integrations?.openExtensionFolder) return;
    setBridgeFeedback(null);
    const res = await window.integrations.openExtensionFolder();
    if (!res.ok) {
      setBridgeFeedback({
        severity: 'error',
        message: res.error || `Could not open ${res.path}`,
      });
    } else {
      setBridgeFeedback({
        severity: 'info',
        message: `Opened ${res.path}. Load it in chrome://extensions (Developer mode → Load unpacked), then paste the Extension ID below.`,
      });
    }
  };

  const handleConnectBridge = async () => {
    if (!window.integrations?.registerOriginHost) return;
    setBridgeBusy(true);
    setBridgeFeedback(null);
    try {
      const res = await window.integrations.registerOriginHost(extensionIdInput.trim() || undefined);
      if (!res.ok) {
        setBridgeFeedback({
          severity: 'error',
          message: res.error || 'Failed to register native messaging host.',
        });
        return;
      }
      setBridgeFeedback({
        severity: 'success',
        message: `Native bridge registered for ${(res.status?.browsers || []).join(', ') || 'your browser'}. Reload the extension once in chrome://extensions.`,
      });
      await loadStatus();
    } catch (err: any) {
      setBridgeFeedback({
        severity: 'error',
        message: err?.message || 'Failed to register native bridge.',
      });
    } finally {
      setBridgeBusy(false);
    }
  };

  const glassCardSx = {
    borderRadius: '16px',
    backgroundColor: isDarkMode ? 'rgba(22, 20, 32, 0.72)' : 'rgba(255, 255, 255, 0.80)',
    backdropFilter: 'blur(18px)',
    border: '1px solid var(--specular-edge)',
    boxShadow: 'var(--specular-edge-highlight), var(--elevation-1)',
    p: 2.5,
    display: 'flex',
    flexDirection: 'column',
    gap: 2,
  } as const;

  const activeSnippet = status?.mcpSnippets.find((s) => s.id === selectedClient) || status?.mcpSnippets[0];

  return (
    <Box
      data-testid="integrations-view"
      sx={{
        flex: 1,
        overflowY: 'auto',
        px: { xs: 2.5, md: 4 },
        py: 3,
        background: isDarkMode
          ? 'radial-gradient(circle at 12% 0%, rgba(124, 58, 237, 0.14), transparent 42%), radial-gradient(circle at 92% 8%, rgba(13, 148, 136, 0.10), transparent 38%), var(--color-canvas)'
          : 'radial-gradient(circle at 12% 0%, rgba(109, 40, 217, 0.08), transparent 42%), radial-gradient(circle at 92% 8%, rgba(2, 132, 199, 0.07), transparent 38%), var(--color-canvas)',
      }}
    >
      <Box
        sx={{
          maxWidth: '1040px',
          width: '100%',
          mx: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: 2.5,
        }}
      >
        {/* Header */}
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1.5 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <Box
              sx={{
                width: 38,
                height: 38,
                borderRadius: '12px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                background: isDarkMode ? 'rgba(124, 58, 237, 0.18)' : 'rgba(109, 40, 217, 0.10)',
                border: '1px solid var(--spectral-border)',
              }}
            >
              <HubIcon sx={{ fontSize: 20, color: 'var(--color-primary)' }} />
            </Box>
            <Box>
              <Typography variant="h5" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 700, lineHeight: 1.2 }}>
                Integrations &amp; AI Agents
              </Typography>
              <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                Connect AI tools, browsers, and repositories to Void without ever exposing plaintext secrets.
              </Typography>
            </Box>
          </Box>
          <Button
            size="small"
            variant="outlined"
            startIcon={loading ? <CircularProgress size={14} /> : <RefreshIcon fontSize="small" />}
            onClick={() => void loadStatus()}
            sx={{ textTransform: 'none', borderRadius: '10px' }}
          >
            Refresh Status
          </Button>
        </Box>

        {/* Card 1: AI Agents (MCP, Broker & Leases) */}
        <Box sx={glassCardSx} data-testid="integrations-mcp-card">
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <SecurityIcon sx={{ color: 'var(--color-primary)' }} />
              <Typography variant="h6" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
                AI Agents (MCP, Broker &amp; Leases)
              </Typography>
            </Box>
            <Chip
              size="small"
              label={`${status?.brokerableCount ?? 0} secrets authorized`}
              variant="outlined"
              sx={{ fontSize: '11px', fontWeight: 600 }}
            />
          </Box>

          {/* 3-pill mental model bar */}
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 1,
              p: 1.5,
              borderRadius: '12px',
              backgroundColor: isDarkMode ? 'rgba(255,255,255,0.03)' : 'rgba(30,27,46,0.03)',
              border: '1px solid var(--specular-edge)',
            }}
          >
            <Chip size="small" color="primary" label="1. Broker" sx={{ fontWeight: 700 }} />
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              proxies requests without revealing keys
            </Typography>
            <ArrowForwardIcon sx={{ fontSize: 14, color: 'var(--color-outline)' }} />
            <Chip size="small" color="primary" variant="outlined" label="2. Gatekeeper" sx={{ fontWeight: 700 }} />
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              asks your permission first
            </Typography>
            <ArrowForwardIcon sx={{ fontSize: 14, color: 'var(--color-outline)' }} />
            <Chip size="small" color="success" variant="outlined" label="3. Lease" sx={{ fontWeight: 700 }} />
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              temporary, revocable access
            </Typography>
          </Box>

          {/* Step 1: Copy MCP config */}
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              Step 1 — Connect your AI client
            </Typography>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
              {(status?.mcpSnippets || []).map((client) => (
                <Chip
                  key={client.id}
                  label={client.label}
                  clickable
                  color={selectedClient === client.id ? 'primary' : 'default'}
                  variant={selectedClient === client.id ? 'filled' : 'outlined'}
                  onClick={() => setSelectedClient(client.id)}
                  data-testid={`mcp-client-chip-${client.id}`}
                  sx={{ fontWeight: 600 }}
                />
              ))}
            </Box>
            {activeSnippet && (
              <Box
                sx={{
                  borderRadius: '12px',
                  border: '1px solid var(--specular-edge)',
                  backgroundColor: isDarkMode ? 'rgba(0,0,0,0.32)' : 'rgba(15,23,42,0.04)',
                  overflow: 'hidden',
                }}
              >
                <Box
                  sx={{
                    px: 1.5,
                    py: 0.75,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    borderBottom: '1px solid var(--specular-edge)',
                  }}
                >
                  <Typography
                    variant="caption"
                    sx={{ fontFamily: 'var(--font-mono)', color: 'var(--color-on-surface-variant)' }}
                  >
                    Paste into {activeSnippet.configPathHint}
                  </Typography>
                  <Button
                    size="small"
                    startIcon={copiedId === 'mcp' ? <CheckIcon fontSize="small" /> : <ContentCopyIcon fontSize="small" />}
                    onClick={() => void copyText('mcp', activeSnippet.json)}
                    data-testid="copy-mcp-config-btn"
                    sx={{ textTransform: 'none', fontSize: '12px' }}
                  >
                    {copiedId === 'mcp' ? 'Copied' : 'Copy Config'}
                  </Button>
                </Box>
                <Box
                  component="pre"
                  data-testid="mcp-config-json"
                  sx={{
                    m: 0,
                    p: 1.5,
                    fontSize: '11.5px',
                    fontFamily: 'var(--font-mono)',
                    overflowX: 'auto',
                    color: 'var(--color-on-surface)',
                  }}
                >
                  {activeSnippet.json}
                </Box>
              </Box>
            )}
          </Box>

          {/* Step 2 & Step 3 side-by-side */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
              gap: 1.5,
            }}
          >
            <Box
              sx={{
                p: 2,
                borderRadius: '12px',
                border: '1px solid var(--specular-edge)',
                display: 'flex',
                flexDirection: 'column',
                gap: 1,
              }}
            >
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                Step 2 — Allow a secret for agents
              </Typography>
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', flex: 1 }}>
                Open any secret in your Vault, scroll to <strong>Agent Broker Policy</strong>, toggle it on, and specify allowed hosts (like <code>api.stripe.com</code>).
              </Typography>
              <Button
                size="small"
                variant="outlined"
                startIcon={<KeyIcon fontSize="small" />}
                onClick={() =>
                  onOpenVault(
                    'Select any secret and scroll to Agent Broker Policy to enable it for AI agents.'
                  )
                }
                sx={{ textTransform: 'none', borderRadius: '8px', alignSelf: 'flex-start' }}
              >
                Choose a Secret in Vault
              </Button>
            </Box>

            <Box
              sx={{
                p: 2,
                borderRadius: '12px',
                border: '1px solid var(--specular-edge)',
                display: 'flex',
                flexDirection: 'column',
                gap: 1,
              }}
            >
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                Step 3 — Experience Gatekeeper &amp; Leases live
              </Typography>
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', flex: 1 }}>
                Run a safe dry-run popup to see how Void asks permission and grants a revocable 60-second demo lease.
              </Typography>
              <Button
                size="small"
                variant="contained"
                disabled={gatekeeperBusy}
                startIcon={
                  gatekeeperBusy ? <CircularProgress size={14} /> : <PlayArrowIcon fontSize="small" />
                }
                onClick={() => void handleTestGatekeeper()}
                data-testid="test-gatekeeper-btn"
                sx={{ textTransform: 'none', borderRadius: '8px', alignSelf: 'flex-start', fontWeight: 600 }}
              >
                Test Gatekeeper Prompt
              </Button>
            </Box>
          </Box>

          {gatekeeperFeedback && (
            <Alert severity={gatekeeperFeedback.severity} data-testid="gatekeeper-test-feedback">
              {gatekeeperFeedback.message}
            </Alert>
          )}

          {/* Live active leases */}
          {leases.length > 0 && (
            <Box data-testid="integrations-active-leases" sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                Active Leases ({leases.length})
              </Typography>
              {leases.map((lease) => (
                <Box
                  key={lease.leaseId}
                  sx={{
                    px: 1.5,
                    py: 1,
                    borderRadius: '10px',
                    border: '1px solid var(--lease-edge-soft)',
                    backgroundColor: isDarkMode ? 'rgba(5, 150, 105, 0.08)' : 'rgba(5, 150, 105, 0.05)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 1.5,
                    flexWrap: 'wrap',
                  }}
                >
                  <Box sx={{ display: 'flex', flexDirection: 'column', minWidth: 0 }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                      {lease.callerName} · <code style={{ fontSize: '12px' }}>{lease.handle}</code>
                    </Typography>
                    <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                      Scope: {lease.scope} · Expires in {formatLeaseRemaining(lease.expiresAt, nowMs)}
                    </Typography>
                  </Box>
                  <Button
                    size="small"
                    color="error"
                    variant="outlined"
                    onClick={() => void handleRevokeLease(lease.leaseId)}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                  >
                    Revoke
                  </Button>
                </Box>
              ))}
            </Box>
          )}
        </Box>

        {/* Card 2: Browser Extension (Void Origin Bridge) */}
        <Box sx={glassCardSx} data-testid="integrations-extension-card">
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <ExtensionIcon sx={{ color: 'var(--color-primary)' }} />
              <Typography variant="h6" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
                Browser Extension (Void Origin Bridge)
              </Typography>
            </Box>
            <Chip
              size="small"
              data-testid="extension-status-chip"
              color={
                status?.extensionConnected
                  ? 'success'
                  : status?.originBridgeHost.registered
                    ? 'primary'
                    : 'default'
              }
              label={
                status?.extensionConnected
                  ? `Connected · ${status.currentOrigin || 'active'}`
                  : status?.originBridgeHost.registered
                    ? 'Bridge Registered'
                    : 'Not Installed'
              }
              sx={{ fontWeight: 600 }}
            />
          </Box>

          <Alert severity="info" sx={{ py: 0.5 }}>
            <strong>Origin only:</strong> sends strictly the website domain (e.g. <code>chatgpt.com</code>). Zero access to page contents, forms, or passwords.
          </Alert>

          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
              1. Click <strong>Open Extension Folder</strong> below. 2. Visit <code>chrome://extensions</code> (or Edge/Brave), enable <strong>Developer mode</strong>, click <strong>Load unpacked</strong>, and select that folder. 3. Paste the Extension ID below and click <strong>Connect Native Bridge</strong>.
            </Typography>

            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
              <Button
                variant="outlined"
                startIcon={<FolderOpenIcon fontSize="small" />}
                onClick={() => void handleOpenExtensionFolder()}
                data-testid="open-extension-folder-btn"
                sx={{ textTransform: 'none', borderRadius: '10px' }}
              >
                Open Extension Folder
              </Button>
              <TextField
                size="small"
                placeholder="Paste 32-letter Chromium Extension ID"
                value={extensionIdInput}
                onChange={(e) => setExtensionIdInput(e.target.value)}
                inputProps={{ 'aria-label': 'Chromium Extension ID', 'data-testid': 'extension-id-input' }}
                sx={{ minWidth: 300, flex: 1 }}
              />
              <Button
                variant="contained"
                disabled={bridgeBusy}
                onClick={() => void handleConnectBridge()}
                data-testid="connect-native-bridge-btn"
                sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: 600 }}
              >
                Connect Native Bridge
              </Button>
            </Box>

            {bridgeFeedback && (
              <Alert severity={bridgeFeedback.severity} data-testid="extension-bridge-feedback">
                {bridgeFeedback.message}
              </Alert>
            )}
          </Box>
        </Box>

        {/* Card 3: Void CLI & Project Repo Onboarding */}
        <Box sx={glassCardSx} data-testid="integrations-repo-card">
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <FolderSpecialIcon sx={{ color: 'var(--color-primary)' }} />
              <Typography variant="h6" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
                Void CLI &amp; Project Repo Onboarding (.env → Void)
              </Typography>
            </Box>
            {status?.cli && (
              <Chip
                size="small"
                data-testid="void-cli-status-chip"
                color={status.cli.installed ? 'success' : 'default'}
                label={status.cli.installed ? 'Installed in PATH' : 'Not in PATH'}
                sx={{ fontWeight: 600 }}
              />
            )}
          </Box>
          <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
            Replace plaintext <code>.env</code> files with a committable <code>.env.void</code> pointer file (containing only <code>void://</code> handles), then launch Node, Python, or <strong>Docker Compose</strong> with <code>void run</code> so secrets stay strictly in RAM.
          </Typography>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: 'wrap' }}>
            <Button
              variant="contained"
              disabled={cliBusy}
              onClick={() => void handleInstallCli()}
              data-testid="install-void-cli-btn"
              sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: 600 }}
            >
              {status?.cli?.installed ? 'Reinstall `void` CLI in PATH' : 'Install `void` CLI to PATH'}
            </Button>
            <Button
              variant="outlined"
              startIcon={<FolderSpecialIcon fontSize="small" />}
              onClick={() => setRepoWizardOpen(true)}
              data-testid="integrations-open-repo-wizard"
              sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: 600 }}
            >
              Launch Repo Onboarding Wizard
            </Button>
          </Box>
          {cliFeedback && (
            <Alert severity={cliFeedback.severity} data-testid="void-cli-feedback">
              {cliFeedback.message}
            </Alert>
          )}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
              gap: 1,
            }}
          >
            {[
              { id: 'ex-status', label: 'Check status', cmd: 'void status' },
              { id: 'ex-dev', label: 'Node / Python / Go', cmd: 'void run -- npm run dev' },
              { id: 'ex-docker', label: 'Docker Compose', cmd: 'void run -- docker compose up' },
            ].map((ex) => (
              <Box
                key={ex.id}
                sx={{
                  px: 1.25,
                  py: 0.75,
                  borderRadius: '10px',
                  border: '1px solid var(--specular-edge)',
                  backgroundColor: isDarkMode ? 'rgba(0,0,0,0.28)' : 'rgba(15,23,42,0.035)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 0.75,
                }}
              >
                <Box sx={{ minWidth: 0 }}>
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)', display: 'block', fontSize: '10px' }}>
                    {ex.label}
                  </Typography>
                  <Typography
                    variant="caption"
                    noWrap
                    sx={{ fontFamily: 'var(--font-mono)', fontSize: '11.5px', color: 'var(--color-on-surface)' }}
                  >
                    {ex.cmd}
                  </Typography>
                </Box>
                <Button
                  size="small"
                  sx={{ minWidth: 'auto', p: 0.25 }}
                  onClick={() => void copyText(ex.id, ex.cmd)}
                  aria-label={`Copy ${ex.cmd}`}
                >
                  {copiedId === ex.id ? <CheckIcon fontSize="small" /> : <ContentCopyIcon fontSize="small" />}
                </Button>
              </Box>
            ))}
          </Box>
        </Box>
      </Box>

      <RepoOnboardingWizard
        open={repoWizardOpen}
        onClose={() => setRepoWizardOpen(false)}
        onComplete={() => {
          void loadStatus();
        }}
      />
    </Box>
  );
}
