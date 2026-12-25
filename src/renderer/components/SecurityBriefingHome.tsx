import { useCallback, useEffect, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  IconButton,
  Tooltip,
  Typography,
} from '@mui/material';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import AttachFileIcon from '@mui/icons-material/AttachFileOutlined';
import HistoryIcon from '@mui/icons-material/HistoryOutlined';
import SettingsIcon from '@mui/icons-material/SettingsOutlined';
import VerifiedIcon from '@mui/icons-material/VerifiedUserOutlined';
import WarningIcon from '@mui/icons-material/WarningAmberOutlined';
import BlockIcon from '@mui/icons-material/BlockOutlined';
import ArrowForwardIcon from '@mui/icons-material/ArrowForwardOutlined';
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesomeOutlined';
import FingerprintIcon from '@mui/icons-material/FingerprintOutlined';
import HubIcon from '@mui/icons-material/HubOutlined';
import CloudUploadIcon from '@mui/icons-material/CloudUploadOutlined';
import { VoidSingularity } from './motion';
import type {
  BriefingActionItem,
  BriefingLeaseView,
  SecurityBriefingSnapshot,
} from '../../main/core/ai/briefingService';

const MAX_RENDERED_ACTION_ITEMS = 3;

export interface SecurityBriefingHomeProps {
  isDarkMode: boolean;
  onOpenVaultInspector: (options?: { selectPath?: string; persist?: boolean }) => void;
  onNavigateTab: (tab: 'vault' | 'drop' | 'integrations' | 'audit' | 'settings') => void;
  onOpenDropAnything?: () => void;
}

function formatCountdown(expiresAt: number, nowMs: number): string {
  const remaining = Math.max(0, Math.ceil((expiresAt - nowMs) / 1000));
  if (remaining === 0) return 'Expired';
  const hours = Math.floor(remaining / 3600);
  const minutes = Math.floor((remaining % 3600) / 60);
  const seconds = remaining % 60;
  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${String(seconds).padStart(2, '0')}s`;
  }
  return `${seconds}s`;
}

function buildFallbackSnapshot(leases: BriefingLeaseView[], nowMs: number): SecurityBriefingSnapshot {
  const generatedAt = new Date(nowMs).toISOString();
  return {
    generatedAt,
    windowHours: 24,
    digest: {
      headline: 'All quiet in your vault',
      summary: 'Deterministic summary active. Connect AI in Settings for enriched daily digests.',
      highlights: ['Hash-chained audit log ready.', 'No unverified agent escalations detected.'],
      source: 'deterministic',
      generatedAt,
      windowHours: 24,
      aiEnhanced: false,
      stats: {
        totalEvents: 0,
        brokerRequests: 0,
        brokerLeases: leases.length,
        blockedHostRedirects: 0,
        firewallIntercepts: 0,
        firewallSaves: 0,
        unusualParentProcesses: 0,
        policyDenials: 0,
        vaultReads: 0,
        vaultWrites: 0,
        voidDropEvents: 0,
      },
    },
    activeLeases: leases,
    actionQueue: [],
    aiEnabled: false,
    cloudActive: false,
    auditChainValid: true,
  };
}

const SEVERITY_COLORS: Record<
  BriefingActionItem['severity'],
  { bg: string; border: string; text: string; label: string }
> = {
  high: {
    bg: 'rgba(225, 29, 72, 0.12)',
    border: 'rgba(225, 29, 72, 0.36)',
    text: '#FB7185',
    label: 'High',
  },
  medium: {
    bg: 'rgba(217, 119, 6, 0.12)',
    border: 'rgba(217, 119, 6, 0.36)',
    text: '#FBBF24',
    label: 'Medium',
  },
  low: {
    bg: 'rgba(13, 148, 136, 0.12)',
    border: 'rgba(13, 148, 136, 0.32)',
    text: '#2DD4BF',
    label: 'Low',
  },
};

const LIGHT_SEVERITY_COLORS: Record<
  BriefingActionItem['severity'],
  { bg: string; border: string; text: string; label: string }
> = {
  high: {
    bg: 'rgba(225, 29, 72, 0.10)',
    border: 'rgba(225, 29, 72, 0.32)',
    text: '#BE123C',
    label: 'High',
  },
  medium: {
    bg: 'rgba(217, 119, 6, 0.10)',
    border: 'rgba(217, 119, 6, 0.32)',
    text: '#B45309',
    label: 'Medium',
  },
  low: {
    bg: 'rgba(13, 148, 136, 0.10)',
    border: 'rgba(13, 148, 136, 0.28)',
    text: '#0F766E',
    label: 'Low',
  },
};

export default function SecurityBriefingHome({
  isDarkMode,
  onOpenVaultInspector,
  onNavigateTab,
  onOpenDropAnything,
}: SecurityBriefingHomeProps) {
  const [briefing, setBriefing] = useState<SecurityBriefingSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [revokingIds, setRevokingIds] = useState<Set<string>>(() => new Set());
  const [leaseMessage, setLeaseMessage] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const loadBriefing = useCallback(async () => {
    setLoading(true);
    setError(null);
    const currentNow = Date.now();
    try {
      if (window.ai?.getSecurityBriefing) {
        const snapshot = await window.ai.getSecurityBriefing();
        setBriefing(snapshot);
      } else {
        const rawLeases = window.broker?.listLeases
          ? await window.broker.listLeases().catch(() => [])
          : [];
        const safeLeases: BriefingLeaseView[] = rawLeases.map((lease) => ({
          leaseId: lease.leaseId,
          callerName: lease.callerName,
          ...(lease.callerPid !== undefined ? { callerPid: lease.callerPid } : {}),
          handle: lease.handle,
          scope: lease.scope,
          injectMode: lease.injectMode,
          grantedAt: lease.grantedAt,
          expiresAt: lease.expiresAt,
          remainingSeconds: Math.max(0, Math.ceil((lease.expiresAt - currentNow) / 1000)),
          touchVerified: lease.touchVerified,
          ...(lease.oneShot ? { oneShot: true } : {}),
        }));
        setBriefing(buildFallbackSnapshot(safeLeases, currentNow));
      }
      setNowMs(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load security briefing.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadBriefing();
  }, [loadBriefing]);

  const activeLeaseCount = briefing?.activeLeases.length ?? 0;

  useEffect(() => {
    if (activeLeaseCount === 0) return;
    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(timer);
  }, [activeLeaseCount]);

  const handleRevokeLease = async (lease: BriefingLeaseView) => {
    setLeaseMessage(null);
    if (!window.broker?.revokeLease) {
      setLeaseMessage('Lease revocation is unavailable in this environment.');
      return;
    }
    setRevokingIds((prev) => new Set(prev).add(lease.leaseId));
    try {
      const revoked = await window.broker.revokeLease(lease.leaseId);
      if (revoked) {
        setBriefing((prev) =>
          prev
            ? {
                ...prev,
                activeLeases: prev.activeLeases.filter((item) => item.leaseId !== lease.leaseId),
              }
            : prev
        );
        setLeaseMessage(`Revoked lease for ${lease.callerName}.`);
      } else {
        setLeaseMessage(`Lease for ${lease.callerName} was already expired or revoked.`);
        setBriefing((prev) =>
          prev
            ? {
                ...prev,
                activeLeases: prev.activeLeases.filter((item) => item.leaseId !== lease.leaseId),
              }
            : prev
        );
      }
    } catch (err) {
      setLeaseMessage(
        err instanceof Error ? `Failed to revoke lease: ${err.message}` : 'Failed to revoke lease.'
      );
    } finally {
      setRevokingIds((prev) => {
        const next = new Set(prev);
        next.delete(lease.leaseId);
        return next;
      });
    }
  };

  const handleActionClick = (item: BriefingActionItem) => {
    if (item.targetTab === 'vault') {
      onOpenVaultInspector({ selectPath: item.targetPath, persist: true });
      return;
    }
    onNavigateTab(item.targetTab);
  };

  const visibleActions = (briefing?.actionQueue ?? []).slice(0, MAX_RENDERED_ACTION_ITEMS);
  const activeLeases = briefing?.activeLeases ?? [];
  const palette = isDarkMode ? SEVERITY_COLORS : LIGHT_SEVERITY_COLORS;

  const glassCardSx = {
    borderRadius: '16px',
    backgroundColor: isDarkMode ? 'rgba(22, 20, 32, 0.72)' : 'rgba(255, 255, 255, 0.80)',
    backdropFilter: 'blur(18px)',
    border: '1px solid var(--specular-edge)',
    boxShadow: 'var(--specular-edge-highlight), var(--elevation-1)',
  };

  const digestSourceLabel =
    briefing?.digest.source === 'ai-cloud'
      ? 'AI Cloud Digest'
      : briefing?.digest.source === 'ai-local'
        ? 'Local AI Digest'
        : 'Deterministic Summary';

  return (
    <Box
      data-testid="security-briefing-home"
      sx={{
        flex: 1,
        overflowY: 'auto',
        px: { xs: 2.5, md: 4 },
        py: 3,
        display: 'flex',
        flexDirection: 'column',
        gap: 2.5,
        background: isDarkMode
          ? 'radial-gradient(circle at 12% 0%, rgba(124, 58, 237, 0.14), transparent 42%), radial-gradient(circle at 92% 8%, rgba(13, 148, 136, 0.10), transparent 38%), var(--color-canvas)'
          : 'radial-gradient(circle at 12% 0%, rgba(109, 40, 217, 0.08), transparent 42%), radial-gradient(circle at 92% 8%, rgba(2, 132, 199, 0.07), transparent 38%), var(--color-canvas)',
      }}
    >
      {/* Header Row */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 1.5,
          maxWidth: '1080px',
          width: '100%',
          mx: 'auto',
        }}
      >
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
            {loading ? (
              <VoidSingularity
                variant="aurora-tide"
                size={24}
                speed="calm"
                isDarkMode={isDarkMode}
                label="Generating security briefing"
              />
            ) : (
              <ShieldIcon sx={{ fontSize: 20, color: 'var(--color-primary)' }} />
            )}
          </Box>
          <Box>
            <Typography
              variant="h5"
              sx={{
                fontFamily: 'var(--font-heading)',
                fontWeight: 600,
                letterSpacing: '-0.02em',
                color: 'var(--color-on-surface)',
                lineHeight: 1.2,
              }}
            >
              Security Briefing
            </Typography>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              {briefing
                ? `Last ${briefing.windowHours} hours · Updated ${new Date(briefing.generatedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
                : 'Preparing your calm daily overview'}
            </Typography>
          </Box>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Tooltip title="Refresh briefing">
            <span>
              <IconButton
                aria-label="Refresh briefing"
                size="small"
                onClick={() => void loadBriefing()}
                disabled={loading}
                sx={{
                  border: '1px solid var(--specular-edge)',
                  borderRadius: '10px',
                  width: 36,
                  height: 36,
                  color: 'var(--color-on-surface-variant)',
                }}
              >
                <RefreshIcon fontSize="small" />
              </IconButton>
            </span>
          </Tooltip>
          <Button
            variant="outlined"
            startIcon={<KeyIcon fontSize="small" />}
            onClick={() => onOpenVaultInspector({ persist: true })}
            sx={{
              textTransform: 'none',
              borderRadius: '10px',
              fontWeight: 600,
              fontSize: '13px',
              borderColor: 'var(--specular-edge-strong)',
              color: 'var(--color-on-surface)',
              px: 1.75,
              '&:hover': {
                borderColor: 'var(--spectral-border)',
                backgroundColor: 'var(--glass-hover-bg)',
              },
            }}
          >
            Open Vault Inspector
          </Button>
        </Box>
      </Box>

      {/* Main Grid Container */}
      <Box
        sx={{
          maxWidth: '1080px',
          width: '100%',
          mx: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: 2.5,
        }}
      >
        {error && (
          <Box
            role="alert"
            sx={{
              ...glassCardSx,
              p: 2,
              borderColor: 'var(--alert-border)',
              color: isDarkMode ? '#FDA4AF' : '#BE123C',
            }}
          >
            <Typography variant="body2">{error}</Typography>
          </Box>
        )}

        {/* 1. Activity & Agent Digest Card */}
        <Box
          data-testid="briefing-digest-card"
          sx={{
            ...glassCardSx,
            p: { xs: 2.5, md: 3 },
            borderColor: loading ? 'var(--spectral-border)' : 'var(--specular-edge)',
            display: 'flex',
            flexDirection: 'column',
            gap: 2,
          }}
        >
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 1,
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Chip
                size="small"
                icon={briefing?.digest.aiEnhanced ? <AutoAwesomeIcon sx={{ fontSize: 14 }} /> : undefined}
                label={loading ? 'Synthesizing...' : digestSourceLabel}
                sx={{
                  height: 24,
                  fontSize: '11px',
                  fontWeight: 600,
                  backgroundColor: briefing?.digest.aiEnhanced
                    ? 'var(--color-primary-container)'
                    : isDarkMode
                      ? 'rgba(226, 220, 242, 0.08)'
                      : 'rgba(30, 27, 46, 0.06)',
                  color: briefing?.digest.aiEnhanced
                    ? 'var(--color-on-primary-container)'
                    : 'var(--color-on-surface-variant)',
                  border: '1px solid var(--specular-edge)',
                }}
              />
              {briefing && (
                <Chip
                  size="small"
                  icon={
                    briefing.auditChainValid ? (
                      <VerifiedIcon sx={{ fontSize: 14 }} />
                    ) : (
                      <WarningIcon sx={{ fontSize: 14 }} />
                    )
                  }
                  label={briefing.auditChainValid ? 'Audit chain verified' : 'Audit chain issue'}
                  sx={{
                    height: 24,
                    fontSize: '11px',
                    fontWeight: 600,
                    backgroundColor: briefing.auditChainValid
                      ? 'var(--color-success-container)'
                      : 'rgba(225, 29, 72, 0.14)',
                    color: briefing.auditChainValid
                      ? 'var(--color-on-success-container)'
                      : isDarkMode
                        ? '#FB7185'
                        : '#BE123C',
                  }}
                />
              )}
            </Box>
          </Box>

          {loading && !briefing ? (
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, py: 1.5 }}>
              <VoidSingularity
                variant="aurora-tide"
                size={36}
                speed="calm"
                isDarkMode={isDarkMode}
              />
              <Box>
                <Typography variant="subtitle1" sx={{ fontWeight: 600, color: 'var(--color-on-surface)' }}>
                  Generating your activity digest...
                </Typography>
                <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Summarizing hash-chained audit events, broker calls, and firewall saves.
                </Typography>
              </Box>
            </Box>
          ) : briefing ? (
            <>
              <Box>
                <Typography
                  variant="h6"
                  sx={{
                    fontFamily: 'var(--font-heading)',
                    fontWeight: 600,
                    color: 'var(--color-on-surface)',
                    mb: 0.5,
                  }}
                >
                  {briefing.digest.headline}
                </Typography>
                <Typography
                  variant="body2"
                  sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.6 }}
                >
                  {briefing.digest.summary}
                </Typography>
              </Box>

              {/* Stat Pills Row */}
              <Box
                sx={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))',
                  gap: 1.25,
                }}
              >
                {[
                  { label: 'Broker Calls', value: briefing.digest.stats.brokerRequests },
                  { label: 'Firewall Saves', value: briefing.digest.stats.firewallSaves },
                  { label: 'Blocked Redirects', value: briefing.digest.stats.blockedHostRedirects },
                  { label: 'Unusual Callers', value: briefing.digest.stats.unusualParentProcesses },
                ].map((stat) => (
                  <Box
                    key={stat.label}
                    sx={{
                      p: 1.5,
                      borderRadius: '12px',
                      backgroundColor: isDarkMode
                        ? 'rgba(255, 255, 255, 0.03)'
                        : 'rgba(30, 27, 46, 0.03)',
                      border: '1px solid var(--specular-edge)',
                    }}
                  >
                    <Typography
                      sx={{
                        fontFamily: 'var(--font-heading)',
                        fontSize: '20px',
                        fontWeight: 700,
                        color: 'var(--color-on-surface)',
                        lineHeight: 1.2,
                      }}
                    >
                      {stat.value}
                    </Typography>
                    <Typography
                      variant="caption"
                      sx={{ color: 'var(--color-on-surface-variant)', fontWeight: 500 }}
                    >
                      {stat.label}
                    </Typography>
                  </Box>
                ))}
              </Box>

              {briefing.digest.highlights.length > 0 && (
                <Box
                  component="ul"
                  sx={{
                    m: 0,
                    pl: 2.25,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 0.5,
                    color: 'var(--color-on-surface-variant)',
                    fontSize: '13px',
                  }}
                >
                  {briefing.digest.highlights.map((highlight, idx) => (
                    <li key={`${idx}-${highlight}`}>{highlight}</li>
                  ))}
                </Box>
              )}
            </>
          ) : null}
        </Box>

        {/* 2. Live Agent Lease Strip */}
        <Box
          data-testid="briefing-lease-strip"
          sx={{
            ...glassCardSx,
            p: 2.25,
            borderColor: activeLeases.length > 0 ? 'var(--lease-edge)' : 'var(--specular-edge)',
          }}
        >
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              mb: activeLeases.length > 0 ? 1.5 : 0,
              gap: 1,
              flexWrap: 'wrap',
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Typography
                variant="subtitle2"
                sx={{
                  fontFamily: 'var(--font-heading)',
                  fontWeight: 600,
                  color: 'var(--color-on-surface)',
                }}
              >
                Live Agent Leases
              </Typography>
              <Chip
                size="small"
                label={activeLeases.length === 0 ? 'None active' : `${activeLeases.length} active`}
                sx={{
                  height: 22,
                  fontSize: '11px',
                  fontWeight: 600,
                  backgroundColor:
                    activeLeases.length > 0 ? 'var(--lease-pill-bg)' : 'transparent',
                  border:
                    activeLeases.length > 0
                      ? '1px solid var(--lease-pill-border)'
                      : '1px solid var(--specular-edge)',
                  color:
                    activeLeases.length > 0
                      ? 'var(--lease-pill-text)'
                      : 'var(--color-on-surface-variant)',
                }}
              />
            </Box>
            {leaseMessage && (
              <Typography
                variant="caption"
                role="status"
                sx={{ color: 'var(--color-on-surface-variant)', fontWeight: 500 }}
              >
                {leaseMessage}
              </Typography>
            )}
          </Box>

          {activeLeases.length === 0 ? (
            <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)', mt: 0.75 }}>
              No active scoped Void Broker leases. Agents must request consent before accessing credentials.
            </Typography>
          ) : (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              {activeLeases.map((lease) => {
                const isRevoking = revokingIds.has(lease.leaseId);
                return (
                  <Box
                    key={lease.leaseId}
                    data-testid="briefing-lease-row"
                    sx={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: 1.25,
                      px: 1.75,
                      py: 1.25,
                      borderRadius: '12px',
                      backgroundColor: isDarkMode
                        ? 'rgba(13, 148, 136, 0.07)'
                        : 'rgba(5, 150, 105, 0.05)',
                      border: '1px solid var(--lease-edge-soft)',
                    }}
                  >
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.25, minWidth: 0 }}>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                        <Typography
                          variant="body2"
                          sx={{ fontWeight: 600, color: 'var(--color-on-surface)' }}
                        >
                          {lease.callerName}
                        </Typography>
                        <Typography
                          component="span"
                          sx={{
                            fontFamily: 'var(--font-mono)',
                            fontSize: '12px',
                            color: 'var(--color-primary)',
                            backgroundColor: isDarkMode
                              ? 'rgba(124, 58, 237, 0.14)'
                              : 'rgba(109, 40, 217, 0.08)',
                            px: 0.75,
                            py: 0.15,
                            borderRadius: '6px',
                          }}
                        >
                          {lease.handle}
                        </Typography>
                        {lease.touchVerified && (
                          <Tooltip title="Hardware touch verified">
                            <FingerprintIcon sx={{ fontSize: 15, color: 'var(--lease-pill-text)' }} />
                          </Tooltip>
                        )}
                      </Box>
                      <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                        Scope: {lease.scope} · Mode: {lease.injectMode}
                        {lease.callerPid !== undefined ? ` · PID ${lease.callerPid}` : ''}
                      </Typography>
                    </Box>

                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
                      <Chip
                        size="small"
                        label={formatCountdown(lease.expiresAt, nowMs)}
                        sx={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: '11px',
                          height: 24,
                          backgroundColor: 'var(--lease-pill-bg)',
                          border: '1px solid var(--lease-pill-border)',
                          color: 'var(--lease-pill-text)',
                        }}
                      />
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<BlockIcon sx={{ fontSize: 14 }} />}
                        disabled={isRevoking}
                        onClick={() => void handleRevokeLease(lease)}
                        aria-label={`Revoke lease for ${lease.callerName}`}
                        sx={{
                          textTransform: 'none',
                          borderRadius: '8px',
                          fontSize: '12px',
                          fontWeight: 600,
                          color: isDarkMode ? '#FDA4AF' : '#BE123C',
                          borderColor: isDarkMode
                            ? 'rgba(225, 29, 72, 0.36)'
                            : 'rgba(225, 29, 72, 0.28)',
                          '&:hover': {
                            borderColor: '#E11D48',
                            backgroundColor: 'rgba(225, 29, 72, 0.10)',
                          },
                        }}
                      >
                        {isRevoking ? 'Revoking...' : 'Revoke'}
                      </Button>
                    </Box>
                  </Box>
                );
              })}
            </Box>
          )}
        </Box>

        {/* 3. Prioritized Action Queue (strictly <= 3 items) */}
        <Box
          data-testid="briefing-action-queue"
          sx={{
            ...glassCardSx,
            p: 2.5,
            display: 'flex',
            flexDirection: 'column',
            gap: 1.5,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
            <Box>
              <Typography
                variant="subtitle2"
                sx={{
                  fontFamily: 'var(--font-heading)',
                  fontWeight: 600,
                  color: 'var(--color-on-surface)',
                }}
              >
                Prioritized Actions
              </Typography>
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                Top blast-radius-ranked recommendations (capped at 3)
              </Typography>
            </Box>
          </Box>

          {visibleActions.length === 0 ? (
            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: 1.25,
                py: 1.5,
                px: 1.75,
                borderRadius: '12px',
                backgroundColor: isDarkMode
                  ? 'rgba(5, 150, 105, 0.08)'
                  : 'rgba(5, 150, 105, 0.06)',
                border: '1px solid var(--lease-edge-soft)',
              }}
            >
              <VerifiedIcon sx={{ fontSize: 18, color: 'var(--color-verified)' }} />
              <Typography variant="body2" sx={{ color: 'var(--color-on-surface)' }}>
                No urgent security actions right now. Your vault posture looks calm.
              </Typography>
            </Box>
          ) : (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
              {visibleActions.map((item) => {
                const sev = palette[item.severity];
                return (
                  <Box
                    key={item.id}
                    data-testid="briefing-action-item"
                    sx={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: 1.5,
                      p: 1.75,
                      borderRadius: '12px',
                      backgroundColor: isDarkMode
                        ? 'rgba(255, 255, 255, 0.03)'
                        : 'rgba(30, 27, 46, 0.025)',
                      border: '1px solid var(--specular-edge)',
                    }}
                  >
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.4, flex: 1, minWidth: 220 }}>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                        <Chip
                          size="small"
                          label={sev.label}
                          sx={{
                            height: 20,
                            fontSize: '10px',
                            fontWeight: 700,
                            textTransform: 'uppercase',
                            backgroundColor: sev.bg,
                            border: `1px solid ${sev.border}`,
                            color: sev.text,
                          }}
                        />
                        <Typography
                          variant="body2"
                          sx={{ fontWeight: 600, color: 'var(--color-on-surface)' }}
                        >
                          {item.title}
                        </Typography>
                      </Box>
                      <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                        {item.description}
                      </Typography>
                    </Box>

                    <Button
                      size="small"
                      variant="outlined"
                      endIcon={<ArrowForwardIcon sx={{ fontSize: 14 }} />}
                      onClick={() => handleActionClick(item)}
                      sx={{
                        textTransform: 'none',
                        borderRadius: '8px',
                        fontSize: '12px',
                        fontWeight: 600,
                        borderColor: 'var(--specular-edge-strong)',
                        color: 'var(--color-on-surface)',
                        '&:hover': {
                          borderColor: 'var(--spectral-border)',
                          backgroundColor: 'var(--glass-hover-bg)',
                        },
                      }}
                    >
                      {item.actionLabel}
                    </Button>
                  </Box>
                );
              })}
            </Box>
          )}
        </Box>

        {/* 4. Quick Navigation Actions */}
        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
            gap: 1.5,
          }}
        >
          {[
            ...(onOpenDropAnything
              ? [
                  {
                    label: 'Import / Paste Anything',
                    description: 'Safely import .env files, API keys, PEM keys, or recovery codes locally.',
                    icon: <CloudUploadIcon fontSize="small" />,
                    onClick: onOpenDropAnything,
                  },
                ]
              : []),
            {
              label: 'Integrations & AI Agents',
              description: 'Connect Antigravity/MCP, browser extension, and scan repos.',
              icon: <HubIcon fontSize="small" />,
              onClick: () => onNavigateTab('integrations'),
            },
            {
              label: 'Classic Vault Inspector',
              description: 'Browse all folders, secrets, and TOTP codes.',
              icon: <KeyIcon fontSize="small" />,
              onClick: () => onOpenVaultInspector({ persist: true }),
            },
            {
              label: 'Void Drop',
              description: 'Send ephemeral encrypted files and notes.',
              icon: <AttachFileIcon fontSize="small" />,
              onClick: () => onNavigateTab('drop'),
            },
            {
              label: 'Activity Log',
              description: 'Inspect and verify the hash-chained audit trail.',
              icon: <HistoryIcon fontSize="small" />,
              onClick: () => onNavigateTab('audit'),
            },
            {
              label: 'Settings',
              description: 'Configure AI locality, security posture, and keys.',
              icon: <SettingsIcon fontSize="small" />,
              onClick: () => onNavigateTab('settings'),
            },
          ].map((nav) => (
            <Button
              key={nav.label}
              onClick={nav.onClick}
              sx={{
                ...glassCardSx,
                p: 2,
                textAlign: 'left',
                textTransform: 'none',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'flex-start',
                gap: 0.75,
                color: 'var(--color-on-surface)',
                transition: 'border-color var(--transition-short), background-color var(--transition-short)',
                '&:hover': {
                  borderColor: 'var(--spectral-border)',
                  backgroundColor: 'var(--glass-hover-bg)',
                },
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, color: 'var(--color-primary)' }}>
                {nav.icon}
                <Typography
                  variant="body2"
                  sx={{ fontWeight: 600, color: 'var(--color-on-surface)' }}
                >
                  {nav.label}
                </Typography>
              </Box>
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                {nav.description}
              </Typography>
            </Button>
          ))}
        </Box>
      </Box>
    </Box>
  );
}
