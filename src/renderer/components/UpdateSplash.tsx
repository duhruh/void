import React, { useEffect, useMemo, useState } from 'react';
import { Box, Typography } from '@mui/material';
import VoidAnimatedLogo, { VoidLogoMode } from './VoidAnimatedLogo';
import SeasonalOverlay from '../seasonal/SeasonalOverlay';
import { SEASONAL_EVENTS_BY_ID, resolveSeasonalState } from '../seasonal/seasonalSchedule';
import { SEASONAL_THEMES } from '../seasonal/seasonalThemes';
import type { AppConfig } from '../../main/config';
import type { UpdateStatus } from '../../main/updater';

interface UpdateSplashProps {
  isDarkMode?: boolean;
  config?: AppConfig | null;
}

const VOID_TIPS = [
  'Press Ctrl+Shift+P anywhere for Quick Access',
  'Press Ctrl+Shift+G for instant passwords',
  'Share secrets peer-to-peer with Void Drop',
  'Updates swap atomically — zero duplicate installs',
];

function getLogoMode(status: UpdateStatus): VoidLogoMode {
  if (status.phase === 'downloading') return 'determinate';
  if (status.phase === 'ready' || status.phase === 'up-to-date') return 'ready';
  if (status.phase === 'error') return 'error';
  return 'indeterminate';
}

function getHeadline(status: UpdateStatus): string {
  switch (status.phase) {
    case 'checking':
      return status.message || 'Loading Void...';
    case 'available':
      return status.targetVersion
        ? `Found Void v${status.targetVersion}`
        : 'Update available';
    case 'downloading':
      return (
        status.message ||
        (status.targetVersion
          ? `Downloading Void v${status.targetVersion}...`
          : 'Downloading update...')
      );
    case 'ready':
      return 'Update ready — preparing restart...';
    case 'installing':
      return status.message || 'Applying update & restarting...';
    case 'up-to-date':
      return status.message || 'Opening your vault...';
    case 'error':
      return status.message || 'Offline — opening your vault...';
    default:
      return 'Loading Void...';
  }
}

export default function UpdateSplash({ isDarkMode = true, config }: UpdateSplashProps) {
  const [status, setStatus] = useState<UpdateStatus>({
    phase: 'idle',
    currentVersion: '',
    message: 'Loading Void...',
  });
  const [tipIndex, setTipIndex] = useState(0);

  const seasonalState = useMemo(() => resolveSeasonalState(config), [config]);
  const seasonalTheme = seasonalState.holiday ? SEASONAL_THEMES[seasonalState.holiday] : null;
  const seasonalTip = seasonalState.holiday
    ? SEASONAL_EVENTS_BY_ID[seasonalState.holiday]?.splashTip
    : undefined;
  const tips = useMemo(
    () => (seasonalTip ? [seasonalTip, ...VOID_TIPS] : VOID_TIPS),
    [seasonalTip]
  );
  const seasonalHaloColors = seasonalTheme?.logoHaloColors
    ? isDarkMode
      ? seasonalTheme.logoHaloColors.dark
      : seasonalTheme.logoHaloColors.light
    : undefined;

  useEffect(() => {
    let mounted = true;

    if (window.gopass?.getVersion) {
      window.gopass
        .getVersion()
        .then((v) => {
          if (mounted && v) {
            setStatus((prev) => (prev.currentVersion ? prev : { ...prev, currentVersion: v }));
          }
        })
        .catch(() => {});
    }

    if (window.gopass?.getUpdateStatus) {
      window.gopass
        .getUpdateStatus()
        .then((initial) => {
          if (mounted && initial) {
            setStatus(initial);
          }
        })
        .catch(() => {});
    }

    const unsubscribe = window.gopass?.onUpdateStatus?.((next) => {
      if (mounted && next) {
        setStatus(next);
      }
    });

    return () => {
      mounted = false;
      if (unsubscribe) unsubscribe();
    };
  }, []);

  useEffect(() => {
    const timer = setInterval(() => {
      setTipIndex((i) => (i + 1) % tips.length);
    }, 3200);
    return () => clearInterval(timer);
  }, [tips.length]);

  const logoMode = getLogoMode(status);
  const headline = getHeadline(status);
  const progress = Math.max(0, Math.min(100, Math.round(status.progress ?? 0)));
  const isDeterminate = status.phase === 'downloading';
  const isComplete = status.phase === 'ready' || status.phase === 'up-to-date';

  return (
    <Box
      data-testid="update-splash"
      sx={{
        width: '100vw',
        height: '100vh',
        padding: '12px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'transparent',
        WebkitAppRegion: 'drag',
      }}
    >
      <Box
        className="glass-panel void-splash-card"
        sx={{
          width: '100%',
          height: '100%',
          borderRadius: '28px',
          background: isDarkMode
            ? 'linear-gradient(160deg, rgba(30, 27, 36, 0.96) 0%, rgba(20, 18, 24, 0.98) 100%)'
            : 'linear-gradient(160deg, rgba(254, 247, 255, 0.97) 0%, rgba(243, 237, 250, 0.98) 100%)',
          border: '1px solid var(--glass-border)',
          boxShadow: 'var(--elevation-3)',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '22px 24px 20px',
          overflow: 'hidden',
          position: 'relative',
        }}
      >
        <SeasonalOverlay surface="splash" config={config} isDarkMode={isDarkMode} />
        {/* Top Mono Version Pill */}
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 0.75,
            px: 1.25,
            py: 0.35,
            borderRadius: '100px',
            backgroundColor: isDarkMode
              ? 'rgba(208, 188, 255, 0.1)'
              : 'rgba(103, 80, 164, 0.08)',
            border: isDarkMode
              ? '1px solid rgba(208, 188, 255, 0.18)'
              : '1px solid rgba(103, 80, 164, 0.16)',
            minHeight: '22px',
          }}
        >
          <Box
            sx={{
              width: 6,
              height: 6,
              borderRadius: '50%',
              backgroundColor:
                status.phase === 'error'
                  ? '#f59e0b'
                  : isComplete
                  ? 'var(--color-success)'
                  : 'var(--color-primary)',
            }}
          />
          <Typography
            component="span"
            sx={{
              fontFamily: 'var(--font-mono)',
              fontSize: '11px',
              fontWeight: 500,
              color: 'var(--color-on-surface-variant)',
              letterSpacing: '0.02em',
            }}
          >
            {status.phase === 'installing' &&
            status.currentVersion &&
            status.targetVersion &&
            status.targetVersion !== status.currentVersion
              ? `v${status.currentVersion} → v${status.targetVersion}`
              : status.currentVersion
                ? `v${status.currentVersion}`
                : 'void'}
            {status.isSimulated ? ' · preview' : ''}
          </Typography>
        </Box>

        {/* Center Hero Logo + Wordmark */}
        <Box
          sx={{
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: 1.25,
          }}
        >
          <VoidAnimatedLogo
            size={118}
            mode={logoMode}
            progress={progress}
            isDarkMode={isDarkMode}
            haloColors={seasonalHaloColors}
          />
          <Typography
            component="h1"
            sx={{
              fontFamily: 'var(--font-heading)',
              fontSize: '24px',
              fontWeight: 700,
              letterSpacing: '-0.03em',
              lineHeight: 1.1,
              background: isDarkMode
                ? 'linear-gradient(135deg, #FFFFFF 0%, #D0BCFF 60%, #3CD3C1 100%)'
                : 'linear-gradient(135deg, #1D1B20 0%, #6750A4 75%, #8F6FD8 100%)',
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
            }}
          >
            Void
          </Typography>
        </Box>

        {/* Status Headline + Progress Bar + Rotating Tip */}
        <Box
          sx={{
            width: '100%',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: 1.25,
          }}
        >
          <Box
            sx={{
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              justifyContent: isDeterminate ? 'space-between' : 'center',
              gap: 1,
              minHeight: '20px',
            }}
          >
            <Typography
              key={headline}
              className="void-splash-status-text"
              sx={{
                fontFamily: 'var(--font-body)',
                fontSize: '13px',
                fontWeight: 500,
                color: 'var(--color-on-surface)',
                textAlign: isDeterminate ? 'left' : 'center',
                whiteSpace: 'nowrap',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
              }}
            >
              {headline}
            </Typography>
            {isDeterminate && (
              <Typography
                component="span"
                data-testid="splash-progress-percent"
                sx={{
                  fontFamily: 'var(--font-mono)',
                  fontSize: '11.5px',
                  fontWeight: 500,
                  color: 'var(--color-primary)',
                  flexShrink: 0,
                }}
              >
                {progress}%
              </Typography>
            )}
          </Box>

          {/* 4px Tonal Progress Pill */}
          <Box
            sx={{
              width: '100%',
              height: '4px',
              borderRadius: '100px',
              backgroundColor: isDarkMode
                ? 'rgba(208, 188, 255, 0.14)'
                : 'rgba(103, 80, 164, 0.14)',
              overflow: 'hidden',
              position: 'relative',
            }}
          >
            {isDeterminate ? (
              <Box
                className="void-progress-active-bar"
                sx={{
                  height: '100%',
                  width: `${progress}%`,
                  borderRadius: '100px',
                  background: isDarkMode
                    ? 'linear-gradient(90deg, #B599FF 0%, #3CD3C1 100%)'
                    : 'linear-gradient(90deg, #6750A4 0%, #8F6FD8 100%)',
                  transition: 'width 200ms cubic-bezier(0.2, 0, 0, 1)',
                }}
              />
            ) : isComplete ? (
              <Box
                sx={{
                  height: '100%',
                  width: '100%',
                  borderRadius: '100px',
                  backgroundColor: 'var(--color-success)',
                  transition: 'background-color 250ms ease',
                }}
              />
            ) : status.phase === 'error' ? (
              <Box
                sx={{
                  height: '100%',
                  width: '100%',
                  borderRadius: '100px',
                  backgroundColor: isDarkMode ? '#f59e0b' : '#b45309',
                  opacity: 0.55,
                }}
              />
            ) : (
              <Box
                className="void-splash-shimmer"
                data-testid="splash-progress-indeterminate"
                sx={{
                  height: '100%',
                  width: '42%',
                  borderRadius: '100px',
                  background: isDarkMode
                    ? 'linear-gradient(90deg, transparent 0%, #B599FF 50%, #3CD3C1 100%)'
                    : 'linear-gradient(90deg, transparent 0%, #6750A4 55%, #8F6FD8 100%)',
                }}
              />
            )}
          </Box>

          {/* Subtle Rotating Tip */}
          <Typography
            key={tipIndex}
            className="void-splash-tip"
            sx={{
              fontFamily: 'var(--font-body)',
              fontSize: '11px',
              color: 'var(--color-on-surface-variant)',
              opacity: 0.8,
              textAlign: 'center',
              lineHeight: 1.35,
              minHeight: '16px',
            }}
          >
            {tips[tipIndex % tips.length]}
          </Typography>
        </Box>
      </Box>
    </Box>
  );
}
