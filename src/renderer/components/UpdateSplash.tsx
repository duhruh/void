import React, { useEffect, useMemo, useState } from 'react';
import { Box, Typography } from '@mui/material';
import { VoidSingularity } from './motion';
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

  const headline = getHeadline(status);
  const progress = Math.max(0, Math.min(100, Math.round(status.progress ?? 0)));
  const isDeterminate = status.phase === 'downloading';
  const isComplete = status.phase === 'ready' || status.phase === 'up-to-date';
  const spectralGradient = isDarkMode
    ? 'linear-gradient(90deg, #7C3AED 0%, #38BDF8 55%, #3CD3C1 100%)'
    : 'linear-gradient(90deg, #5B21B6 0%, #0284C7 55%, #0D9488 100%)';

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
            ? 'linear-gradient(160deg, rgba(17, 16, 24, 0.97) 0%, rgba(11, 10, 16, 0.99) 100%)'
            : 'linear-gradient(160deg, rgba(250, 249, 253, 0.98) 0%, rgba(244, 241, 250, 0.99) 100%)',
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
                  ? isDarkMode
                    ? '#B599FF'
                    : '#6D28D9'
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

        {/* Center Hero Standalone [◉] Singularity Mascot */}
        <Box
          sx={{
            position: 'relative',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            gap: 1.5,
            py: 1,
          }}
        >
          <Box
            aria-hidden="true"
            sx={{
              position: 'absolute',
              width: 152,
              height: 152,
              borderRadius: '50%',
              pointerEvents: 'none',
              background:
                status.phase === 'error'
                  ? 'radial-gradient(circle, rgba(245, 158, 11, 0.2) 0%, transparent 70%)'
                  : seasonalHaloColors
                  ? `radial-gradient(circle, ${seasonalHaloColors[0]}36 0%, ${seasonalHaloColors[1]}14 48%, transparent 74%)`
                  : isDarkMode
                  ? 'radial-gradient(circle, rgba(124, 58, 237, 0.24) 0%, rgba(56, 189, 248, 0.08) 46%, transparent 74%)'
                  : 'radial-gradient(circle, rgba(109, 40, 217, 0.14) 0%, rgba(2, 132, 199, 0.05) 48%, transparent 74%)',
            }}
          />
          <Box sx={{ position: 'relative', zIndex: 1 }}>
            <VoidSingularity
              variant="aurora-tide"
              size={96}
              speed={isComplete ? 'calm' : 'crisp'}
              tone={status.phase === 'error' ? 'alert' : 'spectral'}
              isDarkMode={isDarkMode}
              label="Void"
            />
          </Box>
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

          {/* Slim 3px Spectral Linear Progress Bar (A3 — zero green snap on completion) */}
          <Box
            data-testid="splash-progress-track"
            sx={{
              width: '100%',
              height: '3px',
              borderRadius: '100px',
              backgroundColor: isDarkMode
                ? 'rgba(255, 255, 255, 0.1)'
                : 'rgba(74, 59, 117, 0.14)',
              overflow: 'hidden',
              position: 'relative',
            }}
          >
            {isDeterminate ? (
              <Box
                data-testid="splash-progress-bar"
                sx={{
                  height: '100%',
                  width: `${progress}%`,
                  borderRadius: '100px',
                  background: spectralGradient,
                  transition: 'width 200ms cubic-bezier(0.2, 0, 0, 1)',
                }}
              />
            ) : isComplete ? (
              <Box
                data-testid="splash-progress-complete"
                sx={{
                  height: '100%',
                  width: '100%',
                  borderRadius: '100px',
                  position: 'relative',
                  overflow: 'hidden',
                  background: spectralGradient,
                  opacity: 0.72,
                  transition: 'opacity 320ms ease',
                }}
              >
                <Box
                  className="void-spectral-bar-lock-shimmer"
                  sx={{
                    position: 'absolute',
                    top: 0,
                    bottom: 0,
                    width: '44%',
                    pointerEvents: 'none',
                    background:
                      'linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.92), transparent)',
                  }}
                />
              </Box>
            ) : status.phase === 'error' ? (
              <Box
                sx={{
                  height: '100%',
                  width: '100%',
                  borderRadius: '100px',
                  background: isDarkMode
                    ? 'linear-gradient(90deg, #F59E0B 0%, #FB7185 100%)'
                    : 'linear-gradient(90deg, #D97706 0%, #E11D48 100%)',
                  opacity: 0.65,
                }}
              />
            ) : (
              <Box
                className="void-spectral-bar-indeterminate"
                data-testid="splash-progress-indeterminate"
                sx={{
                  height: '100%',
                  width: '42%',
                  borderRadius: '100px',
                  background: spectralGradient,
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
