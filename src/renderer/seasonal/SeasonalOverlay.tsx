import React, { useEffect, useRef, useState } from 'react';
import type { AppConfig } from '../../main/config';
import { resolveSeasonalState } from './seasonalSchedule';
import { SEASONAL_THEMES } from './seasonalThemes';
import SeasonalEdges, { SeasonalSurface, surfaceSupportsFrost } from './SeasonalEdges';
import SeasonalCanvas from './SeasonalCanvas';
import { useSeasonalActivity } from './useSeasonalActivity';

interface SeasonalOverlayProps {
  surface: SeasonalSurface;
  config?: AppConfig | null;
  isDarkMode: boolean;
  /** Optional override (0..1) for live testing idle accumulation / thaw inside the tester dialog. */
  forcedIdleLevel?: number | null;
  /** Optional override controlling frost and idle bottom-edge accumulation; defaults to `surfaceSupportsFrost(surface)` (`true` only on `dashboard`). */
  allowFrost?: boolean;
}

function SeasonalOverlay({
  surface,
  config,
  isDarkMode,
  forcedIdleLevel,
  allowFrost,
}: SeasonalOverlayProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [now, setNow] = useState<Date>(() => new Date());
  const [reducedMotion, setReducedMotion] = useState<boolean>(() => {
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    }
    return false;
  });

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReducedMotion(mq.matches);
    const handler = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener?.('change', handler);
    return () => mq.removeEventListener?.('change', handler);
  }, []);

  // Refresh date once per minute so midnight transitions apply automatically if Void stays open.
  useEffect(() => {
    const timer = window.setInterval(() => {
      setNow(new Date());
    }, 60_000);
    return () => window.clearInterval(timer);
  }, []);

  const state = resolveSeasonalState(config, now, reducedMotion);
  const isActive = Boolean(state.holiday && state.effectiveMode !== 'off');

  const { activityRef, advanceIdle } = useSeasonalActivity(containerRef, {
    enabled: isActive,
    forcedIdleLevel,
  });

  // In subtle mode (no canvas rAF), gently update --seasonal-idle via a lightweight interval.
  useEffect(() => {
    if (!isActive || state.effectiveMode !== 'subtle' || reducedMotion) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) {
        advanceIdle(0.15);
      }
    }, 150);
    return () => window.clearInterval(timer);
  }, [isActive, state.effectiveMode, reducedMotion, advanceIdle]);

  if (!isActive || !state.holiday) {
    return null;
  }

  const theme = SEASONAL_THEMES[state.holiday];
  if (!theme) {
    return null;
  }

  const frostEnabled = allowFrost ?? surfaceSupportsFrost(surface);

  return (
    <div
      ref={containerRef}
      data-testid="seasonal-overlay"
      data-holiday={state.holiday}
      data-seasonal-mode={state.effectiveMode}
      data-frost-enabled={String(frostEnabled)}
      aria-hidden="true"
      style={{
        position: 'absolute',
        inset: 0,
        pointerEvents: 'none',
        overflow: 'hidden',
        borderRadius: 'inherit',
        zIndex: surface === 'dashboard' ? 25 : 4,
      }}
    >
      <SeasonalEdges
        theme={theme}
        isDarkMode={isDarkMode}
        surface={surface}
        date={now}
        allowFrost={frostEnabled}
      />
      {state.effectiveMode === 'full' && (
        <SeasonalCanvas
          theme={theme}
          isDarkMode={isDarkMode}
          surface={surface}
          activityRef={activityRef}
          advanceIdle={advanceIdle}
          isForcedIdle={typeof forcedIdleLevel === 'number'}
          allowFrost={frostEnabled}
        />
      )}
    </div>
  );
}

export default React.memo(SeasonalOverlay);
