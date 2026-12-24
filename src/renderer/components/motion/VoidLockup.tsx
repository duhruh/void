import React, { useEffect, useId, useRef } from 'react';
import type { VoidLockupProps } from './types';
import {
  VOID_SPEED_PRESETS,
  clampStop,
  getVoidPalette,
  prefersReducedMotion,
} from './palettes';
import './motion.css';

/**
 * Void Singularity Motion Library — bespoke uppercase monoline lockups.
 *
 * - variant="integrated" (default): Unified V[◉]ID lockup with continuous
 *   Aurora Tide wave and whisper-subtle Silver Core Mist breath (0.95 <-> 1.04).
 * - variant="horizontal": Side-by-side [◉] VOID lockup for compact 40px titlebars;
 *   rests in calm neutral silver-white when `adaptive` is true and `active` is false.
 */
export default function VoidLockup({
  variant = 'integrated',
  animated = false,
  adaptive = false,
  active = false,
  ratio = 1.1,
  height = 32,
  isDarkMode = true,
  speed = 'crisp',
  label,
  className,
  style,
  onClick,
}: VoidLockupProps) {
  const uid = useId().replace(/:/g, '');
  const palette = getVoidPalette(isDarkMode, 'spectral');
  const preset = VOID_SPEED_PRESETS[speed];

  const isIdleAdaptive = adaptive && !active;
  const shouldAnimateWave = animated && !isIdleAdaptive;
  const safeRatio = Number.isFinite(ratio) && ratio > 0 ? ratio : 1.1;

  const stop1Ref = useRef<SVGStopElement | null>(null);
  const stop2Ref = useRef<SVGStopElement | null>(null);
  const stop3Ref = useRef<SVGStopElement | null>(null);

  useEffect(() => {
    if (!shouldAnimateWave) {
      return;
    }
    if (typeof window === 'undefined' || typeof requestAnimationFrame !== 'function') {
      return;
    }
    if (prefersReducedMotion()) {
      return;
    }

    let rafId = 0;
    let waveT = 0;
    let lastTs = performance.now();

    const tick = (ts: number) => {
      const dt = Math.min(64, Math.max(0, ts - lastTs));
      lastTs = ts;
      waveT += (dt / 1000) * preset.rate;

      const u = 0.5 + 0.36 * Math.sin(waveT * 1.9);
      if (stop1Ref.current) stop1Ref.current.setAttribute('offset', clampStop(u - 0.22));
      if (stop2Ref.current) stop2Ref.current.setAttribute('offset', clampStop(u));
      if (stop3Ref.current) stop3Ref.current.setAttribute('offset', clampStop(u + 0.22));

      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [shouldAnimateWave, preset.rate]);

  const tideGradId = `vl-tide-${uid}`;
  const silverGradId = `vl-silver-${uid}`;
  const glowFilterId = `vl-glow-${uid}`;

  const a11yProps = label
    ? ({ role: 'img', 'aria-label': label } as const)
    : ({ 'aria-hidden': true } as const);

  const rootStyle: React.CSSProperties = {
    ['--void-dur-mult' as string]: String(preset.durMult),
    cursor: onClick ? 'pointer' : undefined,
    userSelect: 'none',
    ...style,
  };

  const rootClassName = [
    'void-lockup',
    `void-lockup-${variant}`,
    isIdleAdaptive ? 'void-lockup-idle' : 'void-lockup-spectral',
    shouldAnimateWave ? 'void-lockup-animated' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  if (variant === 'horizontal') {
    const markSize = height;
    const ringDiameter = markSize * (84 / 128);
    const capHeight = ringDiameter / safeRatio;
    const wordmarkHeight = capHeight * (48 / 40);
    const wordmarkWidth = wordmarkHeight * (162 / 48);
    const gap = Math.max(6, Math.round(markSize * 0.32));
    const letterStroke = isIdleAdaptive ? palette.neutralInk : `url(#${tideGradId})`;
    const ringStroke = isIdleAdaptive ? palette.neutralRing : `url(#${tideGradId})`;

    return (
      <span
        className={rootClassName}
        style={{ gap, ...rootStyle }}
        data-testid="void-lockup"
        data-variant="horizontal"
        data-adaptive={String(adaptive)}
        data-active={String(active)}
        data-animated={String(shouldAnimateWave)}
        data-ratio={String(safeRatio)}
        onClick={onClick}
        {...a11yProps}
      >
        <svg
          className="void-lockup-svg"
          viewBox="0 0 128 128"
          width={markSize}
          height={markSize}
          aria-hidden="true"
        >
          <defs>
            <radialGradient id={silverGradId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#F8FAFC" stopOpacity="0.96" />
              <stop offset="28%" stopColor="#CBD5E1" stopOpacity="0.65" />
              <stop offset="68%" stopColor="#475569" stopOpacity="0.24" />
              <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
            </radialGradient>
            {!isIdleAdaptive && (
              <linearGradient
                id={tideGradId}
                x1="12"
                y1="44"
                x2="170"
                y2="44"
                gradientUnits="userSpaceOnUse"
              >
                <stop offset="0%" stopColor={palette.tide[0]} />
                <stop ref={stop1Ref} offset="28%" stopColor={palette.tide[1]} />
                <stop ref={stop2Ref} offset="50%" stopColor={palette.tide[2]} />
                <stop ref={stop3Ref} offset="72%" stopColor={palette.tide[3]} />
                <stop offset="100%" stopColor={palette.tide[4]} />
              </linearGradient>
            )}
          </defs>
          <circle cx="64" cy="64" r="40" fill={palette.abyssCore} />
          <circle
            className={shouldAnimateWave ? 'void-hl-mist' : undefined}
            cx="64"
            cy="64"
            r="30"
            fill={`url(#${silverGradId})`}
          />
          <circle
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={ringStroke}
            strokeWidth={markSize <= 24 ? 10 : 8}
          />
        </svg>

        <svg
          className="void-lockup-svg"
          viewBox="8 20 162 48"
          width={Math.round(wordmarkWidth * 10) / 10}
          height={Math.round(wordmarkHeight * 10) / 10}
          aria-hidden="true"
        >
          <g
            fill="none"
            stroke={letterStroke}
            strokeWidth={markSize <= 26 ? 6.2 : 5.4}
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M 14 24 L 29 64 L 44 24" />
            <circle cx="77" cy="44" r="20" />
            <path d="M 113 24 L 113 64" />
            <path d="M 131 24 L 143 24 A 20 20 0 0 1 143 64 L 131 64 Z" />
          </g>
        </svg>
      </span>
    );
  }

  // Default: integrated V[◉]ID lockup (canonical 202x88 viewBox, 1.10x optical ratio)
  const width = Math.round(height * (202 / 88) * 10) / 10;
  const isCompact = height < 48;
  const scale = safeRatio / 1.1;
  const ringR = 22 * scale;
  const abyssR = 20.6 * scale;
  const mistR = 16.2 * scale;
  const useGlow = !isCompact && !isIdleAdaptive;
  const strokePaint = isIdleAdaptive ? palette.neutralInk : `url(#${tideGradId})`;
  const ringPaint = isIdleAdaptive ? palette.neutralRing : `url(#${tideGradId})`;

  return (
    <span
      className={rootClassName}
      style={rootStyle}
      data-testid="void-lockup"
      data-variant="integrated"
      data-adaptive={String(adaptive)}
      data-active={String(active)}
      data-animated={String(shouldAnimateWave)}
      data-ratio={String(safeRatio)}
      onClick={onClick}
      {...a11yProps}
    >
      <svg
        className="void-lockup-svg"
        viewBox="0 0 202 88"
        width={width}
        height={height}
        aria-hidden="true"
      >
        <defs>
          <linearGradient
            id={tideGradId}
            x1="12"
            y1="44"
            x2="190"
            y2="44"
            gradientUnits="userSpaceOnUse"
          >
            <stop offset="0%" stopColor={palette.tide[0]} />
            <stop ref={stop1Ref} offset="28%" stopColor={palette.tide[1]} />
            <stop ref={stop2Ref} offset="50%" stopColor={palette.tide[2]} />
            <stop ref={stop3Ref} offset="72%" stopColor={palette.tide[3]} />
            <stop offset="100%" stopColor={palette.tide[4]} />
          </linearGradient>
          <radialGradient id={silverGradId} cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#F8FAFC" stopOpacity="0.96" />
            <stop offset="22%" stopColor="#CBD5E1" stopOpacity="0.7" />
            <stop offset="56%" stopColor="#64748B" stopOpacity="0.34" />
            <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
          </radialGradient>
          {useGlow && (
            <filter id={glowFilterId} x="-25%" y="-35%" width="150%" height="170%">
              <feGaussianBlur stdDeviation="2.4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          )}
        </defs>
        <g
          fill="none"
          stroke={strokePaint}
          strokeWidth={isCompact ? 5.8 : 5}
          strokeLinecap="round"
          strokeLinejoin="round"
          filter={useGlow ? `url(#${glowFilterId})` : undefined}
        >
          <path d="M 22.2 24 L 37.2 64 L 52.2 24" />
          <path d="M 127.8 24 L 127.8 64" />
          <path d="M 147.8 24 L 159.8 24 A 20 20 0 0 1 159.8 64 L 147.8 64 Z" />
        </g>
        <circle cx="89" cy="44" r={abyssR.toFixed(2)} fill={palette.abyssCore} />
        <circle
          className={shouldAnimateWave ? 'void-ul-mist' : undefined}
          cx="89"
          cy="44"
          r={mistR.toFixed(2)}
          fill={`url(#${silverGradId})`}
        />
        <circle
          cx="89"
          cy="44"
          r={ringR.toFixed(2)}
          fill="none"
          stroke={ringPaint}
          strokeWidth={isCompact ? 4.2 : 3.6}
          filter={useGlow ? `url(#${glowFilterId})` : undefined}
        />
      </svg>
    </span>
  );
}
