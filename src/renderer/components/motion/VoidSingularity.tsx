import React, { useEffect, useId, useRef } from 'react';
import type { VoidSingularityProps } from './types';
import {
  VOID_SPEED_PRESETS,
  clamp01,
  clampStop,
  getVoidPalette,
  prefersReducedMotion,
} from './palettes';
import './motion.css';

const HORIZON_RING_RADIUS = 42;
const HORIZON_CIRCUMFERENCE = 2 * Math.PI * HORIZON_RING_RADIUS; // ~263.89

/**
 * Void Singularity Motion Library — core black-hole primitive renderer.
 * Implements 6 semantic variants from RFC 0002 Section 5.4 and docs/v3/motion.html.
 */
export default function VoidSingularity({
  variant,
  size = 32,
  speed = 'crisp',
  tone = 'spectral',
  progress = 0,
  label,
  isDarkMode = true,
  className,
  style,
}: VoidSingularityProps) {
  const uid = useId().replace(/:/g, '');
  const palette = getVoidPalette(isDarkMode, tone);
  const preset = VOID_SPEED_PRESETS[speed];
  const isCompact = size <= 28;
  const clampedProgress = clamp01(progress);
  const isLocked = variant === 'horizon-progress' && clampedProgress >= 1;

  // Refs for rAF-driven gradient waves (aurora-tide and standing-wave)
  const atBaseRef = useRef<SVGLinearGradientElement | null>(null);
  const atCrestRef = useRef<SVGLinearGradientElement | null>(null);
  const atB1Ref = useRef<SVGStopElement | null>(null);
  const atB2Ref = useRef<SVGStopElement | null>(null);

  const swW1Ref = useRef<SVGStopElement | null>(null);
  const swW2Ref = useRef<SVGStopElement | null>(null);
  const swW3Ref = useRef<SVGStopElement | null>(null);
  const swHaloRef = useRef<SVGCircleElement | null>(null);
  const swRingRef = useRef<SVGCircleElement | null>(null);

  useEffect(() => {
    if (variant !== 'aurora-tide' && variant !== 'standing-wave') {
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

      if (variant === 'aurora-tide') {
        const wA = Math.sin(waveT * 2.1);
        const wB = Math.sin(waveT * 1.43 + 1.1);
        if (atBaseRef.current) {
          atBaseRef.current.setAttribute('x1', (64 - 46 + wA * 20).toFixed(1));
          atBaseRef.current.setAttribute('y1', (64 - 46 - wB * 18).toFixed(1));
          atBaseRef.current.setAttribute('x2', (64 + 46 + wA * 20).toFixed(1));
          atBaseRef.current.setAttribute('y2', (64 + 46 - wB * 18).toFixed(1));
        }
        if (atB1Ref.current) {
          atB1Ref.current.setAttribute('offset', clampStop(0.35 + 0.24 * wA));
        }
        if (atB2Ref.current) {
          atB2Ref.current.setAttribute('offset', clampStop(0.68 + 0.2 * wA));
        }
        if (atCrestRef.current) {
          atCrestRef.current.setAttribute('x1', (64 + 48 * wB).toFixed(1));
          atCrestRef.current.setAttribute('y1', (64 - 48 * Math.cos(waveT * 1.43)).toFixed(1));
          atCrestRef.current.setAttribute('x2', (64 - 48 * wB).toFixed(1));
          atCrestRef.current.setAttribute('y2', (64 + 48 * Math.cos(waveT * 1.43)).toFixed(1));
        }
      } else if (variant === 'standing-wave') {
        const p = 0.5 + 0.5 * Math.sin(waveT * 2.1);
        const peak = 0.16 + p * 0.62;
        if (swW1Ref.current) {
          swW1Ref.current.setAttribute('offset', `${(Math.max(0.04, peak - 0.14) * 100).toFixed(1)}%`);
        }
        if (swW2Ref.current) {
          swW2Ref.current.setAttribute('offset', `${(peak * 100).toFixed(1)}%`);
        }
        if (swW3Ref.current) {
          swW3Ref.current.setAttribute('offset', `${(Math.min(0.96, peak + 0.18) * 100).toFixed(1)}%`);
        }
        if (swHaloRef.current) {
          swHaloRef.current.setAttribute('stroke-opacity', (0.18 + 0.54 * p).toFixed(2));
        }
        if (swRingRef.current) {
          swRingRef.current.setAttribute(
            'stroke-width',
            isCompact ? (8.2 + 2.2 * p).toFixed(2) : (4.4 + 1.8 * p).toFixed(2)
          );
        }
      }

      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [variant, preset.rate, isCompact]);

  // Unique gradient & filter IDs scoped via React useId()
  const abyssId = `vs-abyss-${uid}`;
  const silverId = `vs-silver-${uid}`;
  const glowId = `vs-glow-${uid}`;
  const baseGradId = `vs-base-${uid}`;
  const crestGradId = `vs-crest-${uid}`;
  const wakeGradId = `vs-wake-${uid}`;
  const exhaleGradId = `vs-exhale-${uid}`;
  const waveGradId = `vs-wave-${uid}`;
  const ringGradId = `vs-ring-${uid}`;
  const sheenGradId = `vs-sheen-${uid}`;

  const rootStyle: React.CSSProperties = {
    ['--void-dur-mult' as string]: String(preset.durMult),
    width: size,
    height: size,
    ...style,
  };

  const a11yProps = label
    ? ({ role: 'img', 'aria-label': label } as const)
    : ({ 'aria-hidden': true } as const);

  const rootClassName = [
    'void-singularity',
    `void-singularity-${variant}`,
    isLocked ? 'void-hp-locked' : '',
    className ?? '',
  ]
    .filter(Boolean)
    .join(' ');

  const dashOffset = HORIZON_CIRCUMFERENCE * (1 - clampedProgress);

  return (
    <svg
      viewBox="0 0 128 128"
      width={size}
      height={size}
      className={rootClassName}
      style={rootStyle}
      data-testid="void-singularity"
      data-variant={variant}
      data-speed={speed}
      data-tone={tone}
      data-progress={variant === 'horizon-progress' ? String(clampedProgress) : undefined}
      data-locked={variant === 'horizon-progress' ? String(isLocked) : undefined}
      {...a11yProps}
    >
      {variant === 'aurora-tide' && (
        <>
          <defs>
            <radialGradient id={abyssId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={palette.abyssCore} />
              <stop offset="56%" stopColor={palette.abyssCore} />
              <stop offset="86%" stopColor={palette.abyssMid} />
              <stop offset="100%" stopColor={palette.abyssRim} stopOpacity="0.45" />
            </radialGradient>
            <radialGradient id={silverId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#F8FAFC" stopOpacity="0.96" />
              <stop offset="22%" stopColor="#CBD5E1" stopOpacity="0.7" />
              <stop offset="54%" stopColor="#64748B" stopOpacity="0.34" />
              <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
            </radialGradient>
            <linearGradient
              ref={atBaseRef}
              id={baseGradId}
              x1="18"
              y1="18"
              x2="110"
              y2="110"
              gradientUnits="userSpaceOnUse"
            >
              <stop offset="0%" stopColor={palette.spectral[0]} />
              <stop ref={atB1Ref} offset="38%" stopColor={palette.spectral[1]} />
              <stop ref={atB2Ref} offset="68%" stopColor={palette.spectral[2]} />
              <stop offset="100%" stopColor={palette.spectral[3]} />
            </linearGradient>
            <linearGradient
              ref={atCrestRef}
              id={crestGradId}
              x1="110"
              y1="18"
              x2="18"
              y2="110"
              gradientUnits="userSpaceOnUse"
            >
              <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0" />
              <stop offset="50%" stopColor={palette.crestPeak} stopOpacity="0.92" />
              <stop offset="100%" stopColor={palette.crestTail} stopOpacity="0" />
            </linearGradient>
            {!isCompact && (
              <filter id={glowId} x="-30%" y="-30%" width="160%" height="160%">
                <feGaussianBlur stdDeviation="3.4" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            )}
          </defs>
          <circle cx="64" cy="64" r={isCompact ? 40 : 40.5} fill={`url(#${abyssId})`} />
          <circle className="void-at-mist" cx="64" cy="64" r={isCompact ? 30 : 31} fill={`url(#${silverId})`} />
          {!isCompact && (
            <circle
              cx="64"
              cy="64"
              r="42"
              fill="none"
              stroke={`url(#${baseGradId})`}
              strokeWidth="8.5"
              strokeOpacity="0.46"
              filter={`url(#${glowId})`}
            />
          )}
          <circle
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${baseGradId})`}
            strokeWidth={isCompact ? 10 : 5.2}
          />
          <circle
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${crestGradId})`}
            strokeWidth={isCompact ? 6 : 3.4}
          />
        </>
      )}

      {variant === 'gravitational-pull' && (
        <>
          <defs>
            <radialGradient id={abyssId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={palette.abyssCore} />
              <stop offset="56%" stopColor={palette.abyssCore} />
              <stop offset="86%" stopColor={palette.abyssMid} />
              <stop offset="100%" stopColor={palette.abyssRim} stopOpacity="0.48" />
            </radialGradient>
            <radialGradient id={silverId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#F8FAFC" stopOpacity="0.95" />
              <stop offset="22%" stopColor="#CBD5E1" stopOpacity="0.7" />
              <stop offset="52%" stopColor="#64748B" stopOpacity="0.32" />
              <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
            </radialGradient>
            <linearGradient id={baseGradId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.triad[0]} />
              <stop offset="50%" stopColor={palette.triad[1]} />
              <stop offset="100%" stopColor={palette.triad[2]} />
            </linearGradient>
            {!isCompact && (
              <filter id={glowId} x="-35%" y="-35%" width="170%" height="170%">
                <feGaussianBlur stdDeviation="2.6" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            )}
          </defs>
          <circle
            className="void-gp-wave void-gp-w1"
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${baseGradId})`}
            strokeWidth={isCompact ? 6 : 2.6}
          />
          <circle
            className="void-gp-wave void-gp-w2"
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${baseGradId})`}
            strokeWidth={isCompact ? 6 : 2.6}
          />
          <circle
            className="void-gp-wave void-gp-w3"
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${baseGradId})`}
            strokeWidth={isCompact ? 6 : 2.6}
          />
          <circle cx="64" cy="64" r={isCompact ? 35 : 38} fill={`url(#${abyssId})`} />
          <circle className="void-gp-mist" cx="64" cy="64" r={isCompact ? 25 : 28} fill={`url(#${silverId})`} />
          <circle
            className="void-gp-horizon"
            cx="64"
            cy="64"
            r={isCompact ? 36 : 39.5}
            fill="none"
            stroke={`url(#${baseGradId})`}
            strokeWidth={isCompact ? 7 : 4.4}
            filter={isCompact ? undefined : `url(#${glowId})`}
          />
        </>
      )}

      {variant === 'singularity-pulse' && (
        <>
          <defs>
            <radialGradient id={abyssId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={palette.abyssCore} />
              <stop offset="56%" stopColor={palette.abyssCore} />
              <stop offset="86%" stopColor={palette.abyssMid} />
              <stop offset="100%" stopColor={palette.abyssRim} stopOpacity="0.44" />
            </radialGradient>
            <radialGradient id={silverId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.98" />
              <stop offset="22%" stopColor="#CBD5E1" stopOpacity="0.72" />
              <stop offset="52%" stopColor="#64748B" stopOpacity="0.34" />
              <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
            </radialGradient>
            <linearGradient id={ringGradId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.spectral[0]} />
              <stop offset="48%" stopColor={palette.spectral[1]} />
              <stop offset="100%" stopColor={palette.spectral[2]} />
            </linearGradient>
            <linearGradient id={exhaleGradId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.pulseExhale[0]} />
              <stop offset="55%" stopColor={palette.pulseExhale[1]} />
              <stop offset="100%" stopColor={palette.pulseExhale[2]} />
            </linearGradient>
            <linearGradient id={sheenGradId} x1="20" y1="20" x2="108" y2="64" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0" />
              <stop offset="50%" stopColor="#E2E8F0" stopOpacity="0.92" />
              <stop offset="100%" stopColor={palette.pulseExhale[0]} stopOpacity="0" />
            </linearGradient>
            {!isCompact && (
              <filter id={glowId} x="-35%" y="-35%" width="170%" height="170%">
                <feGaussianBlur stdDeviation="3" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            )}
          </defs>
          <circle
            className="void-sp-exhale"
            cx="64"
            cy="64"
            r={isCompact ? 42 : 44}
            fill="none"
            stroke={`url(#${exhaleGradId})`}
            strokeWidth={isCompact ? 6 : 2.4}
          />
          <g className="void-sp-ring">
            <circle cx="64" cy="64" r={isCompact ? 38 : 40.5} fill={`url(#${abyssId})`} />
            <circle className="void-sp-mist" cx="64" cy="64" r={isCompact ? 28 : 32} fill={`url(#${silverId})`} />
            <circle
              cx="64"
              cy="64"
              r={isCompact ? 39 : 42}
              fill="none"
              stroke={`url(#${ringGradId})`}
              strokeWidth={isCompact ? 9 : 5}
              filter={isCompact ? undefined : `url(#${glowId})`}
            />
            {!isCompact && (
              <circle
                className="void-sp-sheen"
                cx="64"
                cy="64"
                r="42"
                fill="none"
                stroke={`url(#${sheenGradId})`}
                strokeWidth="2.8"
              />
            )}
          </g>
        </>
      )}

      {variant === 'dual-phase-plasma' && (
        <>
          <defs>
            <radialGradient id={abyssId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={palette.abyssCore} />
              <stop offset="56%" stopColor={palette.abyssCore} />
              <stop offset="86%" stopColor={palette.abyssMid} />
              <stop offset="100%" stopColor={palette.abyssRim} stopOpacity="0.45" />
            </radialGradient>
            <radialGradient id={silverId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#F8FAFC" stopOpacity="0.95" />
              <stop offset="20%" stopColor="#CBD5E1" stopOpacity="0.72" />
              <stop offset="48%" stopColor="#64748B" stopOpacity="0.34" />
              <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
            </radialGradient>
            <linearGradient id={baseGradId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.spectral[0]} />
              <stop offset="52%" stopColor={palette.spectral[2]} />
              <stop offset="100%" stopColor={palette.spectral[3]} />
            </linearGradient>
            <linearGradient id={crestGradId} x1="20" y1="20" x2="108" y2="64" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.plasmaCrest[0]} />
              <stop offset="55%" stopColor={palette.plasmaCrest[1]} />
              <stop offset="100%" stopColor={palette.plasmaCrest[2]} />
            </linearGradient>
            <linearGradient id={wakeGradId} x1="20" y1="108" x2="108" y2="20" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.plasmaWake[0]} />
              <stop offset="100%" stopColor={palette.plasmaWake[1]} />
            </linearGradient>
            {!isCompact && (
              <filter id={glowId} x="-30%" y="-30%" width="160%" height="160%">
                <feGaussianBlur stdDeviation="3.2" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            )}
          </defs>
          <circle cx="64" cy="64" r={isCompact ? 41 : 40.5} fill={`url(#${abyssId})`} />
          <circle className="void-dp-mist" cx="64" cy="64" r="30" fill={`url(#${silverId})`} />
          <circle
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${baseGradId})`}
            strokeOpacity="0.38"
            strokeWidth={isCompact ? 8 : 4}
          />
          <g className="void-dp-ccw">
            <circle
              cx="64"
              cy="64"
              r="42"
              fill="none"
              stroke={`url(#${wakeGradId})`}
              strokeWidth={isCompact ? 9 : 6.5}
              strokeLinecap="round"
              strokeDasharray="60 204"
              strokeOpacity="0.72"
              filter={isCompact ? undefined : `url(#${glowId})`}
            />
          </g>
          <g className="void-dp-cw">
            <circle
              cx="64"
              cy="64"
              r="42"
              fill="none"
              stroke={`url(#${crestGradId})`}
              strokeWidth={isCompact ? 10 : 6.2}
              strokeLinecap="round"
              strokeDasharray="78 186"
              filter={isCompact ? undefined : `url(#${glowId})`}
            />
          </g>
        </>
      )}

      {variant === 'standing-wave' && (
        <>
          <defs>
            <radialGradient id={waveGradId} cx="64" cy="64" r="56" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#F8FAFC" stopOpacity="0.96" />
              <stop ref={swW1Ref} offset="22%" stopColor={palette.spectral[1]} stopOpacity="0.62" />
              <stop ref={swW2Ref} offset="40%" stopColor={palette.spectral[2]} stopOpacity="0.78" />
              <stop ref={swW3Ref} offset="56%" stopColor={palette.abyssCore} stopOpacity="0.92" />
              <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
            </radialGradient>
            <linearGradient id={ringGradId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.spectral[0]} />
              <stop offset="50%" stopColor={palette.spectral[2]} />
              <stop offset="100%" stopColor={palette.spectral[3]} />
            </linearGradient>
            {!isCompact && (
              <filter id={glowId} x="-35%" y="-35%" width="170%" height="170%">
                <feGaussianBlur stdDeviation="3.2" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            )}
          </defs>
          <circle cx="64" cy="64" r="41" fill={palette.abyssCore} />
          <circle cx="64" cy="64" r="41" fill={`url(#${waveGradId})`} />
          {!isCompact && (
            <circle
              ref={swHaloRef}
              cx="64"
              cy="64"
              r="42"
              fill="none"
              stroke={`url(#${ringGradId})`}
              strokeWidth="8"
              strokeOpacity="0.32"
              filter={`url(#${glowId})`}
            />
          )}
          <circle
            ref={swRingRef}
            className="void-sw-ring"
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${ringGradId})`}
            strokeWidth={isCompact ? 9 : 4.8}
          />
        </>
      )}

      {variant === 'horizon-progress' && (
        <>
          <defs>
            <radialGradient id={abyssId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor={palette.abyssCore} />
              <stop offset="56%" stopColor={palette.abyssCore} />
              <stop offset="86%" stopColor={palette.abyssMid} />
              <stop offset="100%" stopColor={palette.abyssRim} stopOpacity="0.45" />
            </radialGradient>
            <radialGradient id={silverId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.98" />
              <stop offset="22%" stopColor="#CBD5E1" stopOpacity="0.72" />
              <stop offset="54%" stopColor="#64748B" stopOpacity="0.34" />
              <stop offset="100%" stopColor={palette.abyssCore} stopOpacity="0" />
            </radialGradient>
            <linearGradient id={baseGradId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.spectral[0]} />
              <stop offset="50%" stopColor={palette.spectral[1]} />
              <stop offset="100%" stopColor={palette.spectral[3]} />
            </linearGradient>
            <linearGradient id={exhaleGradId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.exhale[0]} />
              <stop offset="55%" stopColor={palette.exhale[1]} />
              <stop offset="100%" stopColor={palette.exhale[2]} />
            </linearGradient>
            {!isCompact && (
              <filter id={glowId} x="-35%" y="-35%" width="170%" height="170%">
                <feGaussianBlur stdDeviation="3" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            )}
          </defs>
          <circle
            className="void-hp-exhale"
            data-testid="void-horizon-exhale"
            cx="64"
            cy="64"
            r="42"
            fill="none"
            stroke={`url(#${exhaleGradId})`}
            strokeWidth={isCompact ? 6 : 2.6}
          />
          <g className="void-hp-stage">
            <circle cx="64" cy="64" r="40" fill={`url(#${abyssId})`} />
            <circle className="void-hp-mist" cx="64" cy="64" r="30.5" fill={`url(#${silverId})`} />
            <circle
              cx="64"
              cy="64"
              r="42"
              fill="none"
              stroke={palette.neutralTrack}
              strokeOpacity="0.18"
              strokeWidth={isCompact ? 9 : 4.2}
            />
            <circle
              data-testid="void-horizon-arc"
              cx="64"
              cy="64"
              r="42"
              fill="none"
              stroke={`url(#${baseGradId})`}
              strokeWidth={isCompact ? 10 : 5.2}
              strokeLinecap="round"
              strokeDasharray={HORIZON_CIRCUMFERENCE.toFixed(2)}
              strokeDashoffset={dashOffset.toFixed(2)}
              transform="rotate(-90 64 64)"
              filter={isCompact ? undefined : `url(#${glowId})`}
            />
          </g>
        </>
      )}
    </svg>
  );
}
