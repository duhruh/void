import React, { useId } from 'react';

export type VoidLogoMode = 'indeterminate' | 'determinate' | 'ready' | 'error';

interface VoidAnimatedLogoProps {
  size?: number;
  mode?: VoidLogoMode;
  progress?: number; // 0..100
  isDarkMode?: boolean;
  haloColors?: [string, string];
}

/**
 * Animated inline SVG of Void's layered shield lock emblem.
 * Supports Discord-inspired indeterminate spin + breathing,
 * determinate orbital progress ring, ready completion pop, and calm error state.
 */
export default function VoidAnimatedLogo({
  size = 116,
  mode = 'indeterminate',
  progress = 0,
  isDarkMode = true,
  haloColors,
}: VoidAnimatedLogoProps) {
  const uid = useId().replace(/:/g, '');
  const ringGradId = `void-ring-grad-${uid}`;
  const orbitGradId = `void-orbit-grad-${uid}`;
  const glowFilterId = `void-glow-${uid}`;

  const clampedProgress = Math.max(0, Math.min(100, progress));
  const ringRadius = 54;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const ringOffset =
    mode === 'ready'
      ? 0
      : ringCircumference * (1 - clampedProgress / 100);

  // Match exact palette tokens from src/assets/dark.svg & light.svg
  const palette = isDarkMode
    ? {
        stroke: '#B599FF',
        layerBottom: '#1F323E',
        layerMid: '#7751D9',
        layerTopFill: '#2A2244',
        layerTopStroke: '#B599FF',
        keyhole: '#3CD3C1',
        track: 'rgba(181, 153, 255, 0.14)',
        gradStart: '#B599FF',
        gradEnd: '#3CD3C1',
        readyColor: '#4ade80',
        errorColor: '#f59e0b',
      }
    : {
        stroke: '#4A3B75',
        layerBottom: '#2B2B30',
        layerMid: '#8F6FD8',
        layerTopFill: '#FFFFFF',
        layerTopStroke: '#4A3B75',
        keyhole: '#4A3B75',
        track: 'rgba(74, 59, 117, 0.14)',
        gradStart: '#6750A4',
        gradEnd: '#8F6FD8',
        readyColor: '#15803d',
        errorColor: '#b45309',
      };

  const shieldClass =
    mode === 'indeterminate'
      ? 'void-logo-shield void-logo-indeterminate'
      : mode === 'determinate'
      ? 'void-logo-shield void-logo-breathing'
      : mode === 'ready'
      ? 'void-logo-shield void-logo-ready-pop'
      : 'void-logo-shield';

  return (
    <div
      className={`void-logo-stage void-logo-mode-${mode}`}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      {/* Ambient radial halo */}
      <div
        className="void-logo-halo"
        style={{
          background:
            mode === 'ready'
              ? `radial-gradient(circle, ${palette.readyColor}33 0%, transparent 70%)`
              : mode === 'error'
              ? `radial-gradient(circle, ${palette.errorColor}26 0%, transparent 70%)`
              : haloColors
              ? `radial-gradient(circle, ${haloColors[0]}40 0%, ${haloColors[1]}1A 44%, transparent 72%)`
              : `radial-gradient(circle, ${palette.gradStart}38 0%, ${palette.gradEnd}14 42%, transparent 72%)`,
        }}
      />

      {/* Orbital progress / indeterminate ring */}
      <svg
        className="void-logo-ring"
        viewBox="0 0 120 120"
        width={size}
        height={size}
      >
        <defs>
          <linearGradient id={ringGradId} x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor={palette.gradStart} />
            <stop offset="100%" stopColor={palette.gradEnd} />
          </linearGradient>
          <linearGradient id={orbitGradId} x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor={palette.gradStart} stopOpacity="0" />
            <stop offset="55%" stopColor={palette.gradStart} stopOpacity="0.95" />
            <stop offset="100%" stopColor={palette.gradEnd} stopOpacity="1" />
          </linearGradient>
          <filter id={glowFilterId} x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="2.2" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        <circle
          cx="60"
          cy="60"
          r={ringRadius}
          fill="none"
          stroke={palette.track}
          strokeWidth="3.5"
        />

        {mode === 'indeterminate' ? (
          <g className="void-logo-orbit-spin" data-testid="void-logo-orbit-spinner">
            <circle
              cx="60"
              cy="60"
              r={ringRadius}
              fill="none"
              stroke={`url(#${orbitGradId})`}
              strokeWidth="3.5"
              strokeLinecap="round"
              strokeDasharray={`${ringCircumference * 0.34} ${ringCircumference * 0.66}`}
              filter={`url(#${glowFilterId})`}
            />
          </g>
        ) : (
          <>
            <circle
              cx="60"
              cy="60"
              r={ringRadius}
              fill="none"
              stroke={
                mode === 'ready'
                  ? palette.readyColor
                  : mode === 'error'
                  ? palette.errorColor
                  : `url(#${ringGradId})`
              }
              strokeWidth="3.5"
              strokeLinecap="round"
              strokeDasharray={ringCircumference}
              strokeDashoffset={ringOffset}
              transform="rotate(-90 60 60)"
              style={{
                transition: 'stroke-dashoffset 220ms cubic-bezier(0.2, 0, 0, 1), stroke 250ms ease',
              }}
            />
            {mode === 'determinate' && (
              <g className="void-logo-orbit-spin" data-testid="void-logo-orbit-spinner">
                <circle
                  cx="60"
                  cy="60"
                  r={ringRadius}
                  fill="none"
                  stroke={`url(#${orbitGradId})`}
                  strokeWidth="3.5"
                  strokeLinecap="round"
                  strokeDasharray={`${ringCircumference * 0.22} ${ringCircumference * 0.78}`}
                  opacity={0.85}
                  filter={`url(#${glowFilterId})`}
                />
              </g>
            )}
          </>
        )}
      </svg>

      {/* Void Shield Mark (from src/assets/dark.svg & light.svg) */}
      <div className={shieldClass}>
        <svg
          xmlns="http://www.w3.org/2000/svg"
          viewBox="0 0 512 512"
          width={Math.round(size * 0.56)}
          height={Math.round(size * 0.56)}
        >
          {/* Shackle */}
          <path
            d="M160,192 V144 C160,91 203,48 256,48 C309,48 352,91 352,144 V192"
            fill="none"
            stroke={mode === 'ready' ? palette.readyColor : palette.stroke}
            strokeWidth="24"
            strokeLinecap="round"
            className="void-logo-stroke-transition"
          />
          {/* Shield Body */}
          <path
            d="M112,192 H400 C400,192 416,336 256,448 C96,336 112,192 112,192 Z"
            fill="none"
            stroke={mode === 'ready' ? palette.readyColor : palette.stroke}
            strokeWidth="24"
            strokeLinejoin="round"
            className="void-logo-stroke-transition"
          />

          {/* Three Isometric Vault Layers with staggered levitation */}
          <polygon
            className="void-logo-layer void-logo-layer-1"
            points="256,310 350,260 256,210 162,260"
            fill={palette.layerBottom}
          />
          <polygon
            className="void-logo-layer void-logo-layer-2"
            points="256,270 350,220 256,170 162,220"
            fill={palette.layerMid}
          />
          <polygon
            className="void-logo-layer void-logo-layer-3"
            points="256,230 350,180 256,130 162,180"
            fill={palette.layerTopFill}
            stroke={mode === 'ready' ? palette.readyColor : palette.layerTopStroke}
            strokeWidth="8"
            strokeLinejoin="round"
          />

          {/* Keyhole Core */}
          <g className="void-logo-keyhole">
            <circle
              cx="256"
              cy="330"
              r="18"
              fill={mode === 'ready' ? palette.readyColor : palette.keyhole}
            />
            <polygon
              points="244,342 268,342 274,380 238,380"
              fill={mode === 'ready' ? palette.readyColor : palette.keyhole}
            />
          </g>
        </svg>
      </div>
    </div>
  );
}
