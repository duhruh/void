import React, { useId } from 'react';
import type { VoidProductId, VoidProductMarkProps } from './types';
import { VOID_SPEED_PRESETS } from './palettes';
import { VOID_BRAND_RULES, VOID_PRODUCTS } from './products';
import './motion.css';

function renderOrbitalGeometry(
  product: VoidProductId,
  color: string,
  flash: string,
  bgRing: string,
  animated: boolean,
  isCompact: boolean,
  isMono: boolean
) {
  const swScale = isCompact ? 1.28 : 1;
  const flashFill = isMono ? color : flash;

  switch (product) {
    case 'void-core': {
      const hexPts = '64,10 110.8,37 110.8,91 64,118 17.2,91 17.2,37';
      const vertices: Array<[number, number]> = [
        [64, 10],
        [110.8, 37],
        [110.8, 91],
        [64, 118],
        [17.2, 91],
        [17.2, 37],
      ];
      return (
        <g className={animated ? 'void-orb-hex' : undefined}>
          <polygon
            points={hexPts}
            fill="none"
            stroke={color}
            strokeWidth={3.2 * swScale}
            strokeLinejoin="round"
            opacity="0.9"
          />
          {vertices.map(([cx, cy], idx) => (
            <circle
              key={idx}
              cx={cx}
              cy={cy}
              r={isCompact ? 4.8 : 4.1}
              fill={idx === 0 && !isMono ? flashFill : color}
              className={animated ? `void-orb-vtx void-orb-vtx-${idx + 1}` : undefined}
            />
          ))}
        </g>
      );
    }

    case 'void-pinentry': {
      const dots: Array<[number, number]> = [
        [28.6, 28.6],
        [64, 14],
        [99.4, 28.6],
      ];
      return (
        <g>
          {animated && !isCompact && (
            <circle
              cx="64"
              cy="64"
              r="40"
              fill="none"
              stroke={flashFill}
              strokeWidth="2.4"
              className="void-orb-pin-exhale"
            />
          )}
          <path
            d="M22,42 A47,47 0 0,1 106,42"
            fill="none"
            stroke={color}
            strokeWidth={2.6 * swScale}
            strokeDasharray="4 5"
            strokeLinecap="round"
            opacity="0.72"
          />
          {dots.map(([cx, cy], idx) => (
            <circle
              key={idx}
              cx={cx}
              cy={cy}
              r={isCompact ? 7.2 : 6.2}
              fill={color}
              stroke={bgRing}
              strokeWidth={isCompact ? 2 : 2.2}
              className={animated ? `void-orb-pin void-orb-pin-${idx + 1}` : undefined}
            />
          ))}
        </g>
      );
    }

    case 'void-drop':
      return (
        <g>
          <path
            d="M64,15 A49,49 0 0,1 113,64"
            fill="none"
            stroke={color}
            strokeWidth={4 * swScale}
            strokeLinecap="round"
            className={animated ? 'void-orb-drop-1' : undefined}
          />
          <path
            d="M70,7 A58,58 0 0,1 121,58"
            fill="none"
            stroke={isMono ? color : flashFill}
            strokeWidth={3.6 * swScale}
            strokeLinecap="round"
            opacity="0.72"
            className={animated ? 'void-orb-drop-2' : undefined}
          />
        </g>
      );

    case 'void-cli':
      return (
        <g>
          <path
            d="M22,44 L10,64 L22,84"
            fill="none"
            stroke={color}
            strokeWidth={5 * swScale}
            strokeLinecap="round"
            strokeLinejoin="round"
            className={animated ? 'void-orb-cli-l' : undefined}
          />
          <path
            d="M106,44 L118,64 L106,84"
            fill="none"
            stroke={color}
            strokeWidth={5 * swScale}
            strokeLinecap="round"
            strokeLinejoin="round"
            className={animated ? 'void-orb-cli-r' : undefined}
          />
        </g>
      );

    case 'void-origin-bridge':
      return (
        <g transform="rotate(-24 64 64)">
          <ellipse
            cx="64"
            cy="64"
            rx="56"
            ry="20"
            fill="none"
            stroke={color}
            strokeWidth={3.6 * swScale}
            className={animated ? 'void-orb-origin-ellipse' : undefined}
          />
          <g className={animated ? 'void-orb-origin-beacon' : undefined}>
            <circle
              cx="111"
              cy="49.5"
              r={isCompact ? 7 : 6}
              fill={isMono ? color : flashFill}
              stroke={bgRing}
              strokeWidth={isCompact ? 2 : 2.2}
            />
          </g>
        </g>
      );

    case 'void-broker':
      return (
        <g>
          <circle
            cx="64"
            cy="64"
            r="50"
            fill="none"
            stroke={color}
            strokeWidth={2.8 * swScale}
            strokeDasharray="6 8"
            strokeLinecap="round"
            opacity="0.82"
            className={animated ? 'void-orb-broker-track' : undefined}
          />
          <g className={animated ? 'void-orb-broker-sats' : undefined}>
            <circle
              cx="14"
              cy="64"
              r={isCompact ? 7.8 : 7}
              fill={bgRing}
              stroke={color}
              strokeWidth={3.8 * swScale}
            />
            <circle
              cx="114"
              cy="64"
              r={isCompact ? 7.8 : 7}
              fill={isMono ? color : flashFill}
              stroke={bgRing}
              strokeWidth="2"
            />
          </g>
        </g>
      );

    case 'void-relay':
      return (
        <g>
          <path
            d="M28,28 A50,50 0 0,0 28,100"
            fill="none"
            stroke={color}
            strokeWidth={3.8 * swScale}
            strokeLinecap="round"
            className={animated ? 'void-orb-relay-w1' : undefined}
          />
          <path
            d="M100,28 A50,50 0 0,1 100,100"
            fill="none"
            stroke={color}
            strokeWidth={3.8 * swScale}
            strokeLinecap="round"
            className={animated ? 'void-orb-relay-e1' : undefined}
          />
          <path
            d="M20,22 A60,60 0 0,0 20,106"
            fill="none"
            stroke={isMono ? color : flashFill}
            strokeWidth={3.2 * swScale}
            strokeLinecap="round"
            opacity="0.68"
            className={animated ? 'void-orb-relay-w2' : undefined}
          />
          <path
            d="M108,22 A60,60 0 0,1 108,106"
            fill="none"
            stroke={isMono ? color : flashFill}
            strokeWidth={3.2 * swScale}
            strokeLinecap="round"
            opacity="0.68"
            className={animated ? 'void-orb-relay-e2' : undefined}
          />
        </g>
      );

    default:
      return null;
  }
}

/**
 * Canonical Void Ecosystem Mark Renderer (Silver Core Mist + Orbital Geometry).
 *
 * - Flagship `void` and `void-android` always render the pure untouched [◉] mark (r=44).
 * - Companion and Core products render the untouched Silver Core Mist core (r=34)
 *   framed by distinct orbital geometry with signature color wipes and animations.
 */
export default function VoidProductMark({
  product,
  size = 32,
  animated = true,
  speed = 'crisp',
  isDarkMode = true,
  mono = false,
  label,
  className,
  style,
}: VoidProductMarkProps) {
  const uid = useId().replace(/:/g, '');
  const spec = VOID_PRODUCTS[product] ?? VOID_PRODUCTS.void;
  const preset = VOID_SPEED_PRESETS[speed];
  const isCompact = size <= VOID_BRAND_RULES.compactBreakpointPx;
  const isFlagship = spec.usesFlagshipMark;

  const palette = isDarkMode ? spec.dark : spec.light;
  const ringR = isFlagship
    ? VOID_BRAND_RULES.flagshipRingRadius
    : VOID_BRAND_RULES.orbitalCoreRingRadius;
  const abyssR = isFlagship ? 42.5 : 32.8;
  const silverR = isFlagship ? 32 : 25;
  const ringSw = isFlagship ? (isCompact ? 9 : 7) : isCompact ? 7.6 : 5.8;
  const bloomSw = isFlagship ? 10 : 8.5;
  const bgRing = mono ? 'transparent' : isDarkMode ? '#08070D' : '#FAF9FD';

  const abyssId = `vpm-abyss-${uid}`;
  const silverId = `vpm-silver-${uid}`;
  const ringId = `vpm-ring-${uid}`;
  const causticId = `vpm-caustic-${uid}`;
  const glowId = `vpm-glow-${uid}`;

  const rootStyle: React.CSSProperties = {
    ['--void-dur-mult' as string]: String(preset.durMult),
    overflow: 'visible',
    ...style,
  };

  const a11yProps = label
    ? ({ role: 'img', 'aria-label': label } as const)
    : ({ 'aria-hidden': true } as const);

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={VOID_BRAND_RULES.markViewBox}
      width={size}
      height={size}
      className={['void-product-mark', `void-product-${spec.id}`, className ?? ''].filter(Boolean).join(' ')}
      style={rootStyle}
      data-testid="void-product-mark"
      data-product={spec.id}
      data-animation={spec.animationId}
      data-animated={String(animated)}
      data-compact={String(isCompact)}
      data-mono={String(mono)}
      {...a11yProps}
    >
      {mono ? (
        <>
          <circle
            cx="64"
            cy="64"
            r={ringR}
            fill="none"
            stroke="currentColor"
            strokeWidth={isFlagship ? 9 : 7}
          />
          <circle
            cx="64"
            cy="64"
            r={isFlagship ? 24 : 19}
            fill="currentColor"
            opacity="0.22"
            className={animated ? 'void-orb-mist' : undefined}
          />
          <circle cx="64" cy="64" r={isFlagship ? 10 : 8} fill="currentColor" />
          {!isFlagship &&
            renderOrbitalGeometry(
              spec.id,
              'currentColor',
              'currentColor',
              isDarkMode ? '#18181B' : '#F4F4F5',
              animated,
              isCompact,
              true
            )}
        </>
      ) : (
        <>
          <defs>
            <radialGradient id={abyssId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#020105" />
              <stop offset="48%" stopColor="#020105" />
              <stop offset={isDarkMode ? '78%' : '76%'} stopColor="#0D0920" />
              <stop offset={isDarkMode ? '94%' : '92%'} stopColor="#221647" />
              <stop
                offset="100%"
                stopColor={palette.abyssEnd}
                stopOpacity={isDarkMode ? '0.38' : '1'}
              />
            </radialGradient>
            <radialGradient id={silverId} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#F8FAFC" stopOpacity="0.96" />
              <stop offset="24%" stopColor="#CBD5E1" stopOpacity="0.72" />
              <stop offset="56%" stopColor="#64748B" stopOpacity="0.34" />
              <stop offset="100%" stopColor={isDarkMode ? '#020105' : '#070510'} stopOpacity="0" />
            </radialGradient>
            <linearGradient id={ringId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.ring[0]} />
              <stop offset="34%" stopColor={palette.ring[1]} />
              <stop offset="68%" stopColor={palette.ring[2]} />
              <stop offset="100%" stopColor={palette.ring[3]} />
            </linearGradient>
            <linearGradient id={causticId} x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor={palette.caustic[0]} stopOpacity={isDarkMode ? '0.65' : '0.6'} />
              <stop offset="50%" stopColor={palette.caustic[1]} stopOpacity={isDarkMode ? '0.4' : '0.45'} />
              <stop offset="100%" stopColor={palette.caustic[2]} stopOpacity={isDarkMode ? '0.6' : '0.55'} />
            </linearGradient>
            {!isCompact && (
              <filter id={glowId} x="-35%" y="-35%" width="170%" height="170%">
                <feGaussianBlur stdDeviation={isDarkMode ? '3.4' : '3'} result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            )}
          </defs>
          {!isCompact && (
            <circle
              cx="64"
              cy="64"
              r={ringR}
              fill="none"
              stroke={`url(#${ringId})`}
              strokeWidth={bloomSw}
              strokeOpacity={isDarkMode ? '0.42' : '0.3'}
              filter={`url(#${glowId})`}
              className={animated ? 'void-orb-ring-wipe' : undefined}
            />
          )}
          <circle cx="64" cy="64" r={abyssR} fill={`url(#${abyssId})`} />
          <circle
            cx="64"
            cy="64"
            r={silverR}
            fill={`url(#${silverId})`}
            className={animated ? 'void-orb-mist' : undefined}
          />
          <circle
            cx="64"
            cy="64"
            r={ringR}
            fill="none"
            stroke={`url(#${ringId})`}
            strokeWidth={ringSw}
          />
          <circle
            cx="64"
            cy="64"
            r={abyssR}
            fill="none"
            stroke={`url(#${causticId})`}
            strokeWidth="1.5"
            strokeOpacity={isDarkMode ? '0.52' : '0.45'}
          />
          {!isFlagship &&
            renderOrbitalGeometry(
              spec.id,
              palette.accent,
              palette.flash,
              bgRing,
              animated,
              isCompact,
              false
            )}
        </>
      )}
    </svg>
  );
}
