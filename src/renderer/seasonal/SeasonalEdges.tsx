import React from 'react';
import type { SeasonalThemeSpec } from './seasonalThemes';

export type SeasonalSurface = 'dashboard' | 'quick-access' | 'pwgen' | 'pinentry' | 'splash';

export function surfaceSupportsFrost(surface: SeasonalSurface): boolean {
  return surface === 'dashboard';
}

interface SeasonalEdgesProps {
  theme: SeasonalThemeSpec;
  isDarkMode: boolean;
  surface: SeasonalSurface;
  date: Date;
  allowFrost?: boolean;
}

const CORNER_SIZE: Record<SeasonalSurface, number> = {
  dashboard: 112,
  'quick-access': 76,
  splash: 68,
  pwgen: 48,
  pinentry: 56,
};

/** Perimeter-masked frosted-glass rim condensation (center stays 100% razor-sharp). */
function FrostBokehOverlay({ isDarkMode, isCompact }: { isDarkMode: boolean; isCompact: boolean }) {
  const speckColor = isDarkMode ? 'rgba(245, 251, 255, 0.82)' : 'rgba(92, 156, 208, 0.52)';
  const frostRim = isDarkMode
    ? 'rgba(218, 240, 255, 0.36)'
    : 'rgba(116, 178, 224, 0.32)';
  const glassTint = isDarkMode
    ? 'rgba(205, 234, 255, 0.08)'
    : 'rgba(214, 236, 255, 0.16)';

  // Mask reveals frosted blur strictly on outer corners and thin rim, completely excluding center
  const rimMask =
    'radial-gradient(ellipse 84% 78% at 50% 50%, transparent 62%, rgba(0,0,0,0.45) 84%, rgba(0,0,0,1) 100%)';

  const specks = [
    { top: '6px', left: '10px', size: 2.0, delay: '0.1s' },
    { top: '14px', left: '22px', size: 1.5, delay: '0.8s' },
    { top: '7px', right: '14px', size: 2.0, delay: '0.4s' },
    { top: '18px', right: '26px', size: 1.5, delay: '1.1s' },
    { bottom: '10px', left: '14px', size: 1.8, delay: '0.6s' },
    { bottom: '12px', right: '18px', size: 1.9, delay: '0.3s' },
  ];

  return (
    <div
      data-testid="seasonal-frost-overlay"
      style={{ position: 'absolute', inset: 0, borderRadius: 'inherit', pointerEvents: 'none' }}
    >
      {/* True frosted-glass perimeter blur (masked away from reading center) */}
      <div
        style={{
          position: 'absolute',
          inset: 0,
          borderRadius: 'inherit',
          backgroundColor: glassTint,
          backdropFilter: 'blur(4px) saturate(1.12)',
          WebkitBackdropFilter: 'blur(4px) saturate(1.12)',
          maskImage: rimMask,
          WebkitMaskImage: rimMask,
          opacity: 'calc(0.26 + var(--seasonal-idle, 0) * 0.74)',
          transition: 'opacity 200ms ease-out',
        }}
      />
      {/* Whisper-thin icy inner glass rim */}
      <div
        style={{
          position: 'absolute',
          inset: 0,
          borderRadius: 'inherit',
          boxShadow: `inset 0 0 ${isCompact ? '14px' : '26px'} ${frostRim}`,
          border: `1px solid ${frostRim}`,
          opacity: 'calc(0.22 + var(--seasonal-idle, 0) * 0.56)',
          transition: 'opacity 200ms ease-out',
        }}
      />
      {/* Sparse twinkling corner ice glints */}
      {!isCompact && (
        <div
          style={{
            position: 'absolute',
            inset: 0,
            opacity: 'calc(0.2 + var(--seasonal-idle, 0) * 0.8)',
            transition: 'opacity 200ms ease-out',
          }}
        >
          {specks.map((s, i) => (
            <span
              key={i}
              className="seasonal-twinkle"
              style={{
                position: 'absolute',
                top: s.top,
                left: s.left,
                right: s.right,
                bottom: s.bottom,
                width: `${s.size}px`,
                height: `${s.size}px`,
                borderRadius: '50%',
                backgroundColor: speckColor,
                boxShadow: `0 0 5px 1px ${speckColor}`,
                animationDelay: s.delay,
              }}
            />
          ))}
        </div>
      )}
    </div>
  );
}

/** Graceful curved silk cobweb without jagged hard edges. */
function CobwebCornerSvg({ color, size, style }: { color: string; size: number; style: React.CSSProperties }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 120 120"
      fill="none"
      style={{ position: 'absolute', pointerEvents: 'none', opacity: 0.68, ...style }}
      aria-hidden="true"
    >
      <path
        d="M0 0 Q55 6 112 0 M0 0 Q48 26 96 46 M0 0 Q38 42 74 78 M0 0 Q24 52 44 98 M0 0 Q6 56 0 112"
        stroke={color}
        strokeWidth="0.8"
        strokeLinecap="round"
        opacity="0.6"
      />
      <path
        d="M32 0 Q22 14 26 12 Q16 22 20 20 Q12 24 0 32"
        stroke={color}
        strokeWidth="0.7"
        fill="none"
        opacity="0.55"
      />
      <path
        d="M60 0 Q44 16 52 24 Q36 32 40 40 Q28 42 22 50 Q12 52 0 60"
        stroke={color}
        strokeWidth="0.7"
        fill="none"
        opacity="0.5"
      />
      <path
        d="M88 0 Q68 22 76 34 Q54 44 58 58 Q38 64 32 76 Q14 78 0 88"
        stroke={color}
        strokeWidth="0.65"
        fill="none"
        opacity="0.42"
      />
    </svg>
  );
}

function LeafVineCornerSvg({ color, size, style }: { color: string; size: number; style: React.CSSProperties }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 110 110"
      fill="none"
      style={{ position: 'absolute', pointerEvents: 'none', ...style }}
      aria-hidden="true"
    >
      <path d="M2 6 C28 12, 52 28, 72 64" stroke={color} strokeWidth="1.4" strokeLinecap="round" opacity="0.58" />
      <path d="M20 12 C28 2, 38 2, 40 12 C34 18, 24 18, 20 12 Z" fill={color} opacity="0.42" />
      <path d="M36 22 C48 16, 56 20, 56 30 C46 32, 38 28, 36 22 Z" fill={color} opacity="0.38" />
      <path d="M46 32 C40 44, 42 52, 52 50 C54 42, 52 36, 46 32 Z" fill={color} opacity="0.35" />
      <path d="M58 46 C70 42, 78 46, 76 56 C66 58, 60 54, 58 46 Z" fill={color} opacity="0.32" />
    </svg>
  );
}

function AutumnLeafCornerSvg({
  primary,
  secondary,
  size,
  style,
}: {
  primary: string;
  secondary: string;
  size: number;
  style: React.CSSProperties;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      fill="none"
      style={{ position: 'absolute', pointerEvents: 'none', ...style }}
      aria-hidden="true"
    >
      <path
        d="M12 10 L26 14 L22 24 L38 26 L30 38 L20 34 L18 46 L10 34 L4 36 L8 22 L2 16 Z"
        fill={primary}
        opacity="0.45"
      />
      <path
        d="M44 6 L56 12 L52 20 L62 22 L52 28 L44 22 L40 28 L38 18 L32 14 Z"
        fill={secondary}
        opacity="0.34"
      />
    </svg>
  );
}

function SoftCornerAccentSvg({ color, size, style }: { color: string; size: number; style: React.CSSProperties }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 80 80"
      fill="none"
      style={{ position: 'absolute', pointerEvents: 'none', ...style }}
      aria-hidden="true"
    >
      <path d="M4 36 C4 14, 14 4, 36 4" stroke={color} strokeWidth="1.2" strokeLinecap="round" opacity="0.48" />
      <circle cx="42" cy="4" r="1.4" fill={color} opacity="0.45" />
      <circle cx="4" cy="42" r="1.4" fill={color} opacity="0.45" />
    </svg>
  );
}

function WheatCornerSvg({ color, size, style }: { color: string; size: number; style: React.CSSProperties }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 100 100"
      fill="none"
      style={{ position: 'absolute', pointerEvents: 'none', ...style }}
      aria-hidden="true"
    >
      <path d="M6 6 C22 16, 36 32, 54 58" stroke={color} strokeWidth="1.2" opacity="0.52" />
      <ellipse cx="22" cy="14" rx="5" ry="2.2" transform="rotate(-25 22 14)" fill={color} opacity="0.42" />
      <ellipse cx="16" cy="22" rx="5" ry="2.2" transform="rotate(62 16 22)" fill={color} opacity="0.38" />
      <ellipse cx="32" cy="24" rx="5" ry="2.2" transform="rotate(-20 32 24)" fill={color} opacity="0.38" />
      <ellipse cx="26" cy="33" rx="5" ry="2.2" transform="rotate(68 26 33)" fill={color} opacity="0.35" />
    </svg>
  );
}

/** Minimalist champagne-gold party hat & curled streamer motif for New Year's. */
function NewYearsPartyMotif({
  gold,
  silver,
  rose,
  size,
}: {
  gold: string;
  silver: string;
  rose: string;
  size: number;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 96 96"
      fill="none"
      style={{ position: 'absolute', top: 2, left: 4, pointerEvents: 'none', opacity: 0.72 }}
      aria-hidden="true"
    >
      {/* Curled serpentine streamers */}
      <path
        d="M12 42 C24 38, 28 52, 18 58 C10 62, 14 74, 24 72"
        stroke={rose}
        strokeWidth="1.5"
        strokeLinecap="round"
        opacity="0.7"
      />
      <path
        d="M36 10 C44 18, 56 14, 58 24 C60 32, 70 32, 74 24"
        stroke={silver}
        strokeWidth="1.3"
        strokeLinecap="round"
        opacity="0.65"
      />
      {/* Tilted party hat */}
      <g transform="rotate(-18 28 28)">
        <polygon points="28,6 15,38 41,38" fill={gold} opacity="0.30" stroke={gold} strokeWidth="1.4" strokeLinejoin="round" />
        <line x1="22" y1="22" x2="34" y2="22" stroke={silver} strokeWidth="1.1" opacity="0.65" />
        <line x1="18" y1="30" x2="38" y2="30" stroke={rose} strokeWidth="1.1" opacity="0.65" />
        <circle cx="28" cy="5" r="2.8" fill={silver} opacity="0.9" />
      </g>
      {/* Tiny sparkle stars */}
      <path d="M58 10 l1.3 3.5 l3.5 1.3 l-3.5 1.3 l-1.3 3.5 l-1.3 -3.5 l-3.5 -1.3 l3.5 -1.3 z" fill={gold} opacity="0.85" />
      <path d="M44 42 l1.0 2.5 l2.5 1.0 l-2.5 1.0 l-1.0 2.5 l-1.0 -2.5 l-2.5 -1.0 l2.5 -1.0 z" fill={silver} opacity="0.75" />
    </svg>
  );
}

export default function SeasonalEdges({
  theme,
  isDarkMode,
  surface,
  date,
  allowFrost,
}: SeasonalEdgesProps) {
  const palette = isDarkMode ? theme.edgeDark : theme.edgeLight;
  const cornerSize = CORNER_SIZE[surface];
  const variant = theme.edgeVariant;
  const isCompact = surface === 'pwgen' || surface === 'pinentry';
  const frostEnabled = allowFrost ?? surfaceSupportsFrost(surface);

  const isFrost =
    variant === 'frost-christmas' || variant === 'frost-aurora' || variant === 'frost-light';

  const celebrationYear = date.getMonth() === 11 ? date.getFullYear() + 1 : date.getFullYear();

  // Fairy lights tucked along a gentle catenary wire for Christmas
  const fairyLightCount =
    surface === 'dashboard' ? 14 : surface === 'quick-access' ? 8 : surface === 'splash' ? 6 : 5;
  const fairyColors = isDarkMode
    ? ['#FDE68A', '#F9A8D4', '#93C5FD', '#86EFAC', '#FDBA74']
    : ['#D97706', '#DB2777', '#2563EB', '#16A34A', '#EA580C'];

  return (
    <div
      data-testid="seasonal-edges"
      style={{
        position: 'absolute',
        inset: 0,
        pointerEvents: 'none',
        overflow: 'hidden',
        borderRadius: 'inherit',
      }}
    >
      {/* Base 4-corner radial vignette — gently deepens with --seasonal-idle */}
      <div
        style={{
          position: 'absolute',
          inset: 0,
          background: [
            `radial-gradient(ellipse 46% 42% at 0% 0%, ${palette.corner} 0%, transparent 72%)`,
            `radial-gradient(ellipse 46% 42% at 100% 0%, ${palette.cornerSecondary} 0%, transparent 72%)`,
            `radial-gradient(ellipse 46% 42% at 0% 100%, ${palette.cornerSecondary} 0%, transparent 72%)`,
            `radial-gradient(ellipse 46% 42% at 100% 100%, ${palette.corner} 0%, transparent 72%)`,
          ].join(', '),
          boxShadow: `inset 0 0 ${isCompact ? '16px' : '26px'} ${palette.borderGlow}`,
          borderRadius: 'inherit',
          opacity: frostEnabled ? 'calc(0.32 + var(--seasonal-idle, 0) * 0.42)' : 0.32,
          transition: 'opacity 200ms ease-out',
        }}
      />

      {/* Organic frosted-glass edges (Christmas, Winter Solstice, Groundhog) */}
      {isFrost && frostEnabled && <FrostBokehOverlay isDarkMode={isDarkMode} isCompact={isCompact} />}

      {/* Christmas warm bokeh fairy lights on a delicate catenary wire */}
      {variant === 'frost-christmas' && (
        <div
          style={{
            position: 'absolute',
            top: 0,
            left: '4%',
            right: '4%',
            height: isCompact ? '14px' : '20px',
            pointerEvents: 'none',
          }}
        >
          <svg
            width="100%"
            height="100%"
            viewBox="0 0 1000 24"
            preserveAspectRatio="none"
            style={{ position: 'absolute', inset: 0 }}
            aria-hidden="true"
          >
            <path
              d="M0 2 Q250 16 500 4 Q750 16 1000 2"
              fill="none"
              stroke={isDarkMode ? 'rgba(226,232,240,0.22)' : 'rgba(71,85,105,0.20)'}
              strokeWidth="1.2"
            />
          </svg>
          <div
            style={{
              position: 'absolute',
              inset: 0,
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              paddingInline: '2%',
            }}
          >
            {Array.from({ length: fairyLightCount }).map((_, i) => {
              const t = fairyLightCount > 1 ? i / (fairyLightCount - 1) : 0.5;
              const sag = Math.sin(t * Math.PI * 2);
              const drop = isCompact ? 3 + Math.abs(sag) * 4 : 4 + Math.abs(sag) * 6;
              const c = fairyColors[i % fairyColors.length];
              return (
                <span
                  key={i}
                  className="seasonal-twinkle"
                  style={{
                    marginTop: `${drop}px`,
                    width: isCompact ? '3.5px' : '4.5px',
                    height: isCompact ? '3.5px' : '4.5px',
                    borderRadius: '50%',
                    backgroundColor: c,
                    boxShadow: `0 0 ${isCompact ? '6px 1px' : '9px 2px'} ${c}`,
                    opacity: isDarkMode ? 0.68 : 0.5,
                    animationDelay: `${(i * 0.37).toFixed(2)}s`,
                  }}
                />
              );
            })}
          </div>
        </div>
      )}

      {/* Winter Solstice arctic aurora shimmer along top border */}
      {variant === 'frost-aurora' && (
        <div
          className="seasonal-aurora"
          style={{
            position: 'absolute',
            top: 0,
            left: 0,
            right: 0,
            height: isCompact ? '22px' : '40px',
            background: isDarkMode
              ? 'linear-gradient(90deg, transparent 0%, rgba(45, 212, 191, 0.24) 25%, rgba(56, 189, 248, 0.26) 52%, rgba(167, 139, 250, 0.20) 78%, transparent 100%)'
              : 'linear-gradient(90deg, transparent 0%, rgba(13, 148, 136, 0.15) 25%, rgba(2, 132, 199, 0.18) 52%, rgba(124, 58, 237, 0.14) 78%, transparent 100%)',
            filter: 'blur(10px)',
          }}
        />
      )}

      {/* New Year's scalloped garland, party hat motif, & metallic year badge */}
      {variant === 'champagne' && (
        <>
          {/* Scalloped festive garland shimmer */}
          <svg
            width="100%"
            height={isCompact ? 14 : 22}
            viewBox="0 0 1000 24"
            preserveAspectRatio="none"
            style={{ position: 'absolute', top: 0, left: 0, opacity: isDarkMode ? 0.52 : 0.42 }}
            aria-hidden="true"
          >
            <path
              d="M0 2 Q125 18 250 2 Q375 18 500 2 Q625 18 750 2 Q875 18 1000 2"
              fill="none"
              stroke={palette.accent}
              strokeWidth="1.6"
              strokeDasharray="6 4"
            />
          </svg>
          {!isCompact && (
            <NewYearsPartyMotif
              gold={isDarkMode ? '#FDE68A' : '#C59326'}
              silver={isDarkMode ? '#E2E8F0' : '#64748B'}
              rose={isDarkMode ? '#FBCFE8' : '#BE185D'}
              size={surface === 'dashboard' ? 86 : 64}
            />
          )}
          <div
            data-testid="new-years-badge"
            style={{
              position: 'absolute',
              ...(surface === 'dashboard'
                ? { bottom: '12px', right: '18px' }
                : { top: isCompact ? '6px' : '10px', right: isCompact ? '10px' : '14px' }),
              fontFamily: 'var(--font-heading)',
              fontSize: isCompact ? '9.5px' : surface === 'dashboard' ? '12.5px' : '11px',
              fontWeight: 700,
              letterSpacing: '0.16em',
              color: palette.accent,
              padding: isCompact ? '1px 6px' : '2px 9px',
              borderRadius: '999px',
              border: `1px solid ${palette.accent}`,
              backgroundColor: isDarkMode ? 'rgba(20, 18, 24, 0.35)' : 'rgba(255, 255, 255, 0.45)',
              backdropFilter: 'blur(4px)',
              opacity: isDarkMode ? 0.78 : 0.72,
              boxShadow: `0 0 12px ${palette.borderGlow}`,
            }}
          >
            ✦ {celebrationYear} ✦
          </div>
        </>
      )}

      {/* Halloween curved cobwebs + idle-reactive spectral mist + idle-reactive spider */}
      {variant === 'halloween' && (
        <>
          <CobwebCornerSvg color={palette.accent} size={cornerSize} style={{ top: 0, left: 0 }} />
          <CobwebCornerSvg
            color={palette.accent}
            size={cornerSize}
            style={{ top: 0, right: 0, transform: 'scaleX(-1)' }}
          />
          <div
            style={{
              position: 'absolute',
              left: 0,
              right: 0,
              bottom: 0,
              height: isCompact ? '26px' : '48px',
              background: isDarkMode
                ? 'linear-gradient(to top, rgba(126, 34, 206, 0.20) 0%, rgba(249, 115, 22, 0.09) 55%, transparent 100%)'
                : 'linear-gradient(to top, rgba(107, 33, 168, 0.11) 0%, rgba(234, 88, 12, 0.07) 55%, transparent 100%)',
              opacity: 'calc(0.45 + var(--seasonal-idle, 0) * 0.55)',
              transition: 'opacity 200ms ease-out',
            }}
          />
          {!isCompact && (
            <div
              className="seasonal-spider-rappel"
              style={{
                position: 'absolute',
                top: 0,
                right: surface === 'dashboard' ? '56px' : '32px',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                opacity: isDarkMode ? 0.62 : 0.52,
              }}
            >
              <div
                style={{
                  width: '1px',
                  height: '44px',
                  backgroundColor: palette.accent,
                }}
              />
              <svg width="12" height="10" viewBox="0 0 12 10" fill={isDarkMode ? '#E2E8F0' : '#334155'}>
                <circle cx="6" cy="5" r="2.2" />
                <path
                  d="M4 4 L1 2 M4 5 L0.5 5 M4 6 L1.5 8.5 M8 4 L11 2 M8 5 L11.5 5 M8 6 L10.5 8.5"
                  stroke={isDarkMode ? '#E2E8F0' : '#334155'}
                  strokeWidth="0.9"
                  strokeLinecap="round"
                />
              </svg>
            </div>
          )}
        </>
      )}

      {/* Start of Fall corner leaves */}
      {variant === 'autumn' && (
        <>
          <AutumnLeafCornerSvg
            primary={isDarkMode ? '#F97316' : '#C2410C'}
            secondary={isDarkMode ? '#F59E0B' : '#B45309'}
            size={Math.round(cornerSize * 0.85)}
            style={{ top: 2, left: 2 }}
          />
          <AutumnLeafCornerSvg
            primary={isDarkMode ? '#EF4444' : '#B91C1C'}
            secondary={isDarkMode ? '#FB923C' : '#D97706'}
            size={Math.round(cornerSize * 0.78)}
            style={{ bottom: 2, right: 2, transform: 'scale(-1, -1)' }}
          />
        </>
      )}

      {/* Thanksgiving wheat corners */}
      {variant === 'hearth' && (
        <>
          <WheatCornerSvg color={palette.accent} size={Math.round(cornerSize * 0.8)} style={{ top: 0, left: 0 }} />
          <WheatCornerSvg
            color={palette.accent}
            size={Math.round(cornerSize * 0.8)}
            style={{ top: 0, right: 0, transform: 'scaleX(-1)' }}
          />
        </>
      )}

      {/* Earth Day botanical leaf vines */}
      {variant === 'botanical' && (
        <>
          <LeafVineCornerSvg color={palette.accent} size={Math.round(cornerSize * 0.9)} style={{ top: 0, left: 0 }} />
          <LeafVineCornerSvg
            color={palette.accent}
            size={Math.round(cornerSize * 0.9)}
            style={{ bottom: 0, right: 0, transform: 'scale(-1, -1)' }}
          />
        </>
      )}

      {/* Start of Summer diagonal sunbeam & flare ring */}
      {variant === 'sunbeam' && (
        <>
          <div
            style={{
              position: 'absolute',
              top: '-25%',
              left: '-15%',
              width: '70%',
              height: '80%',
              background: isDarkMode
                ? 'radial-gradient(ellipse at 20% 20%, rgba(251, 191, 36, 0.14) 0%, transparent 65%)'
                : 'radial-gradient(ellipse at 20% 20%, rgba(245, 158, 11, 0.16) 0%, transparent 65%)',
              transform: 'rotate(-12deg)',
              opacity: 'calc(0.6 + var(--seasonal-idle, 0) * 0.4)',
            }}
          />
          <div
            style={{
              position: 'absolute',
              top: isCompact ? '10px' : '24px',
              left: isCompact ? '14px' : '38px',
              width: isCompact ? '20px' : '44px',
              height: isCompact ? '20px' : '44px',
              borderRadius: '50%',
              border: `1px solid ${palette.accent}`,
              opacity: 0.24,
            }}
          />
        </>
      )}

      {/* Start of Spring subtle morning dewdrops */}
      {variant === 'spring-blossom' && !isCompact && (
        <>
          <span
            style={{
              position: 'absolute',
              top: '12px',
              left: '16px',
              width: '5px',
              height: '5px',
              borderRadius: '50%',
              background: palette.accent,
              opacity: 0.5,
              boxShadow: `0 0 6px ${palette.accent}`,
            }}
          />
          <span
            style={{
              position: 'absolute',
              top: '18px',
              right: '24px',
              width: '4px',
              height: '4px',
              borderRadius: '50%',
              background: palette.accent,
              opacity: 0.4,
            }}
          />
        </>
      )}

      {/* St. Patrick's Day subtle prism glint */}
      {variant === 'emerald' && (
        <div
          style={{
            position: 'absolute',
            top: 0,
            right: 0,
            width: isCompact ? '48px' : '90px',
            height: isCompact ? '48px' : '90px',
            background:
              'conic-gradient(from 210deg at 100% 0%, rgba(239,68,68,0.08), rgba(250,204,21,0.10), rgba(34,197,94,0.12), rgba(56,189,248,0.08), transparent 45%)',
          }}
        />
      )}

      {/* April Fools' holographic border shimmer */}
      {variant === 'prism' && (
        <div
          className="seasonal-aurora"
          style={{
            position: 'absolute',
            inset: 0,
            borderRadius: 'inherit',
            border: '1px solid transparent',
            background:
              'linear-gradient(120deg, rgba(167,139,250,0.35), rgba(56,189,248,0.35), rgba(244,114,182,0.35), rgba(52,211,153,0.35)) border-box',
            WebkitMask: 'linear-gradient(#fff 0 0) padding-box, linear-gradient(#fff 0 0)',
            WebkitMaskComposite: 'xor',
            maskComposite: 'exclude',
            opacity: isDarkMode ? 0.55 : 0.45,
          }}
        />
      )}

      {/* Groundhog Day subtle soft corner shadow */}
      {variant === 'frost-light' && !isCompact && (
        <div
          style={{
            position: 'absolute',
            bottom: '-8px',
            right: '14px',
            width: '48px',
            height: '20px',
            borderRadius: '50%',
            background: isDarkMode ? 'rgba(148, 163, 184, 0.16)' : 'rgba(71, 85, 105, 0.14)',
            filter: 'blur(3px)',
          }}
        />
      )}

      {/* Presidents' / Veterans / Indigenous soft curved corner filigree */}
      {(variant === 'filigree' || variant === 'veterans' || variant === 'terracotta') && (
        <>
          <SoftCornerAccentSvg color={palette.accent} size={Math.round(cornerSize * 0.72)} style={{ top: 0, left: 0 }} />
          <SoftCornerAccentSvg
            color={palette.accent}
            size={Math.round(cornerSize * 0.72)}
            style={{ top: 0, right: 0, transform: 'scaleX(-1)' }}
          />
          <SoftCornerAccentSvg
            color={palette.accent}
            size={Math.round(cornerSize * 0.72)}
            style={{ bottom: 0, left: 0, transform: 'scaleY(-1)' }}
          />
          <SoftCornerAccentSvg
            color={palette.accent}
            size={Math.round(cornerSize * 0.72)}
            style={{ bottom: 0, right: 0, transform: 'scale(-1, -1)' }}
          />
        </>
      )}

      {/* Independence Day upper sparkler hairline */}
      {variant === 'independence' && (
        <div
          style={{
            position: 'absolute',
            top: 0,
            left: 0,
            right: 0,
            height: '2px',
            background: isDarkMode
              ? 'linear-gradient(90deg, rgba(244,63,94,0.48) 0%, rgba(255,255,255,0.48) 50%, rgba(96,165,250,0.48) 100%)'
              : 'linear-gradient(90deg, rgba(190,18,60,0.36) 0%, rgba(217,119,6,0.32) 50%, rgba(29,78,216,0.36) 100%)',
          }}
        />
      )}

      {/* Memorial Day & Juneteenth subtle corner star */}
      {(variant === 'poppy' || variant === 'juneteenth') && (
        <svg
          width={isCompact ? 12 : 16}
          height={isCompact ? 12 : 16}
          viewBox="0 0 24 24"
          fill={palette.accent}
          className="seasonal-twinkle"
          style={{
            position: 'absolute',
            top: isCompact ? '8px' : '12px',
            right: isCompact ? '10px' : '16px',
            opacity: 0.65,
          }}
          aria-hidden="true"
        >
          <path d="M12 2l2.9 6.26L22 9.27l-5 4.87L18.18 22 12 18.56 5.82 22 7 14.14l-5-4.87 7.1-1.01L12 2z" />
        </svg>
      )}
    </div>
  );
}
