import React, { useEffect, useRef } from 'react';
import type { SeasonalThemeSpec } from './seasonalThemes';
import { type SeasonalSurface, surfaceSupportsFrost } from './SeasonalEdges';
import type { SeasonalActivityState } from './useSeasonalActivity';
import { FrostDensity, SnowHeightfield, renderFrostFrame } from './frostRenderer';

interface SeasonalCanvasProps {
  theme: SeasonalThemeSpec;
  isDarkMode: boolean;
  surface: SeasonalSurface;
  activityRef: React.MutableRefObject<SeasonalActivityState>;
  advanceIdle: (dtSeconds: number) => void;
  isForcedIdle: boolean;
  allowFrost?: boolean;
}

const SURFACE_SCALE: Record<SeasonalSurface, number> = {
  dashboard: 1.0,
  'quick-access': 0.44,
  splash: 0.36,
  pwgen: 0.26,
  pinentry: 0.26,
};

interface Particle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  size: number;
  depth: number;
  opacity: number;
  color: string;
  angle: number;
  spin: number;
  swayPhase: number;
  swayAmp: number;
  pulsePhase: number;
  isRare: boolean;
  shapeVariant: number;
  windVx: number;
  windVy: number;
  glowBoost: number;
}

interface BurstParticle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  size: number;
  color: string;
  angle: number;
  spin: number;
  age: number;
  maxAge: number;
  gravity: number;
  kind: 'dot' | 'ribbon' | 'streamer' | 'star' | 'heart' | 'leaf' | 'petal' | 'clover' | 'bubble' | 'snow' | 'bat';
}

interface FireworkBurst {
  x: number;
  y: number;
  age: number;
  maxAge: number;
  color: string;
  sparks: Array<{ angle: number; speed: number; size: number }>;
}

const MAX_BURST_PARTICLES = 72;

function rand(min: number, max: number): number {
  return min + Math.random() * (max - min);
}

function pick<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

/**
 * Returns 1.0 along the outer perimeter/corners/top/bottom margins and gently
 * attenuates down to ~0.28 in the central reading zone so particles stay subtle
 * and never obstruct secrets, editors, or dialogs.
 */
function centerClarityFactor(x: number, y: number, width: number, height: number): number {
  if (width <= 0 || height <= 0) return 1;
  const nx = Math.abs((x / width) * 2 - 1);
  const ny = Math.abs((y / height) * 2 - 1);
  const edgeDist = Math.max(nx, ny);
  if (edgeDist >= 0.72) return 1;
  const t = Math.max(0, edgeDist / 0.72);
  const smooth = t * t * (3 - 2 * t);
  return 0.28 + smooth * 0.72;
}

/** Biases ~65% of spawns toward the left/right margins so the center stays calm. */
function pickSpawnX(width: number): number {
  if (Math.random() < 0.65) {
    return Math.random() < 0.5
      ? Math.random() * width * 0.26
      : width * 0.74 + Math.random() * width * 0.26;
  }
  return Math.random() * width;
}

function drawSnowflake(ctx: CanvasRenderingContext2D, r: number, color: string, isDarkMode: boolean) {
  ctx.strokeStyle = isDarkMode ? color : 'rgba(92, 148, 200, 0.72)';
  ctx.lineWidth = Math.max(0.7, r * 0.2);
  ctx.lineCap = 'round';
  for (let i = 0; i < 6; i++) {
    const a = (i * Math.PI) / 3;
    ctx.beginPath();
    ctx.moveTo(0, 0);
    ctx.lineTo(Math.cos(a) * r, Math.sin(a) * r);
    ctx.stroke();
    const bx = Math.cos(a) * r * 0.6;
    const by = Math.sin(a) * r * 0.6;
    const bl = r * 0.32;
    ctx.beginPath();
    ctx.moveTo(bx, by);
    ctx.lineTo(bx + Math.cos(a + 0.65) * bl, by + Math.sin(a + 0.65) * bl);
    ctx.moveTo(bx, by);
    ctx.lineTo(bx + Math.cos(a - 0.65) * bl, by + Math.sin(a - 0.65) * bl);
    ctx.stroke();
  }
}

/** Draws a crisp, powdery snowflake with bright core and soft feathered rim. */
function drawCrispSnowDot(
  ctx: CanvasRenderingContext2D,
  r: number,
  depth: number,
  isDarkMode: boolean
) {
  if (!isDarkMode) {
    // Crisp bright-white snow with whisper-thin cool glacial rim so it reads as snow on light UI
    ctx.fillStyle = '#FFFFFF';
    ctx.strokeStyle = `rgba(118, 168, 214, ${(0.36 * depth + 0.14).toFixed(2)})`;
    ctx.lineWidth = 0.65;
    ctx.beginPath();
    ctx.arc(0, 0, Math.max(1.0, r), 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    return;
  }

  const grad = ctx.createRadialGradient(0, 0, 0, 0, 0, r * 1.45);
  grad.addColorStop(0, 'rgba(255, 255, 255, 1)');
  grad.addColorStop(0.55, 'rgba(242, 249, 255, 0.85)');
  grad.addColorStop(1, 'rgba(218, 238, 255, 0)');
  ctx.fillStyle = grad;
  ctx.beginPath();
  ctx.arc(0, 0, r * 1.45, 0, Math.PI * 2);
  ctx.fill();
}

function drawLeaf(ctx: CanvasRenderingContext2D, r: number, color: string, oak: boolean) {
  ctx.fillStyle = color;
  ctx.beginPath();
  if (oak) {
    ctx.moveTo(0, -r);
    ctx.quadraticCurveTo(r * 0.9, -r * 0.35, r * 0.38, r * 0.15);
    ctx.quadraticCurveTo(r * 0.65, r * 0.6, 0, r);
    ctx.quadraticCurveTo(-r * 0.65, r * 0.6, -r * 0.38, r * 0.15);
    ctx.quadraticCurveTo(-r * 0.9, -r * 0.35, 0, -r);
  } else {
    ctx.moveTo(0, -r);
    ctx.lineTo(r * 0.28, -r * 0.35);
    ctx.lineTo(r * 0.95, -r * 0.28);
    ctx.lineTo(r * 0.48, r * 0.18);
    ctx.lineTo(r * 0.68, r * 0.68);
    ctx.lineTo(0, r * 0.42);
    ctx.lineTo(-r * 0.68, r * 0.68);
    ctx.lineTo(-r * 0.48, r * 0.18);
    ctx.lineTo(-r * 0.95, -r * 0.28);
    ctx.lineTo(-r * 0.28, -r * 0.35);
  }
  ctx.closePath();
  ctx.fill();
}

function drawPetal(ctx: CanvasRenderingContext2D, r: number, color: string) {
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.ellipse(0, 0, r * 0.85, r * 0.45, 0, 0, Math.PI * 2);
  ctx.fill();
}

function drawHeart(ctx: CanvasRenderingContext2D, r: number, color: string, outline: boolean) {
  ctx.beginPath();
  ctx.moveTo(0, r * 0.35);
  ctx.bezierCurveTo(r * 0.9, -r * 0.45, r * 1.15, r * 0.55, 0, r * 1.15);
  ctx.bezierCurveTo(-r * 1.15, r * 0.55, -r * 0.9, -r * 0.45, 0, r * 0.35);
  if (outline) {
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.25;
    ctx.stroke();
  } else {
    ctx.fillStyle = color;
    ctx.fill();
  }
}

function drawClover(ctx: CanvasRenderingContext2D, r: number, color: string, fourLeaf: boolean) {
  const count = fourLeaf ? 4 : 3;
  ctx.fillStyle = color;
  for (let i = 0; i < count; i++) {
    const a = (i * Math.PI * 2) / count - Math.PI / 2;
    ctx.beginPath();
    ctx.arc(Math.cos(a) * r * 0.42, Math.sin(a) * r * 0.42, r * 0.42, 0, Math.PI * 2);
    ctx.fill();
  }
  ctx.strokeStyle = color;
  ctx.lineWidth = Math.max(0.8, r * 0.16);
  ctx.beginPath();
  ctx.moveTo(0, r * 0.2);
  ctx.quadraticCurveTo(r * 0.15, r * 0.8, -r * 0.1, r * 1.05);
  ctx.stroke();
}

function drawStar(ctx: CanvasRenderingContext2D, r: number, color: string) {
  ctx.fillStyle = color;
  ctx.beginPath();
  for (let i = 0; i < 8; i++) {
    const rad = i % 2 === 0 ? r : r * 0.34;
    const a = (i * Math.PI) / 4;
    const px = Math.cos(a) * rad;
    const py = Math.sin(a) * rad;
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.closePath();
  ctx.fill();
}

function drawBat(ctx: CanvasRenderingContext2D, r: number, color: string, wingPhase: number) {
  const flap = Math.sin(wingPhase) * r * 0.38;
  ctx.fillStyle = color;
  ctx.beginPath();
  ctx.moveTo(0, -r * 0.15);
  ctx.quadraticCurveTo(r * 0.65, -r * 0.85 + flap, r * 1.5, -r * 0.1 + flap);
  ctx.quadraticCurveTo(r * 0.75, r * 0.3, r * 0.3, r * 0.22);
  ctx.lineTo(0, r * 0.42);
  ctx.lineTo(-r * 0.3, r * 0.22);
  ctx.quadraticCurveTo(-r * 0.75, r * 0.3, -r * 1.5, -r * 0.1 + flap);
  ctx.quadraticCurveTo(-r * 0.65, -r * 0.85 + flap, 0, -r * 0.15);
  ctx.closePath();
  ctx.fill();
}

function drawStreamer(ctx: CanvasRenderingContext2D, r: number, color: string, phase: number) {
  ctx.strokeStyle = color;
  ctx.lineWidth = Math.max(1.2, r * 0.28);
  ctx.lineCap = 'round';
  ctx.beginPath();
  const s = r * 1.15;
  ctx.moveTo(-s, 0);
  ctx.bezierCurveTo(-s * 0.4, Math.sin(phase) * s * 0.8, s * 0.4, -Math.sin(phase) * s * 0.8, s, 0);
  ctx.stroke();
}

export default function SeasonalCanvas({
  theme,
  isDarkMode,
  surface,
  activityRef,
  advanceIdle,
  isForcedIdle,
  allowFrost,
}: SeasonalCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const forcedIdleRef = useRef<boolean>(isForcedIdle);
  forcedIdleRef.current = isForcedIdle;
  const frostEnabled = allowFrost ?? surfaceSupportsFrost(surface);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    let ctx: CanvasRenderingContext2D | null = null;
    try {
      ctx = canvas.getContext('2d');
    } catch {
      return;
    }
    if (!ctx) return;

    const colors = isDarkMode ? theme.darkColors : theme.lightColors;
    const isCompact = surface === 'pwgen' || surface === 'pinentry';
    const isSnowTheme =
      theme.particleKind === 'snow' ||
      theme.particleKind === 'aurora-snow' ||
      theme.particleKind === 'light-snow';
    const frostDensity: FrostDensity =
      theme.particleKind === 'snow'
        ? 'full'
        : theme.particleKind === 'aurora-snow'
          ? 'medium'
          : 'light';

    const count = Math.max(4, Math.round(theme.baseCount * SURFACE_SCALE[surface]));
    const isRising =
      theme.particleKind === 'champagne' ||
      theme.particleKind === 'motes' ||
      theme.particleKind === 'bubbles' ||
      theme.particleKind === 'sparks';

    let width = 300;
    let height = 200;
    let dpr = 1;
    let frostCanvas: HTMLCanvasElement | null = null;
    const snowField = isSnowTheme && frostEnabled ? new SnowHeightfield(width, isCompact) : null;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      width = Math.max(1, rect.width || canvas.parentElement?.clientWidth || 300);
      height = Math.max(1, rect.height || canvas.parentElement?.clientHeight || 200);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx!.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (isSnowTheme && frostEnabled) {
        frostCanvas = renderFrostFrame(width, height, dpr, isDarkMode, isCompact, frostDensity);
        snowField?.resize(width);
      }
    };

    resize();

    // Deterministic settled drift items along bottom edge for leaves, petals, and confetti
    const driftCount = isCompact ? 10 : surface === 'dashboard' ? 24 : 14;
    const settledDrifts = Array.from({ length: driftCount }, (_, i) => {
      const t = driftCount > 1 ? i / (driftCount - 1) : 0.5;
      const cornerBias =
        i % 2 === 0 ? Math.pow(Math.random(), 1.6) * 0.34 : 1 - Math.pow(Math.random(), 1.6) * 0.34;
      return {
        xFrac:
          theme.particleKind === 'autumn-leaves' || theme.particleKind === 'hearth-leaves'
            ? cornerBias
            : t * 0.94 + 0.03 + (Math.random() - 0.5) * 0.04,
        yOffset: rand(2, isCompact ? 6 : 10),
        size: rand(theme.sizeMin * 0.8, theme.sizeMax * 0.85),
        color: pick(colors),
        angle: rand(-Math.PI, Math.PI),
        oak: Math.random() > 0.5,
        threshold: rand(0.1, 0.72),
      };
    });

    const makeParticle = (randomY: boolean): Particle => {
      const isRare = Boolean(theme.rareChance && Math.random() < theme.rareChance);
      // 3-layer parallax depth for natural atmospheric snow/particles
      const depth = rand(0.38, 1.0);
      const speed = rand(theme.speedMin, theme.speedMax) * (isSnowTheme ? 0.5 + depth * 0.7 : 1);
      return {
        x: pickSpawnX(width),
        y: randomY ? Math.random() * height : isRising ? height + 14 : -12,
        vx:
          theme.particleKind === 'blossoms'
            ? rand(0.18, 0.48)
            : theme.particleKind === 'halloween' && isRare
              ? rand(0.7, 1.25) * (Math.random() < 0.5 ? 1 : -1)
              : rand(-0.18, 0.18),
        vy: isRising ? -speed : theme.particleKind === 'fireflies' ? rand(-0.16, 0.16) : speed,
        size: rand(theme.sizeMin, theme.sizeMax) * (isSnowTheme ? 0.65 + depth * 0.55 : 1),
        depth,
        opacity: rand(theme.opacityMin, theme.opacityMax) * (isSnowTheme ? 0.65 + depth * 0.35 : 1),
        color: pick(colors),
        angle: Math.random() * Math.PI * 2,
        spin: rand(-0.024, 0.024),
        swayPhase: Math.random() * Math.PI * 2,
        swayAmp: rand(0.14, isSnowTheme ? 0.42 : 0.6),
        pulsePhase: Math.random() * Math.PI * 2,
        isRare,
        shapeVariant: Math.random(),
        windVx: 0,
        windVy: 0,
        glowBoost: 0,
      };
    };

    const particles: Particle[] = Array.from({ length: count }, () => makeParticle(true));
    const burstParticles: BurstParticle[] = [];
    const fireworks: FireworkBurst[] = [];
    let fireworkCooldown = rand(30, 70);
    let prevIdle = activityRef.current.idleLevel;

    const pushBurstParticle = (bp: BurstParticle) => {
      if (burstParticles.length >= MAX_BURST_PARTICLES) {
        burstParticles.shift();
      }
      burstParticles.push(bp);
    };

    const spawnFirework = (x?: number, y?: number) => {
      const sparkCount = surface === 'dashboard' ? 14 : 10;
      const fx = typeof x === 'number' ? x : rand(width * 0.1, width * 0.9);
      const fy = typeof y === 'number' ? y : rand(height * 0.08, height * 0.34);
      const color = pick(colors);
      fireworks.push({
        x: fx,
        y: fy,
        age: 0,
        maxAge: rand(46, 72),
        color,
        sparks: Array.from({ length: sparkCount }, (_, i) => ({
          angle: (i * Math.PI * 2) / sparkCount + rand(-0.12, 0.12),
          speed: rand(0.6, surface === 'dashboard' ? 1.65 : 1.05),
          size: rand(1.0, 1.9),
        })),
      });
    };

    const spawnActivityBurst = (x: number, y: number, kind: 'click' | 'type') => {
      const n = kind === 'click' ? 6 : 3;
      switch (theme.particleKind) {
        case 'champagne':
          if (kind === 'click') {
            spawnFirework(x, y);
          }
          for (let i = 0; i < (kind === 'click' ? 9 : 3); i++) {
            const a = rand(0, Math.PI * 2);
            const sp = rand(kind === 'click' ? 1.0 : 0.5, kind === 'click' ? 2.6 : 1.3);
            const r = Math.random();
            pushBurstParticle({
              x,
              y,
              vx: Math.cos(a) * sp,
              vy: Math.sin(a) * sp - (kind === 'click' ? 1.2 : 0.6),
              size: rand(3.0, 5.2),
              color: pick(colors),
              angle: rand(0, Math.PI * 2),
              spin: rand(-0.15, 0.15),
              age: 0,
              maxAge: rand(34, 58),
              gravity: 0.052,
              kind: r < 0.45 ? 'ribbon' : r < 0.75 ? 'streamer' : 'star',
            });
          }
          break;

        case 'snow':
        case 'aurora-snow':
        case 'light-snow':
          for (let i = 0; i < n; i++) {
            const a = rand(0, Math.PI * 2);
            const sp = rand(0.55, kind === 'click' ? 1.9 : 1.1);
            pushBurstParticle({
              x,
              y,
              vx: Math.cos(a) * sp,
              vy: Math.sin(a) * sp - 0.4,
              size: rand(1.4, 3.0),
              color: '#FFFFFF',
              angle: rand(0, Math.PI * 2),
              spin: rand(-0.08, 0.08),
              age: 0,
              maxAge: rand(22, 40),
              gravity: 0.022,
              kind: i % 4 === 0 ? 'snow' : 'dot',
            });
          }
          break;

        case 'fireworks':
          if (kind === 'click' || Math.random() < 0.35) {
            spawnFirework(x, y);
          }
          break;

        case 'hearts':
          for (let i = 0; i < (kind === 'click' ? 4 : 2); i++) {
            pushBurstParticle({
              x: x + rand(-8, 8),
              y,
              vx: rand(-0.65, 0.65),
              vy: rand(-1.5, -0.6),
              size: rand(3.8, 6.5),
              color: pick(colors),
              angle: rand(-0.3, 0.3),
              spin: rand(-0.02, 0.02),
              age: 0,
              maxAge: rand(32, 50),
              gravity: -0.015,
              kind: 'heart',
            });
          }
          break;

        case 'clovers':
          for (let i = 0; i < (kind === 'click' ? 4 : 2); i++) {
            const a = rand(-Math.PI, 0);
            const sp = rand(0.7, 1.7);
            pushBurstParticle({
              x,
              y,
              vx: Math.cos(a) * sp,
              vy: Math.sin(a) * sp,
              size: rand(4.0, 6.2),
              color: i === 0 && kind === 'click' ? '#FDE047' : pick(colors),
              angle: rand(0, Math.PI * 2),
              spin: rand(-0.1, 0.1),
              age: 0,
              maxAge: rand(28, 48),
              gravity: 0.04,
              kind: 'clover',
            });
          }
          break;

        case 'halloween':
          for (let i = 0; i < (kind === 'click' ? 5 : 2); i++) {
            const a = rand(0, Math.PI * 2);
            const sp = rand(0.55, 1.8);
            pushBurstParticle({
              x,
              y,
              vx: Math.cos(a) * sp,
              vy: Math.sin(a) * sp - 0.5,
              size: rand(2.2, 4.4),
              color: pick(colors),
              angle: rand(0, Math.PI * 2),
              spin: rand(-0.08, 0.08),
              age: 0,
              maxAge: rand(26, 44),
              gravity: -0.02,
              kind: i === 0 && kind === 'click' ? 'bat' : 'dot',
            });
          }
          break;

        case 'autumn-leaves':
        case 'hearth-leaves':
        case 'blossoms':
        case 'pastel-petals':
        case 'poppies':
          for (let i = 0; i < (kind === 'click' ? 5 : 2); i++) {
            const a = rand(-Math.PI * 0.95, -Math.PI * 0.05);
            const sp = rand(0.7, 2.0);
            pushBurstParticle({
              x: x + rand(-10, 10),
              y,
              vx: Math.cos(a) * sp,
              vy: Math.sin(a) * sp,
              size: rand(3.5, 6.5),
              color: pick(colors),
              angle: rand(0, Math.PI * 2),
              spin: rand(-0.12, 0.12),
              age: 0,
              maxAge: rand(36, 56),
              gravity: 0.032,
              kind:
                theme.particleKind === 'autumn-leaves' || theme.particleKind === 'hearth-leaves'
                  ? 'leaf'
                  : 'petal',
            });
          }
          break;

        case 'bubbles':
          for (let i = 0; i < (kind === 'click' ? 3 : 1); i++) {
            pushBurstParticle({
              x: x + rand(-6, 6),
              y,
              vx: rand(-0.8, 0.8),
              vy: rand(-1.5, -0.7),
              size: rand(4.0, 7.2),
              color: pick(colors),
              angle: 0,
              spin: 0,
              age: 0,
              maxAge: rand(30, 48),
              gravity: -0.015,
              kind: 'bubble',
            });
          }
          break;

        case 'fireflies':
          for (const p of particles) {
            const d = Math.hypot(p.x - x, p.y - y);
            if (d < 100) {
              p.glowBoost = 1;
              const angle = Math.atan2(p.y - y, p.x - x);
              p.windVx += Math.cos(angle) * 1.2;
              p.windVy += Math.sin(angle) * 1.2;
            }
          }
          break;

        default:
          for (let i = 0; i < (kind === 'click' ? 4 : 2); i++) {
            const a = rand(0, Math.PI * 2);
            const sp = rand(0.5, 1.5);
            pushBurstParticle({
              x,
              y,
              vx: Math.cos(a) * sp,
              vy: Math.sin(a) * sp - 0.3,
              size: rand(2.2, 4.2),
              color: pick(colors),
              angle: rand(0, Math.PI * 2),
              spin: rand(-0.08, 0.08),
              age: 0,
              maxAge: rand(24, 40),
              gravity: 0.01,
              kind: 'star',
            });
          }
          break;
      }
    };

    let rafId: number | null = null;
    let running = !document.hidden;
    let lastTs = typeof performance !== 'undefined' ? performance.now() : Date.now();

    const tick = (ts: number) => {
      if (!running) return;
      const dt = Math.min(0.1, Math.max(0.001, (ts - lastTs) / 1000));
      lastTs = ts;
      const timeSec = ts * 0.001;

      advanceIdle(dt);
      const act = activityRef.current;
      const idle = act.idleLevel;

      if (act.bursts.length > 0) {
        const queued = act.bursts.splice(0, act.bursts.length);
        for (const b of queued) {
          spawnActivityBurst(b.x, b.y, b.kind);
        }
      }

      if (frostEnabled && prevIdle - idle > 0.06 && burstParticles.length < MAX_BURST_PARTICLES - 3) {
        if (theme.particleKind === 'snow' || theme.particleKind === 'aurora-snow') {
          pushBurstParticle({
            x: rand(width * 0.08, width * 0.92),
            y: height - rand(2, 8),
            vx: rand(-0.6, 0.6),
            vy: rand(-1.3, -0.55),
            size: rand(1.4, 2.8),
            color: '#FFFFFF',
            angle: 0,
            spin: 0.05,
            age: 0,
            maxAge: 28,
            gravity: 0.02,
            kind: 'dot',
          });
        } else if (theme.particleKind === 'autumn-leaves' || theme.particleKind === 'hearth-leaves') {
          pushBurstParticle({
            x: Math.random() < 0.5 ? rand(10, width * 0.24) : rand(width * 0.76, width - 10),
            y: height - 5,
            vx: rand(-0.9, 0.9),
            vy: rand(-1.9, -0.9),
            size: rand(4.0, 6.8),
            color: pick(colors),
            angle: rand(0, Math.PI * 2),
            spin: rand(-0.14, 0.14),
            age: 0,
            maxAge: 42,
            gravity: 0.035,
            kind: 'leaf',
          });
        }
      }
      prevIdle = idle;

      ctx!.clearRect(0, 0, width, height);

      // ── 1. Procedural organic dendritic frost frame (snow/winter themes) ──
      if (isSnowTheme && frostEnabled && frostCanvas) {
        ctx!.save();
        ctx!.setTransform(1, 0, 0, 1, 0, 0);
        ctx!.globalAlpha = Math.max(0.14, Math.min(1, 0.14 + idle * 0.86));
        ctx!.drawImage(frostCanvas, 0, 0);
        ctx!.restore();
      }

      // ── 2. Idle accumulation along bottom edge ───────────────────────────
      if (isSnowTheme && snowField) {
        if (act.mouseInside) {
          const displaced = snowField.brush(act.mouseX, act.mouseY, height, isCompact ? 20 : 28);
          if (displaced > 0.35 && burstParticles.length < MAX_BURST_PARTICLES - 2) {
            pushBurstParticle({
              x: act.mouseX + rand(-6, 6),
              y: Math.min(height - 3, act.mouseY),
              vx: act.mouseVx * 0.25 + rand(-0.6, 0.6),
              vy: rand(-1.4, -0.5),
              size: rand(1.2, 2.4),
              color: '#FFFFFF',
              angle: 0,
              spin: 0,
              age: 0,
              maxAge: 24,
              gravity: 0.035,
              kind: 'dot',
            });
          }
        }
        snowField.update(dt, idle, forcedIdleRef.current);
        snowField.draw(ctx!, width, height, isDarkMode, timeSec);
      } else if (
        frostEnabled &&
        idle > 0.05 &&
        (theme.particleKind === 'autumn-leaves' ||
          theme.particleKind === 'hearth-leaves' ||
          theme.particleKind === 'blossoms' ||
          theme.particleKind === 'pastel-petals' ||
          theme.particleKind === 'champagne')
      ) {
        for (const d of settledDrifts) {
          if (idle < d.threshold) continue;
          const alpha = Math.min(1, (idle - d.threshold) / 0.28) * (isDarkMode ? 0.5 : 0.42);
          ctx!.save();
          ctx!.translate(d.xFrac * width, height - d.yOffset * Math.min(1, idle + 0.15));
          ctx!.rotate(d.angle);
          ctx!.globalAlpha = alpha;
          if (theme.particleKind === 'autumn-leaves' || theme.particleKind === 'hearth-leaves') {
            drawLeaf(ctx!, d.size, d.color, d.oak);
          } else if (theme.particleKind === 'champagne') {
            ctx!.fillStyle = d.color;
            ctx!.fillRect(-d.size * 0.5, -d.size * 0.24, d.size, d.size * 0.48);
          } else {
            drawPetal(ctx!, d.size, d.color);
          }
          ctx!.restore();
        }
      }

      // ── 3. Fireworks / New Year's periodic upper starbursts ──────────────
      if (theme.particleKind === 'fireworks' || theme.particleKind === 'champagne') {
        fireworkCooldown -= 1;
        const maxBursts =
          theme.particleKind === 'fireworks' ? (surface === 'dashboard' ? 2 : 1) : 1;
        if (fireworkCooldown <= 0 && fireworks.length < maxBursts) {
          spawnFirework();
          fireworkCooldown =
            theme.particleKind === 'champagne' ? rand(120, 200) : rand(60, 140);
        }
        for (let i = fireworks.length - 1; i >= 0; i--) {
          const fw = fireworks[i];
          fw.age += 1;
          const progress = fw.age / fw.maxAge;
          if (progress >= 1) {
            fireworks.splice(i, 1);
            continue;
          }
          const alpha = (1 - progress) * (isDarkMode ? 0.54 : 0.42);
          ctx!.fillStyle = fw.color;
          for (const s of fw.sparks) {
            const dist = s.speed * fw.age * (1 - progress * 0.35);
            const sx = fw.x + Math.cos(s.angle) * dist;
            const sy = fw.y + Math.sin(s.angle) * dist + progress * progress * 14;
            ctx!.globalAlpha = alpha * centerClarityFactor(sx, sy, width, height);
            ctx!.beginPath();
            ctx!.arc(sx, sy, s.size * (1 - progress * 0.4), 0, Math.PI * 2);
            ctx!.fill();
          }
        }
      }

      // ── 4. Ambient drifting particles + center clarity mask ──────────────
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        p.swayPhase += 0.018;
        p.pulsePhase += 0.035;
        p.angle += p.spin;
        p.glowBoost = Math.max(0, p.glowBoost - 0.025);

        if (act.mouseInside) {
          const dx = p.x - act.mouseX;
          const dy = p.y - act.mouseY;
          const dist = Math.hypot(dx, dy);
          const radius = isCompact ? 62 : 90;
          if (dist < radius && dist > 0.5) {
            if (theme.particleKind === 'bubbles' && dist < p.size + 4) {
              for (let k = 0; k < 3; k++) {
                const a = rand(0, Math.PI * 2);
                pushBurstParticle({
                  x: p.x,
                  y: p.y,
                  vx: Math.cos(a) * 1.2,
                  vy: Math.sin(a) * 1.2,
                  size: 1.5,
                  color: p.color,
                  angle: 0,
                  spin: 0,
                  age: 0,
                  maxAge: 18,
                  gravity: 0.03,
                  kind: 'dot',
                });
              }
              particles[i] = makeParticle(false);
              continue;
            }
            const falloff = (radius - dist) / radius;
            p.windVx += (dx / dist) * falloff * 0.14 + act.mouseVx * 0.075 * falloff;
            p.windVy += (dy / dist) * falloff * 0.12 + act.mouseVy * 0.075 * falloff;
            p.angle += falloff * 0.035;
            if (theme.particleKind === 'fireflies') {
              p.glowBoost = Math.min(1, p.glowBoost + falloff * 0.25);
            }
          }
        }

        p.windVx *= 0.92;
        p.windVy *= 0.92;

        if (theme.particleKind === 'fireflies') {
          p.x += p.vx + p.windVx + Math.sin(p.swayPhase) * 0.22;
          p.y += p.vy + p.windVy + Math.cos(p.swayPhase * 0.8) * 0.18;
          if (p.x < -12) p.x = width + 12;
          if (p.x > width + 12) p.x = -12;
          if (p.y < -12) p.y = height + 12;
          if (p.y > height + 12) p.y = -12;
        } else if (theme.particleKind === 'halloween' && p.isRare) {
          p.x += p.vx + p.windVx;
          p.y = Math.min(height * 0.28, Math.max(12, p.y + p.windVy + Math.sin(p.swayPhase * 2) * 0.4));
          if (p.x < -30) p.x = width + 24;
          if (p.x > width + 30) p.x = -24;
        } else {
          p.x += p.vx + p.windVx + Math.sin(p.swayPhase) * p.swayAmp;
          p.y += p.vy + p.windVy;

          // Physical landing: snowflakes actually deposit onto the heightfield drift!
          if (isSnowTheme && snowField) {
            const snowSurfaceY = height - snowField.getHeightAt(p.x);
            if (p.y >= snowSurfaceY && p.vy > 0) {
              if (idle > 0.05 || forcedIdleRef.current) {
                snowField.deposit(p.x, (0.3 + p.depth * 0.35) * Math.max(0.2, idle));
              }
              particles[i] = makeParticle(false);
              continue;
            }
          }

          if (isRising && p.y < -18) {
            particles[i] = makeParticle(false);
            continue;
          }
          if (!isRising && p.y > height + 18) {
            particles[i] = makeParticle(false);
            continue;
          }
          if (p.x < -20) p.x = width + 16;
          if (p.x > width + 20) p.x = -16;
        }

        const clarity = centerClarityFactor(p.x, p.y, width, height);
        ctx!.save();
        ctx!.translate(p.x, p.y);
        ctx!.globalAlpha =
          theme.particleKind === 'fireflies'
            ? Math.min(
                1,
                p.opacity * (0.25 + 0.75 * Math.pow(Math.sin(p.pulsePhase) * 0.5 + 0.5, 2) + idle * 0.25) +
                  p.glowBoost * 0.42
              ) * clarity
            : p.opacity * clarity;

        switch (theme.particleKind) {
          case 'snow':
          case 'aurora-snow':
          case 'light-snow':
            if (p.isRare && theme.particleKind === 'snow' && p.depth > 0.55) {
              ctx!.rotate(p.angle);
              drawSnowflake(ctx!, p.size * 1.4, p.color, isDarkMode);
            } else {
              drawCrispSnowDot(ctx!, p.size * 0.65, p.depth, isDarkMode);
            }
            break;

          case 'autumn-leaves':
            ctx!.rotate(p.angle);
            ctx!.scale(Math.max(0.35, Math.abs(Math.cos(p.swayPhase))), 1);
            drawLeaf(ctx!, p.size, p.color, p.shapeVariant > 0.5);
            break;

          case 'hearth-leaves':
            if (p.isRare) {
              ctx!.rotate(p.angle * 0.4);
              ctx!.fillStyle = isDarkMode ? '#D97706' : '#92400E';
              ctx!.beginPath();
              ctx!.ellipse(0, 1, p.size * 0.42, p.size * 0.55, 0, 0, Math.PI * 2);
              ctx!.fill();
              ctx!.fillStyle = isDarkMode ? '#92400E' : '#78350F';
              ctx!.beginPath();
              ctx!.arc(0, -p.size * 0.25, p.size * 0.45, Math.PI, 0);
              ctx!.fill();
            } else if (p.shapeVariant > 0.45) {
              ctx!.rotate(p.angle);
              drawLeaf(ctx!, p.size * 0.9, p.color, p.shapeVariant > 0.72);
            } else {
              ctx!.fillStyle = p.color;
              ctx!.beginPath();
              ctx!.arc(0, 0, p.size * 0.36, 0, Math.PI * 2);
              ctx!.fill();
            }
            break;

          case 'blossoms':
            ctx!.rotate(p.angle);
            if (p.isRare) {
              ctx!.strokeStyle = isDarkMode ? '#F8FAFC' : '#64748B';
              ctx!.lineWidth = 0.8;
              ctx!.beginPath();
              ctx!.moveTo(0, 0);
              ctx!.lineTo(0, p.size * 0.9);
              for (let k = -2; k <= 2; k++) {
                ctx!.moveTo(0, 0);
                ctx!.lineTo(k * 2.1, -p.size * 0.6);
              }
              ctx!.stroke();
            } else {
              drawPetal(ctx!, p.size, p.color);
            }
            break;

          case 'pastel-petals':
            ctx!.rotate(p.angle);
            if (p.isRare) {
              ctx!.fillStyle = p.color;
              ctx!.beginPath();
              ctx!.ellipse(0, 0, p.size * 0.65, p.size * 0.88, 0, 0, Math.PI * 2);
              ctx!.fill();
            } else {
              drawPetal(ctx!, p.size, p.color);
            }
            break;

          case 'poppies':
            ctx!.rotate(p.angle);
            drawPetal(ctx!, p.size * 1.1, p.color);
            break;

          case 'hearts':
            ctx!.rotate(Math.sin(p.swayPhase) * 0.25);
            drawHeart(ctx!, p.size * 0.75, p.color, p.shapeVariant > 0.45);
            break;

          case 'clovers':
            ctx!.rotate(p.angle);
            if (p.isRare) {
              ctx!.shadowColor = '#FDE047';
              ctx!.shadowBlur = 8;
              drawClover(ctx!, p.size * 1.1, isDarkMode ? '#A7F3D0' : '#047857', true);
            } else {
              drawClover(ctx!, p.size * 0.85, p.color, false);
            }
            break;

          case 'champagne':
            if (p.isRare && p.shapeVariant > 0.5) {
              ctx!.rotate(p.angle * 1.8);
              ctx!.scale(Math.max(0.22, Math.abs(Math.cos(p.pulsePhase))), 1);
              ctx!.fillStyle = p.color;
              ctx!.fillRect(-p.size * 0.68, -p.size * 0.3, p.size * 1.36, p.size * 0.6);
            } else if (p.isRare) {
              ctx!.rotate(p.angle);
              drawStreamer(ctx!, p.size * 0.9, p.color, p.swayPhase * 1.6);
            } else if (p.shapeVariant > 0.52) {
              ctx!.strokeStyle = p.color;
              ctx!.lineWidth = 1.0;
              ctx!.beginPath();
              ctx!.arc(0, 0, p.size * 0.72, 0, Math.PI * 2);
              ctx!.stroke();
              ctx!.strokeStyle = isDarkMode ? 'rgba(255,255,255,0.65)' : 'rgba(255,255,255,0.85)';
              ctx!.beginPath();
              ctx!.arc(0, 0, p.size * 0.48, -Math.PI * 0.85, -Math.PI * 0.35);
              ctx!.stroke();
            } else {
              drawStar(ctx!, p.size * 0.78, p.color);
            }
            break;

          case 'bubbles':
            ctx!.strokeStyle = p.color;
            ctx!.lineWidth = 1.1;
            ctx!.beginPath();
            ctx!.arc(0, 0, p.size * 0.75, 0, Math.PI * 2);
            ctx!.stroke();
            ctx!.fillStyle = isDarkMode ? 'rgba(255,255,255,0.28)' : 'rgba(255,255,255,0.55)';
            ctx!.beginPath();
            ctx!.arc(-p.size * 0.25, -p.size * 0.25, p.size * 0.16, 0, Math.PI * 2);
            ctx!.fill();
            break;

          case 'halloween':
            if (p.isRare) {
              drawBat(
                ctx!,
                Math.max(4.5, p.size * 1.15),
                isDarkMode ? '#CBD5E1' : '#334155',
                p.pulsePhase * 3.5
              );
            } else {
              ctx!.fillStyle = p.color;
              ctx!.beginPath();
              ctx!.arc(0, 0, p.size * 0.52, 0, Math.PI * 2);
              ctx!.fill();
            }
            break;

          case 'stars':
          case 'star-motes':
          case 'sparks':
            ctx!.rotate(p.angle * 0.35);
            drawStar(ctx!, p.size * 0.85, p.color);
            break;

          case 'fireflies':
            ctx!.shadowColor = p.color;
            ctx!.shadowBlur = isDarkMode ? 10 + p.glowBoost * 8 : 4 + p.glowBoost * 4;
            ctx!.fillStyle = p.color;
            ctx!.beginPath();
            ctx!.arc(0, 0, p.size * (0.55 + p.glowBoost * 0.25), 0, Math.PI * 2);
            ctx!.fill();
            break;

          case 'fireworks':
          case 'motes':
          case 'wisps':
          case 'leaf-specks':
          case 'earth-motes':
          default:
            ctx!.fillStyle = p.color;
            ctx!.beginPath();
            ctx!.arc(0, 0, p.size * 0.52, 0, Math.PI * 2);
            ctx!.fill();
            break;
        }

        ctx!.restore();
      }

      // ── 5. Subtle transient click & typing burst particles ───────────────
      for (let i = burstParticles.length - 1; i >= 0; i--) {
        const bp = burstParticles[i];
        bp.age += 1;
        if (bp.age >= bp.maxAge) {
          burstParticles.splice(i, 1);
          continue;
        }
        bp.vx *= 0.96;
        bp.vy = bp.vy * 0.96 + bp.gravity;
        bp.x += bp.vx;
        bp.y += bp.vy;
        bp.angle += bp.spin;
        const progress = bp.age / bp.maxAge;
        const alpha = (1 - progress * progress) * (isDarkMode ? 0.78 : 0.68);

        ctx!.save();
        ctx!.translate(bp.x, bp.y);
        ctx!.rotate(bp.angle);
        ctx!.globalAlpha = alpha;

        switch (bp.kind) {
          case 'ribbon':
            ctx!.scale(Math.max(0.25, Math.abs(Math.cos(bp.age * 0.22))), 1);
            ctx!.fillStyle = bp.color;
            ctx!.fillRect(-bp.size * 0.6, -bp.size * 0.28, bp.size * 1.2, bp.size * 0.56);
            break;
          case 'streamer':
            drawStreamer(ctx!, bp.size * 0.95, bp.color, bp.age * 0.25);
            break;
          case 'star':
            drawStar(ctx!, bp.size * 0.85, bp.color);
            break;
          case 'heart':
            drawHeart(ctx!, bp.size * 0.72, bp.color, false);
            break;
          case 'leaf':
            drawLeaf(ctx!, bp.size, bp.color, i % 2 === 0);
            break;
          case 'petal':
            drawPetal(ctx!, bp.size, bp.color);
            break;
          case 'clover':
            drawClover(ctx!, bp.size * 0.85, bp.color, i % 3 === 0);
            break;
          case 'bubble':
            ctx!.strokeStyle = bp.color;
            ctx!.lineWidth = 1.1;
            ctx!.beginPath();
            ctx!.arc(0, 0, bp.size * 0.65, 0, Math.PI * 2);
            ctx!.stroke();
            break;
          case 'snow':
            drawSnowflake(ctx!, bp.size * 1.1, bp.color, isDarkMode);
            break;
          case 'bat':
            drawBat(ctx!, bp.size * 1.2, isDarkMode ? '#CBD5E1' : '#334155', bp.age * 0.55);
            break;
          case 'dot':
          default:
            if (isSnowTheme) {
              drawCrispSnowDot(ctx!, bp.size * 0.65, 0.9, isDarkMode);
            } else {
              ctx!.fillStyle = bp.color;
              ctx!.beginPath();
              ctx!.arc(0, 0, bp.size * 0.5, 0, Math.PI * 2);
              ctx!.fill();
            }
            break;
        }
        ctx!.restore();
      }

      rafId = window.requestAnimationFrame(tick);
    };

    const handleVisibility = () => {
      if (document.hidden) {
        running = false;
        if (rafId !== null) {
          window.cancelAnimationFrame(rafId);
          rafId = null;
        }
      } else {
        running = true;
        lastTs = typeof performance !== 'undefined' ? performance.now() : Date.now();
        if (rafId === null) {
          rafId = window.requestAnimationFrame(tick);
        }
      }
    };

    document.addEventListener('visibilitychange', handleVisibility);

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(resize);
      observer.observe(canvas);
    }

    if (running) {
      rafId = window.requestAnimationFrame(tick);
    }

    return () => {
      running = false;
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
      }
      document.removeEventListener('visibilitychange', handleVisibility);
      observer?.disconnect();
    };
  }, [theme, isDarkMode, surface, activityRef, advanceIdle, frostEnabled]);

  return (
    <canvas
      ref={canvasRef}
      data-testid="seasonal-canvas"
      style={{
        position: 'absolute',
        inset: 0,
        width: '100%',
        height: '100%',
        pointerEvents: 'none',
      }}
    />
  );
}
