export type FrostDensity = 'full' | 'medium' | 'light';

/** Deterministic PRNG (mulberry32) so frost crystal patterns stay stable across redraws. */
function createRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s += 0x6d2b79f5;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t ^= t + Math.imul(t ^ (t >>> 7), 61 | t);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function drawFrostBranch(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  angle: number,
  length: number,
  thickness: number,
  depth: number,
  alpha: number,
  strokeColor: [number, number, number],
  rng: () => number
) {
  if (depth <= 0 || length < 2.2 || alpha < 0.02) return;

  // Organic slight curve so frost ferns never look like rigid straight lines
  const curve = (rng() - 0.5) * 0.42;
  const endAngle = angle + curve;
  const endX = x + Math.cos(endAngle) * length;
  const endY = y + Math.sin(endAngle) * length;
  const ctrlX = (x + endX) * 0.5 + Math.cos(angle + Math.PI * 0.5) * length * curve * 0.45;
  const ctrlY = (y + endY) * 0.5 + Math.sin(angle + Math.PI * 0.5) * length * curve * 0.45;

  ctx.beginPath();
  ctx.moveTo(x, y);
  ctx.quadraticCurveTo(ctrlX, ctrlY, endX, endY);
  ctx.strokeStyle = `rgba(${strokeColor[0]}, ${strokeColor[1]}, ${strokeColor[2]}, ${alpha.toFixed(3)})`;
  ctx.lineWidth = thickness;
  ctx.lineCap = 'round';
  ctx.stroke();

  // Feathery lateral crystal barbs at ~55-64 deg hexagonal ice angles
  const subBranches = depth >= 3 ? 3 : 2;
  for (let i = 1; i <= subBranches; i++) {
    const t = i / (subBranches + 0.55);
    const bx = (1 - t) * (1 - t) * x + 2 * (1 - t) * t * ctrlX + t * t * endX;
    const by = (1 - t) * (1 - t) * y + 2 * (1 - t) * t * ctrlY + t * t * endY;
    const sideAngle = ((54 + rng() * 12) * Math.PI) / 180;
    const subLen = length * (0.48 - i * 0.06) * (0.85 + rng() * 0.3);

    drawFrostBranch(
      ctx,
      bx,
      by,
      angle + sideAngle,
      subLen,
      thickness * 0.68,
      depth - 1,
      alpha * 0.72,
      strokeColor,
      rng
    );
    drawFrostBranch(
      ctx,
      bx,
      by,
      angle - sideAngle,
      subLen,
      thickness * 0.68,
      depth - 1,
      alpha * 0.72,
      strokeColor,
      rng
    );
  }

  // Natural feathery tip fork
  if (depth >= 2 && rng() < 0.78) {
    drawFrostBranch(
      ctx,
      endX,
      endY,
      endAngle + (rng() - 0.5) * 0.32,
      length * 0.52,
      thickness * 0.62,
      depth - 1,
      alpha * 0.68,
      strokeColor,
      rng
    );
  }
}

/**
 * Pre-renders an organic frosted-glass perimeter frame (soft condensation mist,
 * feathery dendritic ice ferns, and powdery rime grain) strictly along corners
 * and edges so the central ~78% of the window remains crystal clear.
 */
export function renderFrostFrame(
  width: number,
  height: number,
  dpr: number,
  isDarkMode: boolean,
  isCompact: boolean,
  density: FrostDensity = 'full'
): HTMLCanvasElement | null {
  if (typeof document === 'undefined' || width < 40 || height < 40) {
    return null;
  }

  let offscreen: HTMLCanvasElement;
  let ctx: CanvasRenderingContext2D | null;
  try {
    offscreen = document.createElement('canvas');
    offscreen.width = Math.max(1, Math.round(width * dpr));
    offscreen.height = Math.max(1, Math.round(height * dpr));
    ctx = offscreen.getContext('2d');
  } catch {
    return null;
  }
  if (!ctx) return null;

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const rng = createRng(Math.round(width * 13 + height * 29 + (density === 'full' ? 7 : density === 'medium' ? 19 : 31)));

  const densityScale = density === 'full' ? 1.0 : density === 'medium' ? 0.68 : 0.42;
  const strokeRgb: [number, number, number] = isDarkMode ? [232, 245, 255] : [96, 152, 204];
  const mistRgb: [number, number, number] = isDarkMode ? [210, 236, 255] : [132, 186, 232];
  const minDim = Math.min(width, height);
  const cornerReach = Math.min(isCompact ? 56 : 112, minDim * 0.34) * (0.78 + densityScale * 0.25);

  // 1. Soft irregular corner condensation clouds
  const corners = [
    { x: 0, y: 0, baseAngle: Math.PI * 0.25 },
    { x: width, y: 0, baseAngle: Math.PI * 0.75 },
    { x: 0, y: height, baseAngle: -Math.PI * 0.25 },
    { x: width, y: height, baseAngle: -Math.PI * 0.75 },
  ];

  for (const c of corners) {
    const cloudCount = isCompact ? 3 : 5;
    for (let i = 0; i < cloudCount; i++) {
      const dist = rng() * cornerReach * 0.38;
      const a = c.baseAngle + (rng() - 0.5) * 1.15;
      const cx = c.x + Math.cos(a) * dist;
      const cy = c.y + Math.sin(a) * dist;
      const r = cornerReach * (0.45 + rng() * 0.55);
      const grad = ctx.createRadialGradient(cx, cy, 0, cx, cy, r);
      const peakAlpha = (isDarkMode ? 0.11 : 0.12) * densityScale;
      grad.addColorStop(0, `rgba(${mistRgb[0]}, ${mistRgb[1]}, ${mistRgb[2]}, ${peakAlpha.toFixed(3)})`);
      grad.addColorStop(0.55, `rgba(${mistRgb[0]}, ${mistRgb[1]}, ${mistRgb[2]}, ${(peakAlpha * 0.38).toFixed(3)})`);
      grad.addColorStop(1, `rgba(${mistRgb[0]}, ${mistRgb[1]}, ${mistRgb[2]}, 0)`);
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  // 2. Organic feathery dendritic frost ferns growing inward from corners & outer rim
  const maxDepth = isCompact ? 2 : 3;
  const cornerFerns = isCompact ? 3 : Math.max(3, Math.round(5 * densityScale));

  for (const c of corners) {
    for (let i = 0; i < cornerFerns; i++) {
      const spread = (i / Math.max(1, cornerFerns - 1) - 0.5) * 1.32;
      const angle = c.baseAngle + spread + (rng() - 0.5) * 0.18;
      const len = cornerReach * (0.34 + rng() * 0.28);
      drawFrostBranch(
        ctx,
        c.x,
        c.y,
        angle,
        len,
        isCompact ? 0.8 : 0.95,
        maxDepth,
        (isDarkMode ? 0.42 : 0.36) * densityScale,
        strokeRgb,
        rng
      );
    }
  }

  // Delicate small edge ferns creeping sparsely along the outer frame rim
  const edgeFernCount = isCompact ? 4 : Math.round(12 * densityScale);
  for (let i = 0; i < edgeFernCount; i++) {
    const side = i % 4;
    let ex = 0;
    let ey = 0;
    let ea = 0;
    if (side === 0) {
      ex = width * (0.1 + rng() * 0.8);
      ey = 0;
      ea = Math.PI * 0.5 + (rng() - 0.5) * 0.7;
    } else if (side === 1) {
      ex = width * (0.1 + rng() * 0.8);
      ey = height;
      ea = -Math.PI * 0.5 + (rng() - 0.5) * 0.7;
    } else if (side === 2) {
      ex = 0;
      ey = height * (0.12 + rng() * 0.76);
      ea = (rng() - 0.5) * 0.7;
    } else {
      ex = width;
      ey = height * (0.12 + rng() * 0.76);
      ea = Math.PI + (rng() - 0.5) * 0.7;
    }
    drawFrostBranch(
      ctx,
      ex,
      ey,
      ea,
      (isCompact ? 12 : 22) * (0.7 + rng() * 0.65),
      0.7,
      2,
      (isDarkMode ? 0.26 : 0.24) * densityScale,
      strokeRgb,
      rng
    );
  }

  // 3. Fine powdery rime grain & micro ice-crystal glints fading exponentially from edges
  const speckCount = Math.round((isCompact ? 140 : 420) * densityScale);
  for (let i = 0; i < speckCount; i++) {
    const cornerWeighted = rng() < 0.58;
    let sx = 0;
    let sy = 0;
    if (cornerWeighted) {
      const c = corners[Math.floor(rng() * 4)];
      const dist = Math.pow(rng(), 1.9) * cornerReach * 0.92;
      const a = c.baseAngle + (rng() - 0.5) * 1.4;
      sx = c.x + Math.cos(a) * dist;
      sy = c.y + Math.sin(a) * dist;
    } else {
      const edgeBand = Math.pow(rng(), 2.6) * (isCompact ? 14 : 26);
      const side = Math.floor(rng() * 4);
      if (side === 0) {
        sx = rng() * width;
        sy = edgeBand;
      } else if (side === 1) {
        sx = rng() * width;
        sy = height - edgeBand;
      } else if (side === 2) {
        sx = edgeBand;
        sy = rng() * height;
      } else {
        sx = width - edgeBand;
        sy = rng() * height;
      }
    }

    if (sx < 0 || sx > width || sy < 0 || sy > height) continue;
    const size = 0.55 + rng() * 0.95;
    const alpha = (isDarkMode ? 0.14 : 0.16) + rng() * (isDarkMode ? 0.34 : 0.24);
    ctx.fillStyle = `rgba(${strokeRgb[0]}, ${strokeRgb[1]}, ${strokeRgb[2]}, ${(alpha * densityScale).toFixed(3)})`;
    ctx.beginPath();
    ctx.arc(sx, sy, size, 0, Math.PI * 2);
    ctx.fill();
  }

  return offscreen;
}

/**
 * Physical 1D bottom-edge snow heightfield with organic multi-octave irregular drifts
 * (highest in corners, naturally low and uneven across the center — never a sine wave).
 */
export class SnowHeightfield {
  public readonly binWidth = 4;
  private width: number;
  private isCompact: boolean;
  private bins: Float32Array;
  private ceiling: Float32Array;
  private glints: Array<{ xFrac: number; size: number; phase: number }>;

  constructor(width: number, isCompact: boolean) {
    this.width = Math.max(40, width);
    this.isCompact = isCompact;
    const count = Math.max(12, Math.ceil(this.width / this.binWidth) + 1);
    this.bins = new Float32Array(count);
    this.ceiling = new Float32Array(count);
    this.glints = [];
    this.buildCeiling();
  }

  private buildCeiling() {
    const count = this.bins.length;
    const maxCorner = this.isCompact ? 9.5 : 14.5;
    const centerBase = this.isCompact ? 2.4 : 4.2;
    const rng = createRng(Math.round(this.width * 7 + (this.isCompact ? 101 : 409)));

    // Generate smooth irregular noise via random phase & incommensurate octaves
    const p1 = rng() * Math.PI * 2;
    const p2 = rng() * Math.PI * 2;
    const p3 = rng() * Math.PI * 2;
    const p4 = rng() * Math.PI * 2;

    // 2–3 random subtle pillow mounds along the bottom edge
    const mounds = Array.from({ length: this.isCompact ? 2 : 3 }, () => ({
      pos: 0.14 + rng() * 0.72,
      spread: 0.07 + rng() * 0.09,
      amp: (this.isCompact ? 2.2 : 3.8) * (0.6 + rng() * 0.65),
    }));

    for (let i = 0; i < count; i++) {
      const t = count > 1 ? i / (count - 1) : 0.5;
      const edgeDist = Math.abs(t * 2 - 1); // 0 center, 1 corners
      const cornerFactor = Math.pow(edgeDist, 2.2);

      // Irregular multi-octave noise (not a periodic wave)
      const n =
        Math.sin(t * 11.3 + p1) * 0.36 +
        Math.sin(t * 23.7 + p2) * 0.28 +
        Math.sin(t * 47.1 + p3) * 0.2 +
        Math.sin(t * 89.4 + p4) * 0.16;

      let moundBoost = 0;
      for (const m of mounds) {
        const d = (t - m.pos) / m.spread;
        moundBoost += Math.exp(-d * d * 2.2) * m.amp;
      }

      const h = centerBase + (maxCorner - centerBase) * cornerFactor + moundBoost + n * (this.isCompact ? 1.4 : 2.3);
      this.ceiling[i] = Math.max(1.2, Math.min(maxCorner + 2.5, h));
    }

    // Subtle icy crest sparkles distributed organically
    const glintCount = this.isCompact ? 8 : 22;
    this.glints = Array.from({ length: glintCount }, () => ({
      xFrac: rng(),
      size: 0.8 + rng() * 1.1,
      phase: rng() * Math.PI * 2,
    }));
  }

  resize(nextWidth: number) {
    const w = Math.max(40, nextWidth);
    if (Math.abs(w - this.width) < 6) return;
    const oldBins = this.bins;
    this.width = w;
    const count = Math.max(12, Math.ceil(this.width / this.binWidth) + 1);
    const nextBins = new Float32Array(count);
    for (let i = 0; i < count; i++) {
      const oldIdx = Math.min(oldBins.length - 1, Math.round((i / Math.max(1, count - 1)) * (oldBins.length - 1)));
      nextBins[i] = oldBins[oldIdx] || 0;
    }
    this.bins = nextBins;
    this.ceiling = new Float32Array(count);
    this.buildCeiling();
  }

  getBinCount(): number {
    return this.bins.length;
  }

  getCeilingAt(x: number): number {
    const idx = Math.max(0, Math.min(this.bins.length - 1, Math.round(x / this.binWidth)));
    return this.ceiling[idx];
  }

  getHeightAt(x: number): number {
    const idx = Math.max(0, Math.min(this.bins.length - 1, Math.round(x / this.binWidth)));
    return this.bins[idx];
  }

  /** Deposits a tiny mound of snow where a falling flake lands. */
  deposit(x: number, amount = 0.55) {
    const center = Math.round(x / this.binWidth);
    const kernel = [
      { off: -1, w: 0.45 },
      { off: 0, w: 1.0 },
      { off: 1, w: 0.45 },
    ];
    for (const k of kernel) {
      const idx = center + k.off;
      if (idx < 0 || idx >= this.bins.length) continue;
      this.bins[idx] = Math.min(this.ceiling[idx], this.bins[idx] + amount * k.w);
    }
  }

  /** Locally scoops/brushes snow where the pointer sweeps near the bottom edge. */
  brush(x: number, y: number, containerHeight: number, radius = 26): number {
    const distFromBottom = containerHeight - y;
    if (distFromBottom > (this.isCompact ? 26 : 36)) return 0;

    let displaced = 0;
    const minIdx = Math.max(0, Math.floor((x - radius) / this.binWidth));
    const maxIdx = Math.min(this.bins.length - 1, Math.ceil((x + radius) / this.binWidth));
    for (let i = minIdx; i <= maxIdx; i++) {
      const bx = i * this.binWidth;
      const dist = Math.abs(bx - x);
      if (dist > radius) continue;
      const factor = 1 - dist / radius;
      const remove = this.bins[i] * factor * 0.28;
      if (remove > 0.01) {
        this.bins[i] = Math.max(0, this.bins[i] - remove);
        displaced += remove;
      }
    }
    return displaced;
  }

  /** Smoothly grows snow toward the organic drift contour when idle, and melts when active. */
  update(dtSeconds: number, idleLevel: number, isForcedIdle = false) {
    const dt = Math.min(0.1, Math.max(0.001, dtSeconds));
    const targetFrac = Math.max(0, Math.min(1, idleLevel));
    const lerpRate = isForcedIdle ? 6.5 : idleLevel < 0.05 ? 2.4 : 1.1;

    for (let i = 0; i < this.bins.length; i++) {
      const target = this.ceiling[i] * targetFrac;
      if (isForcedIdle || this.bins[i] > target) {
        // Melt smoothly when active, or track slider directly when previewing in tester
        this.bins[i] += (target - this.bins[i]) * Math.min(1, dt * lerpRate);
      } else {
        // Organic gentle accumulation while idle
        this.bins[i] += (target - this.bins[i]) * Math.min(1, dt * 0.45);
      }
      if (this.bins[i] < 0.05 && targetFrac < 0.02) {
        this.bins[i] = 0;
      }
    }
  }

  draw(
    ctx: CanvasRenderingContext2D,
    width: number,
    height: number,
    isDarkMode: boolean,
    timeSec: number
  ) {
    let maxH = 0;
    for (let i = 0; i < this.bins.length; i++) {
      if (this.bins[i] > maxH) maxH = this.bins[i];
    }
    if (maxH < 0.4) return;

    const gradTopY = height - maxH - 2;
    const grad = ctx.createLinearGradient(0, gradTopY, 0, height);
    if (isDarkMode) {
      grad.addColorStop(0, 'rgba(255, 255, 255, 0.92)');
      grad.addColorStop(0.32, 'rgba(232, 244, 253, 0.88)');
      grad.addColorStop(1, 'rgba(182, 214, 240, 0.82)');
    } else {
      grad.addColorStop(0, 'rgba(255, 255, 255, 0.96)');
      grad.addColorStop(0.42, 'rgba(241, 248, 254, 0.92)');
      grad.addColorStop(1, 'rgba(196, 222, 244, 0.84)');
    }

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(0, height);
    for (let i = 0; i < this.bins.length; i++) {
      const x = Math.min(width, i * this.binWidth);
      const y = height - this.bins[i];
      if (i === 0) {
        ctx.lineTo(x, y);
      } else {
        const prevX = (i - 1) * this.binWidth;
        const prevY = height - this.bins[i - 1];
        const midX = (prevX + x) * 0.5;
        const midY = (prevY + y) * 0.5;
        ctx.quadraticCurveTo(prevX, prevY, midX, midY);
      }
    }
    ctx.lineTo(width, height - this.bins[this.bins.length - 1]);
    ctx.lineTo(width, height);
    ctx.closePath();

    // Soft feathered drop shadow right beneath snow ridge on light mode for crisp readability
    if (!isDarkMode) {
      ctx.shadowColor = 'rgba(100, 148, 196, 0.28)';
      ctx.shadowBlur = 4;
      ctx.shadowOffsetY = -1;
    }
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.shadowColor = 'transparent';

    // Powdery micro-glints along the upper snow crest
    ctx.fillStyle = '#FFFFFF';
    for (const g of this.glints) {
      const x = g.xFrac * width;
      const h = this.getHeightAt(x);
      if (h < 2.2) continue;
      const twinkle = Math.pow(Math.sin(timeSec * 1.6 + g.phase) * 0.5 + 0.5, 4);
      if (twinkle < 0.2) continue;
      ctx.globalAlpha = twinkle * (isDarkMode ? 0.85 : 0.72);
      ctx.beginPath();
      ctx.arc(x, height - h + 1.2, g.size, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
  }
}
