import { useCallback, useEffect, useRef } from 'react';

export interface ActivityBurst {
  x: number;
  y: number;
  kind: 'click' | 'type';
  createdAt: number;
}

export interface SeasonalActivityState {
  mouseX: number;
  mouseY: number;
  mouseVx: number;
  mouseVy: number;
  mouseInside: boolean;
  /** 0.0 = active / thawed, 1.0 = deeply idle / frozen / accumulated */
  idleLevel: number;
  lastActivityAt: number;
  bursts: ActivityBurst[];
}

interface UseSeasonalActivityOptions {
  enabled: boolean;
  forcedIdleLevel?: number | null;
}

const IDLE_GRACE_MS = 2200;
const IDLE_BUILD_SECONDS = 12;
const MAX_BURSTS = 12;

function clamp(v: number, min: number, max: number): number {
  return v < min ? min : v > max ? max : v;
}

function nowMs(): number {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

/**
 * Privacy-safe activity tracker for the living seasonal world.
 * Never reads key names, codes, or input values — only timing and anonymous positions.
 */
export function useSeasonalActivity(
  containerRef: React.RefObject<HTMLDivElement | null>,
  { enabled, forcedIdleLevel }: UseSeasonalActivityOptions
) {
  const initialIdle =
    typeof forcedIdleLevel === 'number' ? clamp(forcedIdleLevel, 0, 1) : 0;

  const activityRef = useRef<SeasonalActivityState>({
    mouseX: -999,
    mouseY: -999,
    mouseVx: 0,
    mouseVy: 0,
    mouseInside: false,
    idleLevel: initialIdle,
    lastActivityAt: nowMs(),
    bursts: [],
  });

  const forcedRef = useRef<number | null | undefined>(forcedIdleLevel);
  forcedRef.current = forcedIdleLevel;

  const writeIdleVar = useCallback(
    (level: number) => {
      const el = containerRef.current;
      if (el) {
        el.style.setProperty('--seasonal-idle', level.toFixed(3));
      }
    },
    [containerRef]
  );

  const advanceIdle = useCallback(
    (dtSeconds: number) => {
      const state = activityRef.current;
      const dt = clamp(dtSeconds, 0.001, 0.25);

      if (typeof forcedRef.current === 'number') {
        const target = clamp(forcedRef.current, 0, 1);
        state.idleLevel += (target - state.idleLevel) * Math.min(1, dt * 8);
        if (Math.abs(target - state.idleLevel) < 0.002) {
          state.idleLevel = target;
        }
      } else {
        const elapsed = nowMs() - state.lastActivityAt;
        if (elapsed > IDLE_GRACE_MS) {
          // Quadratic ease-in ramp from 0 -> 1 over ~12s
          const progress = clamp((elapsed - IDLE_GRACE_MS) / (IDLE_BUILD_SECONDS * 1000), 0, 1);
          const target = progress * progress * (3 - 2 * progress);
          state.idleLevel += (target - state.idleLevel) * Math.min(1, dt * 4);
        } else if (state.idleLevel > 0) {
          state.idleLevel = Math.max(0, state.idleLevel - dt * 0.65);
        }
      }

      // Gently damp mouse velocity each step
      state.mouseVx *= 0.86;
      state.mouseVy *= 0.86;
      writeIdleVar(state.idleLevel);
    },
    [writeIdleVar]
  );

  // Immediately reflect forcedIdleLevel changes on the DOM CSS variable (even before first rAF tick)
  useEffect(() => {
    if (!enabled) return;
    if (typeof forcedIdleLevel === 'number') {
      const clamped = clamp(forcedIdleLevel, 0, 1);
      activityRef.current.idleLevel = clamped;
      writeIdleVar(clamped);
    } else {
      writeIdleVar(activityRef.current.idleLevel);
    }
  }, [enabled, forcedIdleLevel, writeIdleVar]);

  useEffect(() => {
    if (!enabled || typeof window === 'undefined') return;

    const pushBurst = (x: number, y: number, kind: 'click' | 'type') => {
      const bursts = activityRef.current.bursts;
      bursts.push({ x, y, kind, createdAt: nowMs() });
      if (bursts.length > MAX_BURSTS) {
        bursts.splice(0, bursts.length - MAX_BURSTS);
      }
    };

    const handleMouseMove = (e: MouseEvent) => {
      const el = containerRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const nx = e.clientX - rect.left;
      const ny = e.clientY - rect.top;
      const inside = nx >= 0 && ny >= 0 && nx <= rect.width && ny <= rect.height;
      const state = activityRef.current;

      if (state.mouseInside && inside) {
        const dvx = nx - state.mouseX;
        const dvy = ny - state.mouseY;
        state.mouseVx = state.mouseVx * 0.45 + dvx * 0.55;
        state.mouseVy = state.mouseVy * 0.45 + dvy * 0.55;
        const speed = Math.hypot(dvx, dvy);
        if (speed > 4) {
          state.lastActivityAt = nowMs();
          if (typeof forcedRef.current !== 'number') {
            state.idleLevel = Math.max(0, state.idleLevel - 0.015);
            writeIdleVar(state.idleLevel);
          }
        }
      }

      state.mouseX = nx;
      state.mouseY = ny;
      state.mouseInside = inside;
    };

    const handleMouseLeave = () => {
      activityRef.current.mouseInside = false;
    };

    const handleMouseDown = (e: MouseEvent) => {
      const el = containerRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      const state = activityRef.current;
      state.lastActivityAt = nowMs();
      if (typeof forcedRef.current !== 'number') {
        state.idleLevel = Math.max(0, state.idleLevel - 0.25);
        writeIdleVar(state.idleLevel);
      }
      if (x >= -20 && y >= -20 && x <= rect.width + 20 && y <= rect.height + 20) {
        pushBurst(clamp(x, 0, rect.width || 300), clamp(y, 0, rect.height || 200), 'click');
      }
    };

    const handleKeyDown = () => {
      // Strictly privacy-safe: never inspect event.key, event.code, or target.value
      const el = containerRef.current;
      const state = activityRef.current;
      state.lastActivityAt = nowMs();
      if (typeof forcedRef.current !== 'number') {
        state.idleLevel = Math.max(0, state.idleLevel - 0.18);
        writeIdleVar(state.idleLevel);
      }
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const w = rect.width || 300;
      const h = rect.height || 200;
      let bx = Math.random() * w;
      let by = Math.random() * Math.min(h * 0.55, 160);
      const active = document.activeElement as HTMLElement | null;
      if (active && typeof active.getBoundingClientRect === 'function' && active !== document.body) {
        const aRect = active.getBoundingClientRect();
        const cx = aRect.left + aRect.width * 0.5 - rect.left;
        const cy = aRect.top + aRect.height * 0.5 - rect.top;
        if (cx >= 0 && cy >= 0 && cx <= w && cy <= h) {
          bx = cx + (Math.random() - 0.5) * Math.min(80, aRect.width * 0.6);
          by = cy;
        }
      }
      pushBurst(clamp(bx, 0, w), clamp(by, 0, h), 'type');
    };

    const handleWheel = () => {
      const state = activityRef.current;
      state.lastActivityAt = nowMs();
      if (typeof forcedRef.current !== 'number') {
        state.idleLevel = Math.max(0, state.idleLevel - 0.08);
        writeIdleVar(state.idleLevel);
      }
    };

    const handleVisibilityChange = () => {
      if (!document.hidden && typeof forcedRef.current !== 'number') {
        const state = activityRef.current;
        state.lastActivityAt = nowMs();
        state.idleLevel = 0;
        writeIdleVar(0);
      }
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    document.addEventListener('mouseleave', handleMouseLeave, { passive: true });
    window.addEventListener('mousedown', handleMouseDown, { passive: true });
    window.addEventListener('keydown', handleKeyDown, { passive: true });
    window.addEventListener('wheel', handleWheel, { passive: true });
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      document.removeEventListener('mouseleave', handleMouseLeave);
      window.removeEventListener('mousedown', handleMouseDown);
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('wheel', handleWheel);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [enabled, containerRef, writeIdleVar]);

  return { activityRef, advanceIdle };
}
