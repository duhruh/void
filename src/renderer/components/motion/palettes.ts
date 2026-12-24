import type { VoidMotionSpeed, VoidMotionTone } from './types';

export interface VoidSpeedPreset {
  rate: number;
  durMult: number;
}

export const VOID_SPEED_PRESETS: Record<VoidMotionSpeed, VoidSpeedPreset> = {
  calm: { rate: 0.65, durMult: 1.54 },
  crisp: { rate: 1.0, durMult: 1.0 },
  hyper: { rate: 1.55, durMult: 0.64 },
};

export interface VoidPalette {
  /** 5-stop Aurora Tide horizontal sweep gradient */
  tide: [string, string, string, string, string];
  /** 4-stop primary Photon Ring gradient */
  spectral: [string, string, string, string];
  /** 3-stop secondary ring / wave gradient */
  triad: [string, string, string];
  /** Crest sheen highlight for Aurora Tide */
  crestPeak: string;
  crestTail: string;
  /** Dual-phase plasma CW crest */
  plasmaCrest: [string, string, string];
  /** Dual-phase plasma CCW wake */
  plasmaWake: [string, string];
  /** Exhale wave (silver-violet; never green) */
  exhale: [string, string, string];
  /** Pulse exhale wave (lavender-violet -> silver; never green) */
  pulseExhale: [string, string, string];
  /** Pure radial Silver Core Mist edge stop */
  abyssCore: string;
  abyssMid: string;
  abyssRim: string;
  /** Neutral idle color when adaptive && !active */
  neutralInk: string;
  neutralRing: string;
  neutralTrack: string;
}

export function getVoidPalette(isDarkMode: boolean, tone: VoidMotionTone): VoidPalette {
  if (tone === 'alert') {
    if (isDarkMode) {
      return {
        tide: ['#F59E0B', '#FBBF24', '#FEF3C7', '#FB7185', '#F43F5E'],
        spectral: ['#F59E0B', '#FBBF24', '#FB7185', '#F43F5E'],
        triad: ['#F59E0B', '#FBBF24', '#FB7185'],
        crestPeak: '#FFFBEB',
        crestTail: '#FB7185',
        plasmaCrest: ['#FB7185', '#FBBF24', '#FFFBEB'],
        plasmaWake: ['#FDE68A', '#F59E0B'],
        exhale: ['#FEF3C7', '#F59E0B', '#FB7185'],
        pulseExhale: ['#FBBF24', '#F59E0B', '#FB7185'],
        abyssCore: '#050203',
        abyssMid: '#1C0D0A',
        abyssRim: '#F59E0B',
        neutralInk: '#E2E8F0',
        neutralRing: '#94A3B8',
        neutralTrack: '#94A3B8',
      };
    }
    return {
      tide: ['#B45309', '#D97706', '#EA580C', '#E11D48', '#BE123C'],
      spectral: ['#B45309', '#D97706', '#E11D48', '#BE123C'],
      triad: ['#D97706', '#EA580C', '#E11D48'],
      crestPeak: '#FDE68A',
      crestTail: '#E11D48',
      plasmaCrest: ['#E11D48', '#F59E0B', '#FEF3C7'],
      plasmaWake: ['#FDBA74', '#B45309'],
      exhale: ['#FED7AA', '#EA580C', '#E11D48'],
      pulseExhale: ['#D97706', '#B45309', '#E11D48'],
      abyssCore: '#090404',
      abyssMid: '#24100C',
      abyssRim: '#D97706',
      neutralInk: '#1E1B2E',
      neutralRing: '#64748B',
      neutralTrack: '#64748B',
    };
  }

  if (isDarkMode) {
    return {
      tide: ['#7C3AED', '#B599FF', '#E0F2FE', '#38BDF8', '#3CD3C1'],
      spectral: ['#7C3AED', '#B599FF', '#38BDF8', '#3CD3C1'],
      triad: ['#B599FF', '#38BDF8', '#3CD3C1'],
      crestPeak: '#F0FDFA',
      crestTail: '#3CD3C1',
      plasmaCrest: ['#3CD3C1', '#67E8F9', '#FFFFFF'],
      plasmaWake: ['#C4B5FD', '#7C3AED'],
      exhale: ['#E2E8F0', '#B599FF', '#7C3AED'],
      pulseExhale: ['#B599FF', '#7C3AED', '#94A3B8'],
      abyssCore: '#020105',
      abyssMid: '#140D2E',
      abyssRim: '#38BDF8',
      neutralInk: '#E2E8F0',
      neutralRing: '#CBD5E1',
      neutralTrack: '#94A3B8',
    };
  }

  return {
    tide: ['#5B21B6', '#7C3AED', '#0284C7', '#0369A1', '#0D9488'],
    spectral: ['#5B21B6', '#7C3AED', '#0284C7', '#0D9488'],
    triad: ['#6D28D9', '#0284C7', '#0D9488'],
    crestPeak: '#7DD3FC',
    crestTail: '#0D9488',
    plasmaCrest: ['#0D9488', '#0284C7', '#E0F2FE'],
    plasmaWake: ['#8B5CF6', '#5B21B6'],
    exhale: ['#CBD5E1', '#6D28D9', '#5B21B6'],
    pulseExhale: ['#6D28D9', '#5B21B6', '#64748B'],
    abyssCore: '#070510',
    abyssMid: '#1A1138',
    abyssRim: '#0284C7',
    neutralInk: '#1E1B2E',
    neutralRing: '#475569',
    neutralTrack: '#64748B',
  };
}

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

export function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(1, value));
}

export function clampStop(value: number): string {
  return `${(Math.max(0.02, Math.min(0.98, value)) * 100).toFixed(1)}%`;
}
