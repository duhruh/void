import type { HolidayId } from './seasonalSchedule';

export type EdgeVariant =
  | 'frost-christmas'
  | 'frost-aurora'
  | 'frost-light'
  | 'champagne'
  | 'candlelight'
  | 'rose'
  | 'filigree'
  | 'emerald'
  | 'spring-blossom'
  | 'prism'
  | 'pastel'
  | 'botanical'
  | 'poppy'
  | 'juneteenth'
  | 'sunbeam'
  | 'independence'
  | 'copper'
  | 'autumn'
  | 'terracotta'
  | 'halloween'
  | 'veterans'
  | 'hearth';

export type ParticleKind =
  | 'snow'
  | 'aurora-snow'
  | 'light-snow'
  | 'champagne'
  | 'motes'
  | 'hearts'
  | 'stars'
  | 'clovers'
  | 'blossoms'
  | 'bubbles'
  | 'pastel-petals'
  | 'leaf-specks'
  | 'poppies'
  | 'sparks'
  | 'fireflies'
  | 'fireworks'
  | 'wisps'
  | 'autumn-leaves'
  | 'earth-motes'
  | 'halloween'
  | 'star-motes'
  | 'hearth-leaves';

export interface EdgePalette {
  corner: string;
  cornerSecondary: string;
  borderGlow: string;
  accent: string;
}

export interface SeasonalThemeSpec {
  id: HolidayId;
  edgeVariant: EdgeVariant;
  edgeDark: EdgePalette;
  edgeLight: EdgePalette;
  particleKind: ParticleKind;
  /** Baseline particle count for the full Dashboard window. */
  baseCount: number;
  speedMin: number;
  speedMax: number;
  sizeMin: number;
  sizeMax: number;
  opacityMin: number;
  opacityMax: number;
  darkColors: string[];
  lightColors: string[];
  /** Probability [0..1] for rare easter-egg particles (4-leaf clover, egg, confetti diamond, etc.). */
  rareChance?: number;
  /** Optional halo gradient tint passed to VoidAnimatedLogo on the Update Splash. */
  logoHaloColors?: {
    dark: [string, string];
    light: [string, string];
  };
}

export const SEASONAL_THEMES: Record<HolidayId, SeasonalThemeSpec> = {
  'new-years': {
    id: 'new-years',
    edgeVariant: 'champagne',
    edgeDark: {
      corner: 'rgba(246, 207, 114, 0.24)',
      cornerSecondary: 'rgba(244, 178, 198, 0.16)',
      borderGlow: 'rgba(246, 207, 114, 0.22)',
      accent: 'rgba(254, 240, 178, 0.72)',
    },
    edgeLight: {
      corner: 'rgba(212, 160, 48, 0.20)',
      cornerSecondary: 'rgba(190, 108, 134, 0.14)',
      borderGlow: 'rgba(196, 148, 42, 0.18)',
      accent: 'rgba(168, 118, 18, 0.62)',
    },
    particleKind: 'champagne',
    baseCount: 44,
    speedMin: 0.28,
    speedMax: 0.72,
    sizeMin: 2.2,
    sizeMax: 6.4,
    opacityMin: 0.26,
    opacityMax: 0.72,
    darkColors: ['#FDE68A', '#F5D076', '#E2E8F0', '#FBCFE8', '#FFFFFF'],
    lightColors: ['#C59326', '#D97706', '#64748B', '#BE185D', '#EAB308'],
    rareChance: 0.22,
    logoHaloColors: {
      dark: ['#F5D076', '#FBCFE8'],
      light: ['#C59326', '#BE185D'],
    },
  },
  'mlk-day': {
    id: 'mlk-day',
    edgeVariant: 'candlelight',
    edgeDark: {
      corner: 'rgba(245, 178, 82, 0.18)',
      cornerSecondary: 'rgba(217, 119, 6, 0.10)',
      borderGlow: 'rgba(245, 178, 82, 0.16)',
      accent: 'rgba(253, 224, 152, 0.42)',
    },
    edgeLight: {
      corner: 'rgba(217, 138, 36, 0.14)',
      cornerSecondary: 'rgba(180, 83, 9, 0.08)',
      borderGlow: 'rgba(196, 124, 30, 0.14)',
      accent: 'rgba(180, 100, 18, 0.40)',
    },
    particleKind: 'motes',
    baseCount: 24,
    speedMin: 0.14,
    speedMax: 0.34,
    sizeMin: 1.8,
    sizeMax: 4.5,
    opacityMin: 0.16,
    opacityMax: 0.48,
    darkColors: ['#FDE68A', '#F5B041', '#FFF3C4'],
    lightColors: ['#C8841E', '#D97706', '#A16207'],
    logoHaloColors: {
      dark: ['#F5B041', '#FDE68A'],
      light: ['#C8841E', '#EAB308'],
    },
  },
  'groundhog-day': {
    id: 'groundhog-day',
    edgeVariant: 'frost-light',
    edgeDark: {
      corner: 'rgba(186, 214, 240, 0.14)',
      cornerSecondary: 'rgba(100, 116, 139, 0.12)',
      borderGlow: 'rgba(186, 214, 240, 0.12)',
      accent: 'rgba(148, 163, 184, 0.34)',
    },
    edgeLight: {
      corner: 'rgba(125, 166, 204, 0.14)',
      cornerSecondary: 'rgba(100, 116, 139, 0.10)',
      borderGlow: 'rgba(125, 166, 204, 0.12)',
      accent: 'rgba(71, 85, 105, 0.30)',
    },
    particleKind: 'light-snow',
    baseCount: 20,
    speedMin: 0.24,
    speedMax: 0.62,
    sizeMin: 1.3,
    sizeMax: 3.2,
    opacityMin: 0.48,
    opacityMax: 0.78,
    darkColors: ['#FFFFFF', '#F0F9FF', '#E0F2FE'],
    lightColors: ['#FFFFFF', '#F0F9FF', '#E6F2FC'],
  },
  valentines: {
    id: 'valentines',
    edgeVariant: 'rose',
    edgeDark: {
      corner: 'rgba(244, 114, 182, 0.20)',
      cornerSecondary: 'rgba(251, 113, 133, 0.14)',
      borderGlow: 'rgba(244, 114, 182, 0.16)',
      accent: 'rgba(253, 164, 175, 0.45)',
    },
    edgeLight: {
      corner: 'rgba(236, 72, 153, 0.14)',
      cornerSecondary: 'rgba(244, 63, 94, 0.10)',
      borderGlow: 'rgba(236, 72, 153, 0.12)',
      accent: 'rgba(219, 39, 119, 0.38)',
    },
    particleKind: 'hearts',
    baseCount: 30,
    speedMin: 0.18,
    speedMax: 0.48,
    sizeMin: 4.5,
    sizeMax: 10.0,
    opacityMin: 0.16,
    opacityMax: 0.42,
    darkColors: ['#F9A8D4', '#FDA4AF', '#F472B6', '#FECDD3'],
    lightColors: ['#DB2777', '#E11D48', '#EC4899', '#F43F5E'],
    logoHaloColors: {
      dark: ['#F472B6', '#FDA4AF'],
      light: ['#DB2777', '#F43F5E'],
    },
  },
  'presidents-day': {
    id: 'presidents-day',
    edgeVariant: 'filigree',
    edgeDark: {
      corner: 'rgba(148, 163, 184, 0.18)',
      cornerSecondary: 'rgba(217, 176, 98, 0.16)',
      borderGlow: 'rgba(217, 176, 98, 0.16)',
      accent: 'rgba(217, 176, 98, 0.42)',
    },
    edgeLight: {
      corner: 'rgba(71, 85, 105, 0.12)',
      cornerSecondary: 'rgba(161, 120, 40, 0.14)',
      borderGlow: 'rgba(161, 120, 40, 0.14)',
      accent: 'rgba(140, 104, 34, 0.40)',
    },
    particleKind: 'stars',
    baseCount: 22,
    speedMin: 0.12,
    speedMax: 0.3,
    sizeMin: 2.0,
    sizeMax: 4.6,
    opacityMin: 0.16,
    opacityMax: 0.45,
    darkColors: ['#E5C178', '#CBD5E1', '#FDE68A'],
    lightColors: ['#9A7222', '#475569', '#B4882D'],
  },
  'st-patricks': {
    id: 'st-patricks',
    edgeVariant: 'emerald',
    edgeDark: {
      corner: 'rgba(52, 211, 153, 0.20)',
      cornerSecondary: 'rgba(16, 185, 129, 0.12)',
      borderGlow: 'rgba(52, 211, 153, 0.16)',
      accent: 'rgba(110, 231, 183, 0.45)',
    },
    edgeLight: {
      corner: 'rgba(16, 185, 129, 0.16)',
      cornerSecondary: 'rgba(5, 150, 105, 0.10)',
      borderGlow: 'rgba(16, 185, 129, 0.14)',
      accent: 'rgba(5, 150, 105, 0.42)',
    },
    particleKind: 'clovers',
    baseCount: 28,
    speedMin: 0.25,
    speedMax: 0.58,
    sizeMin: 5.5,
    sizeMax: 10.5,
    opacityMin: 0.2,
    opacityMax: 0.52,
    darkColors: ['#34D399', '#6EE7B7', '#10B981', '#A7F3D0'],
    lightColors: ['#059669', '#10B981', '#047857', '#16A34A'],
    rareChance: 1 / 15,
    logoHaloColors: {
      dark: ['#34D399', '#FDE68A'],
      light: ['#059669', '#10B981'],
    },
  },
  'spring-equinox': {
    id: 'spring-equinox',
    edgeVariant: 'spring-blossom',
    edgeDark: {
      corner: 'rgba(251, 207, 232, 0.18)',
      cornerSecondary: 'rgba(167, 243, 208, 0.14)',
      borderGlow: 'rgba(249, 168, 212, 0.14)',
      accent: 'rgba(252, 231, 243, 0.48)',
    },
    edgeLight: {
      corner: 'rgba(244, 114, 182, 0.14)',
      cornerSecondary: 'rgba(52, 211, 153, 0.12)',
      borderGlow: 'rgba(244, 114, 182, 0.12)',
      accent: 'rgba(236, 72, 153, 0.36)',
    },
    particleKind: 'blossoms',
    baseCount: 36,
    speedMin: 0.32,
    speedMax: 0.72,
    sizeMin: 4.0,
    sizeMax: 8.5,
    opacityMin: 0.22,
    opacityMax: 0.56,
    darkColors: ['#FBCFE8', '#F9A8D4', '#FFF1F2', '#FFE4E6'],
    lightColors: ['#EC4899', '#F472B6', '#FB7185', '#F9A8D4'],
    rareChance: 0.08,
    logoHaloColors: {
      dark: ['#F9A8D4', '#A7F3D0'],
      light: ['#EC4899', '#34D399'],
    },
  },
  'april-fools': {
    id: 'april-fools',
    edgeVariant: 'prism',
    edgeDark: {
      corner: 'rgba(167, 139, 250, 0.18)',
      cornerSecondary: 'rgba(56, 189, 248, 0.16)',
      borderGlow: 'rgba(244, 114, 182, 0.16)',
      accent: 'rgba(125, 211, 252, 0.48)',
    },
    edgeLight: {
      corner: 'rgba(139, 92, 246, 0.14)',
      cornerSecondary: 'rgba(14, 165, 233, 0.14)',
      borderGlow: 'rgba(236, 72, 153, 0.14)',
      accent: 'rgba(14, 165, 233, 0.38)',
    },
    particleKind: 'bubbles',
    baseCount: 28,
    speedMin: 0.25,
    speedMax: 0.62,
    sizeMin: 4.0,
    sizeMax: 11.5,
    opacityMin: 0.16,
    opacityMax: 0.42,
    darkColors: ['#A78BFA', '#38BDF8', '#F472B6', '#34D399', '#FDE047'],
    lightColors: ['#7C3AED', '#0284C7', '#DB2777', '#059669', '#CA8A04'],
  },
  easter: {
    id: 'easter',
    edgeVariant: 'pastel',
    edgeDark: {
      corner: 'rgba(196, 181, 253, 0.18)',
      cornerSecondary: 'rgba(254, 240, 138, 0.14)',
      borderGlow: 'rgba(167, 243, 208, 0.15)',
      accent: 'rgba(254, 240, 138, 0.42)',
    },
    edgeLight: {
      corner: 'rgba(167, 139, 250, 0.15)',
      cornerSecondary: 'rgba(250, 204, 21, 0.14)',
      borderGlow: 'rgba(52, 211, 153, 0.14)',
      accent: 'rgba(139, 92, 246, 0.36)',
    },
    particleKind: 'pastel-petals',
    baseCount: 32,
    speedMin: 0.24,
    speedMax: 0.58,
    sizeMin: 3.5,
    sizeMax: 8.5,
    opacityMin: 0.2,
    opacityMax: 0.5,
    darkColors: ['#DDD6FE', '#FEF08A', '#BBF7D0', '#FBCFE8', '#BAE6FD'],
    lightColors: ['#8B5CF6', '#D97706', '#10B981', '#EC4899', '#0EA5E9'],
    rareChance: 0.08,
    logoHaloColors: {
      dark: ['#DDD6FE', '#BBF7D0'],
      light: ['#8B5CF6', '#10B981'],
    },
  },
  'earth-day': {
    id: 'earth-day',
    edgeVariant: 'botanical',
    edgeDark: {
      corner: 'rgba(52, 211, 153, 0.18)',
      cornerSecondary: 'rgba(56, 189, 248, 0.14)',
      borderGlow: 'rgba(52, 211, 153, 0.14)',
      accent: 'rgba(74, 222, 128, 0.42)',
    },
    edgeLight: {
      corner: 'rgba(22, 163, 74, 0.15)',
      cornerSecondary: 'rgba(2, 132, 199, 0.12)',
      borderGlow: 'rgba(22, 163, 74, 0.12)',
      accent: 'rgba(21, 128, 61, 0.40)',
    },
    particleKind: 'leaf-specks',
    baseCount: 30,
    speedMin: 0.16,
    speedMax: 0.42,
    sizeMin: 2.0,
    sizeMax: 5.5,
    opacityMin: 0.18,
    opacityMax: 0.48,
    darkColors: ['#4ADE80', '#34D399', '#86EFAC', '#7DD3FC'],
    lightColors: ['#15803D', '#059669', '#0284C7', '#16A34A'],
    logoHaloColors: {
      dark: ['#38BDF8', '#4ADE80'],
      light: ['#0284C7', '#15803D'],
    },
  },
  'memorial-day': {
    id: 'memorial-day',
    edgeVariant: 'poppy',
    edgeDark: {
      corner: 'rgba(59, 130, 246, 0.14)',
      cornerSecondary: 'rgba(225, 29, 72, 0.16)',
      borderGlow: 'rgba(148, 163, 184, 0.14)',
      accent: 'rgba(244, 63, 94, 0.44)',
    },
    edgeLight: {
      corner: 'rgba(30, 58, 138, 0.12)',
      cornerSecondary: 'rgba(190, 18, 60, 0.14)',
      borderGlow: 'rgba(71, 85, 105, 0.12)',
      accent: 'rgba(190, 18, 60, 0.40)',
    },
    particleKind: 'poppies',
    baseCount: 22,
    speedMin: 0.22,
    speedMax: 0.48,
    sizeMin: 4.5,
    sizeMax: 8.5,
    opacityMin: 0.18,
    opacityMax: 0.46,
    darkColors: ['#F43F5E', '#E11D48', '#FDA4AF'],
    lightColors: ['#BE123C', '#E11D48', '#9F1239'],
  },
  juneteenth: {
    id: 'juneteenth',
    edgeVariant: 'juneteenth',
    edgeDark: {
      corner: 'rgba(225, 29, 72, 0.18)',
      cornerSecondary: 'rgba(16, 185, 129, 0.16)',
      borderGlow: 'rgba(250, 204, 21, 0.16)',
      accent: 'rgba(253, 224, 71, 0.50)',
    },
    edgeLight: {
      corner: 'rgba(190, 18, 60, 0.14)',
      cornerSecondary: 'rgba(5, 150, 105, 0.14)',
      borderGlow: 'rgba(202, 138, 4, 0.16)',
      accent: 'rgba(180, 120, 10, 0.44)',
    },
    particleKind: 'sparks',
    baseCount: 28,
    speedMin: 0.2,
    speedMax: 0.52,
    sizeMin: 1.8,
    sizeMax: 4.8,
    opacityMin: 0.2,
    opacityMax: 0.56,
    darkColors: ['#FDE047', '#F43F5E', '#34D399', '#FACC15'],
    lightColors: ['#B45309', '#BE123C', '#047857', '#CA8A04'],
    logoHaloColors: {
      dark: ['#F43F5E', '#FACC15'],
      light: ['#BE123C', '#059669'],
    },
  },
  'summer-solstice': {
    id: 'summer-solstice',
    edgeVariant: 'sunbeam',
    edgeDark: {
      corner: 'rgba(251, 191, 36, 0.18)',
      cornerSecondary: 'rgba(163, 230, 53, 0.10)',
      borderGlow: 'rgba(251, 191, 36, 0.14)',
      accent: 'rgba(254, 240, 138, 0.42)',
    },
    edgeLight: {
      corner: 'rgba(245, 158, 11, 0.18)',
      cornerSecondary: 'rgba(251, 191, 36, 0.12)',
      borderGlow: 'rgba(245, 158, 11, 0.14)',
      accent: 'rgba(217, 119, 6, 0.36)',
    },
    particleKind: 'fireflies',
    baseCount: 30,
    speedMin: 0.15,
    speedMax: 0.4,
    sizeMin: 2.0,
    sizeMax: 4.8,
    opacityMin: 0.14,
    opacityMax: 0.65,
    darkColors: ['#FEF08A', '#BEF264', '#FCD34D'],
    lightColors: ['#D97706', '#F59E0B', '#B45309'],
    logoHaloColors: {
      dark: ['#FCD34D', '#A3E635'],
      light: ['#F59E0B', '#FBBF24'],
    },
  },
  'independence-day': {
    id: 'independence-day',
    edgeVariant: 'independence',
    edgeDark: {
      corner: 'rgba(59, 130, 246, 0.22)',
      cornerSecondary: 'rgba(244, 63, 94, 0.15)',
      borderGlow: 'rgba(251, 191, 36, 0.18)',
      accent: 'rgba(254, 240, 138, 0.48)',
    },
    edgeLight: {
      corner: 'rgba(29, 78, 216, 0.14)',
      cornerSecondary: 'rgba(190, 18, 60, 0.12)',
      borderGlow: 'rgba(217, 119, 6, 0.14)',
      accent: 'rgba(180, 120, 18, 0.42)',
    },
    particleKind: 'fireworks',
    baseCount: 16,
    speedMin: 0.25,
    speedMax: 0.65,
    sizeMin: 1.8,
    sizeMax: 3.8,
    opacityMin: 0.2,
    opacityMax: 0.58,
    darkColors: ['#F43F5E', '#60A5FA', '#FFFFFF', '#FDE047'],
    lightColors: ['#BE123C', '#1D4ED8', '#D97706', '#64748B'],
    logoHaloColors: {
      dark: ['#60A5FA', '#F43F5E'],
      light: ['#1D4ED8', '#BE123C'],
    },
  },
  'labor-day': {
    id: 'labor-day',
    edgeVariant: 'copper',
    edgeDark: {
      corner: 'rgba(234, 138, 70, 0.18)',
      cornerSecondary: 'rgba(245, 194, 107, 0.12)',
      borderGlow: 'rgba(217, 119, 6, 0.16)',
      accent: 'rgba(251, 191, 36, 0.40)',
    },
    edgeLight: {
      corner: 'rgba(194, 102, 34, 0.14)',
      cornerSecondary: 'rgba(217, 155, 58, 0.10)',
      borderGlow: 'rgba(180, 83, 9, 0.14)',
      accent: 'rgba(161, 88, 22, 0.36)',
    },
    particleKind: 'wisps',
    baseCount: 24,
    speedMin: 0.18,
    speedMax: 0.42,
    sizeMin: 1.8,
    sizeMax: 4.8,
    opacityMin: 0.18,
    opacityMax: 0.48,
    darkColors: ['#FDBA74', '#FDE68A', '#F59E0B', '#FEF3C7'],
    lightColors: ['#B45309', '#C2410C', '#D97706', '#92400E'],
  },
  'fall-equinox': {
    id: 'fall-equinox',
    edgeVariant: 'autumn',
    edgeDark: {
      corner: 'rgba(234, 88, 12, 0.20)',
      cornerSecondary: 'rgba(185, 28, 28, 0.16)',
      borderGlow: 'rgba(217, 119, 6, 0.16)',
      accent: 'rgba(251, 146, 60, 0.44)',
    },
    edgeLight: {
      corner: 'rgba(194, 65, 12, 0.16)',
      cornerSecondary: 'rgba(153, 27, 27, 0.12)',
      borderGlow: 'rgba(180, 83, 9, 0.14)',
      accent: 'rgba(194, 65, 12, 0.42)',
    },
    particleKind: 'autumn-leaves',
    baseCount: 34,
    speedMin: 0.36,
    speedMax: 0.85,
    sizeMin: 5.5,
    sizeMax: 11.5,
    opacityMin: 0.24,
    opacityMax: 0.62,
    darkColors: ['#F97316', '#EF4444', '#F59E0B', '#D97706', '#FB923C'],
    lightColors: ['#C2410C', '#B91C1C', '#B45309', '#9A3412', '#D97706'],
    logoHaloColors: {
      dark: ['#F97316', '#F59E0B'],
      light: ['#C2410C', '#B45309'],
    },
  },
  'indigenous-peoples-day': {
    id: 'indigenous-peoples-day',
    edgeVariant: 'terracotta',
    edgeDark: {
      corner: 'rgba(217, 119, 68, 0.20)',
      cornerSecondary: 'rgba(45, 212, 191, 0.14)',
      borderGlow: 'rgba(217, 160, 74, 0.15)',
      accent: 'rgba(94, 234, 212, 0.38)',
    },
    edgeLight: {
      corner: 'rgba(180, 83, 44, 0.16)',
      cornerSecondary: 'rgba(13, 148, 136, 0.12)',
      borderGlow: 'rgba(180, 120, 38, 0.14)',
      accent: 'rgba(15, 118, 110, 0.36)',
    },
    particleKind: 'earth-motes',
    baseCount: 28,
    speedMin: 0.22,
    speedMax: 0.52,
    sizeMin: 2.2,
    sizeMax: 7.0,
    opacityMin: 0.2,
    opacityMax: 0.5,
    darkColors: ['#F59E0B', '#EA580C', '#5EEAD4', '#FDE68A'],
    lightColors: ['#B45309', '#9A3412', '#0F766E', '#C2410C'],
  },
  halloween: {
    id: 'halloween',
    edgeVariant: 'halloween',
    edgeDark: {
      corner: 'rgba(147, 51, 234, 0.22)',
      cornerSecondary: 'rgba(249, 115, 22, 0.20)',
      borderGlow: 'rgba(168, 85, 247, 0.18)',
      accent: 'rgba(226, 232, 240, 0.30)',
    },
    edgeLight: {
      corner: 'rgba(107, 33, 168, 0.16)',
      cornerSecondary: 'rgba(234, 88, 12, 0.14)',
      borderGlow: 'rgba(126, 34, 206, 0.14)',
      accent: 'rgba(71, 85, 105, 0.28)',
    },
    particleKind: 'halloween',
    baseCount: 30,
    speedMin: 0.24,
    speedMax: 0.62,
    sizeMin: 2.2,
    sizeMax: 5.5,
    opacityMin: 0.22,
    opacityMax: 0.62,
    darkColors: ['#FB923C', '#F97316', '#C084FC', '#FDE68A'],
    lightColors: ['#EA580C', '#7E22CE', '#C2410C', '#6B21A8'],
    rareChance: 0.14,
    logoHaloColors: {
      dark: ['#A855F7', '#F97316'],
      light: ['#7E22CE', '#EA580C'],
    },
  },
  'veterans-day': {
    id: 'veterans-day',
    edgeVariant: 'veterans',
    edgeDark: {
      corner: 'rgba(100, 116, 139, 0.20)',
      cornerSecondary: 'rgba(217, 176, 98, 0.16)',
      borderGlow: 'rgba(217, 176, 98, 0.16)',
      accent: 'rgba(229, 193, 120, 0.44)',
    },
    edgeLight: {
      corner: 'rgba(51, 65, 85, 0.14)',
      cornerSecondary: 'rgba(161, 120, 40, 0.14)',
      borderGlow: 'rgba(148, 114, 38, 0.14)',
      accent: 'rgba(140, 104, 34, 0.40)',
    },
    particleKind: 'star-motes',
    baseCount: 22,
    speedMin: 0.14,
    speedMax: 0.34,
    sizeMin: 1.8,
    sizeMax: 4.5,
    opacityMin: 0.16,
    opacityMax: 0.46,
    darkColors: ['#E5C178', '#CBD5E1', '#FDE68A'],
    lightColors: ['#9A7222', '#475569', '#B4882D'],
  },
  thanksgiving: {
    id: 'thanksgiving',
    edgeVariant: 'hearth',
    edgeDark: {
      corner: 'rgba(217, 119, 6, 0.22)',
      cornerSecondary: 'rgba(180, 83, 9, 0.16)',
      borderGlow: 'rgba(245, 158, 11, 0.18)',
      accent: 'rgba(253, 186, 116, 0.46)',
    },
    edgeLight: {
      corner: 'rgba(180, 83, 9, 0.16)',
      cornerSecondary: 'rgba(146, 64, 14, 0.12)',
      borderGlow: 'rgba(194, 102, 22, 0.14)',
      accent: 'rgba(154, 52, 18, 0.40)',
    },
    particleKind: 'hearth-leaves',
    baseCount: 30,
    speedMin: 0.26,
    speedMax: 0.62,
    sizeMin: 3.0,
    sizeMax: 9.5,
    opacityMin: 0.2,
    opacityMax: 0.56,
    darkColors: ['#F59E0B', '#FBBF24', '#EA580C', '#FDE68A', '#D97706'],
    lightColors: ['#B45309', '#9A3412', '#C2410C', '#92400E', '#D97706'],
    rareChance: 0.1,
    logoHaloColors: {
      dark: ['#F59E0B', '#EA580C'],
      light: ['#B45309', '#C2410C'],
    },
  },
  'winter-solstice': {
    id: 'winter-solstice',
    edgeVariant: 'frost-aurora',
    edgeDark: {
      corner: 'rgba(186, 230, 253, 0.18)',
      cornerSecondary: 'rgba(45, 212, 191, 0.14)',
      borderGlow: 'rgba(125, 211, 252, 0.15)',
      accent: 'rgba(224, 242, 254, 0.52)',
    },
    edgeLight: {
      corner: 'rgba(56, 189, 248, 0.14)',
      cornerSecondary: 'rgba(20, 184, 166, 0.12)',
      borderGlow: 'rgba(14, 165, 233, 0.14)',
      accent: 'rgba(2, 132, 199, 0.40)',
    },
    particleKind: 'aurora-snow',
    baseCount: 34,
    speedMin: 0.26,
    speedMax: 0.68,
    sizeMin: 1.3,
    sizeMax: 3.6,
    opacityMin: 0.55,
    opacityMax: 0.88,
    darkColors: ['#FFFFFF', '#F4FAFF', '#E0F2FE', '#CCFBF1'],
    lightColors: ['#FFFFFF', '#F4FAFF', '#E0F2FE', '#E6F4FE'],
    logoHaloColors: {
      dark: ['#38BDF8', '#2DD4BF'],
      light: ['#0284C7', '#0D9488'],
    },
  },
  christmas: {
    id: 'christmas',
    edgeVariant: 'frost-christmas',
    edgeDark: {
      corner: 'rgba(207, 236, 255, 0.22)',
      cornerSecondary: 'rgba(147, 210, 250, 0.16)',
      borderGlow: 'rgba(224, 242, 254, 0.20)',
      accent: 'rgba(240, 249, 255, 0.62)',
    },
    edgeLight: {
      corner: 'rgba(125, 190, 238, 0.20)',
      cornerSecondary: 'rgba(186, 224, 250, 0.16)',
      borderGlow: 'rgba(96, 165, 224, 0.18)',
      accent: 'rgba(56, 138, 204, 0.46)',
    },
    particleKind: 'snow',
    baseCount: 44,
    speedMin: 0.30,
    speedMax: 0.84,
    sizeMin: 1.3,
    sizeMax: 3.8,
    opacityMin: 0.62,
    opacityMax: 0.95,
    darkColors: ['#FFFFFF', '#F4FAFF', '#E6F4FE', '#FFFFFF'],
    lightColors: ['#FFFFFF', '#F4FAFF', '#E6F4FE', '#FFFFFF'],
    rareChance: 0.14,
    logoHaloColors: {
      dark: ['#BAE6FD', '#FDE68A'],
      light: ['#38BDF8', '#D97706'],
    },
  },
};
