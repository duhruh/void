export type VoidSingularityVariant =
  | 'aurora-tide'
  | 'gravitational-pull'
  | 'singularity-pulse'
  | 'dual-phase-plasma'
  | 'standing-wave'
  | 'horizon-progress';

export type VoidMotionSpeed = 'calm' | 'crisp' | 'hyper';

export type VoidMotionTone = 'spectral' | 'alert';

export interface VoidSingularityProps {
  variant: VoidSingularityVariant;
  /** Rendered square size in px (supports crisp rendering down to 16px). Default: 32. */
  size?: number;
  /** Motion cadence preset. Default: 'crisp'. */
  speed?: VoidMotionSpeed;
  /** Palette tone; black-hole mark stays spectral/silver (never green). Default: 'spectral'. */
  tone?: VoidMotionTone;
  /** Normalized progress in 0..1 for 'horizon-progress' (triggers Gravitational Lock at 1). */
  progress?: number;
  /** Optional accessible label. When provided, sets role="img" and aria-label. */
  label?: string;
  /** Theme polarity for contrast tuning. Default: true (Obsidian Dark). */
  isDarkMode?: boolean;
  className?: string;
  style?: React.CSSProperties;
}

export interface VoidLockupProps {
  /** 'integrated' renders V[◉]ID (default); 'horizontal' renders [◉] VOID. */
  variant?: 'integrated' | 'horizontal';
  /** Enables continuous Aurora Tide wave (and whisper-subtle Silver Core Mist breath). Default: false. */
  animated?: boolean;
  /** Rests in calm neutral silver-white when idle (unless active is true). Default: false. */
  adaptive?: boolean;
  /** True when AI / Broker is active; ignites spectral wave when adaptive is enabled. Default: false. */
  active?: boolean;
  /** Optical ratio of black-hole diameter to letter cap height. Default: 1.10. */
  ratio?: number;
  /** Rendered height in px. Default: 32. */
  height?: number;
  /** Theme polarity for contrast tuning. Default: true (Obsidian Dark). */
  isDarkMode?: boolean;
  /** Motion cadence preset. Default: 'crisp'. */
  speed?: VoidMotionSpeed;
  /** Optional accessible label. When provided, sets role="img" and aria-label. */
  label?: string;
  className?: string;
  style?: React.CSSProperties;
  onClick?: React.MouseEventHandler<HTMLElement>;
}
