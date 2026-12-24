import { useMemo } from 'react';

export type VoidAmbientState =
  | 'idle'
  | 'ai-active'
  | 'agent-lease'
  | 'firewall-alert'
  | 'verified-ready';

export const VOID_AMBIENT_STATES: readonly VoidAmbientState[] = [
  'idle',
  'ai-active',
  'agent-lease',
  'firewall-alert',
  'verified-ready',
] as const;

/**
 * Highest-to-lowest priority order for resolving competing system signals.
 * Safety/firewall alerts always win over active AI or lease indicators.
 */
export const AMBIENT_STATE_PRIORITY: readonly VoidAmbientState[] = [
  'firewall-alert',
  'ai-active',
  'agent-lease',
  'verified-ready',
  'idle',
] as const;

export interface AmbientStateMeta {
  state: VoidAmbientState;
  label: string;
  description: string;
  priority: number;
  hasGlow: boolean;
}

export const AMBIENT_STATE_META: Record<VoidAmbientState, AmbientStateMeta> = {
  idle: {
    state: 'idle',
    label: 'Secured',
    description: 'Calm obsidian/alabaster glass with specular edge and zero decorative glow.',
    priority: 0,
    hasGlow: false,
  },
  'verified-ready': {
    state: 'verified-ready',
    label: 'Verified',
    description: 'Gravitational Lock transition settling cleanly back to calm idle.',
    priority: 1,
    hasGlow: true,
  },
  'agent-lease': {
    state: 'agent-lease',
    label: 'Agent Lease Active',
    description: 'Quiet breathing cyan-emerald edge indicator for active scoped agent leases.',
    priority: 2,
    hasGlow: true,
  },
  'ai-active': {
    state: 'ai-active',
    label: 'AI Active',
    description: 'Soft iridescent spectral halo bloom during local AI parsing or generation.',
    priority: 3,
    hasGlow: true,
  },
  'firewall-alert': {
    state: 'firewall-alert',
    label: 'Firewall Warning',
    description: 'Warm amber-coral refraction glow framing privacy intercept or risk consent cards.',
    priority: 4,
    hasGlow: true,
  },
};

export interface AmbientStateSignals {
  firewallAlert?: boolean;
  aiActive?: boolean;
  hasAgentLease?: boolean;
  activeAgentLeaseCount?: number;
  verifiedReady?: boolean;
}

/**
 * Obsidian Dark (default) and Alabaster Light canonical palette tokens (RFC 0002 §5.1).
 */
export const OBSIDIAN_DARK_TOKENS = {
  canvas: '#0B0A10',
  surface: '#111018',
  surfaceElevated: '#161420',
  surfaceVariant: '#1C1A26',
  onSurface: '#F2EFF9',
  onSurfaceVariant: 'rgba(226, 220, 242, 0.72)',
  primary: '#B599FF',
  titlebarText: '#E2E8F0',
  specularEdge: 'rgba(255, 255, 255, 0.08)',
  spectral: ['#7C3AED', '#B599FF', '#38BDF8', '#3CD3C1'] as const,
  silverCoreMist: ['#F8FAFC', '#CBD5E1', '#64748B', '#020105'] as const,
  alert: ['#F59E0B', '#FB7185'] as const,
  verifiedBadge: '#34D399',
} as const;

export const ALABASTER_LIGHT_TOKENS = {
  canvas: '#FAF9FD',
  surface: '#FAF9FD',
  surfaceElevated: '#FFFFFF',
  surfaceVariant: '#F4F1FA',
  onSurface: '#171426',
  onSurfaceVariant: 'rgba(34, 27, 58, 0.72)',
  primary: '#6D28D9',
  titlebarText: '#1E1B2E',
  specularEdge: 'rgba(74, 59, 117, 0.16)',
  spectral: ['#5B21B6', '#7C3AED', '#0284C7', '#0D9488'] as const,
  silverCoreMist: ['#F8FAFC', '#CBD5E1', '#64748B', '#070510'] as const,
  alert: ['#D97706', '#E11D48'] as const,
  verifiedBadge: '#059669',
} as const;

const LEGACY_DEFAULT_SURFACES = new Set(['#141218', '#FEF7FF', '#FDF7FF']);
const LEGACY_DEFAULT_ON_SURFACES = new Set(['#E6E1E5', '#1D1B20']);

export function isValidAmbientState(value: unknown): value is VoidAmbientState {
  return (
    typeof value === 'string' &&
    (VOID_AMBIENT_STATES as readonly string[]).includes(value)
  );
}

/**
 * Resolve the single highest-priority ambient state from concurrent UI/security signals.
 */
export function resolveAmbientState(signals: AmbientStateSignals = {}): VoidAmbientState {
  if (signals.firewallAlert) {
    return 'firewall-alert';
  }
  if (signals.aiActive) {
    return 'ai-active';
  }
  if (signals.hasAgentLease || (typeof signals.activeAgentLeaseCount === 'number' && signals.activeAgentLeaseCount > 0)) {
    return 'agent-lease';
  }
  if (signals.verifiedReady) {
    return 'verified-ready';
  }
  return 'idle';
}

/**
 * Pick the highest-priority ambient state from a list of candidate states.
 */
export function resolveHighestAmbientState(
  states: ReadonlyArray<VoidAmbientState | null | undefined>
): VoidAmbientState {
  let winner: VoidAmbientState = 'idle';
  let bestPriority = AMBIENT_STATE_META.idle.priority;

  for (const state of states) {
    if (!state || !isValidAmbientState(state)) continue;
    const priority = AMBIENT_STATE_META[state].priority;
    if (priority > bestPriority) {
      winner = state;
      bestPriority = priority;
    }
  }

  return winner;
}

export function getAmbientStateLabel(state: VoidAmbientState): string {
  return AMBIENT_STATE_META[state].label;
}

export function getAmbientStateAttributes(state: VoidAmbientState): {
  'data-ambient-state': VoidAmbientState;
} {
  return {
    'data-ambient-state': state,
  };
}

/**
 * Resolve the effective primary accent while preserving any custom user HSL or hex seed color.
 */
export function resolveCustomAccent(
  seedColor: string | undefined,
  tokenPrimary: string | undefined,
  isDarkMode: boolean
): string {
  const palette = isDarkMode ? OBSIDIAN_DARK_TOKENS : ALABASTER_LIGHT_TOKENS;
  const trimmedToken = tokenPrimary?.trim();
  const trimmedSeed = seedColor?.trim();

  if (trimmedToken && trimmedToken !== '#D0BCFF' && trimmedToken !== '#6750A4') {
    return trimmedToken;
  }
  if (trimmedSeed && trimmedSeed !== '#D0BCFF' && trimmedSeed !== '#6750A4') {
    return trimmedSeed;
  }
  return trimmedToken || palette.primary;
}

/**
 * Resolve canvas surface color, upgrading untouched legacy Material defaults to
 * Obsidian Dark (#0B0A10) or Alabaster Light (#FAF9FD) while honoring explicit custom surfaces.
 */
export function resolveCanvasSurface(
  tokenSurface: string | undefined,
  isDarkMode: boolean
): string {
  const palette = isDarkMode ? OBSIDIAN_DARK_TOKENS : ALABASTER_LIGHT_TOKENS;
  const trimmed = tokenSurface?.trim();
  if (!trimmed || LEGACY_DEFAULT_SURFACES.has(trimmed.toUpperCase())) {
    return palette.canvas;
  }
  return trimmed;
}

/**
 * Resolve elevated/paper surface color, upgrading untouched legacy Material defaults to
 * Obsidian Dark (#111018) or Alabaster Light (#F4F1FA).
 */
export function resolveElevatedSurface(
  tokenSurface: string | undefined,
  isDarkMode: boolean
): string {
  const trimmed = tokenSurface?.trim();
  if (!trimmed || LEGACY_DEFAULT_SURFACES.has(trimmed.toUpperCase())) {
    return isDarkMode ? OBSIDIAN_DARK_TOKENS.surface : ALABASTER_LIGHT_TOKENS.surfaceVariant;
  }
  return trimmed;
}

/**
 * Resolve foreground text color, upgrading untouched legacy Material defaults to
 * Obsidian Dark / Alabaster Light high-contrast ink.
 */
export function resolveOnSurfaceColor(
  tokenOnSurface: string | undefined,
  isDarkMode: boolean
): string {
  const palette = isDarkMode ? OBSIDIAN_DARK_TOKENS : ALABASTER_LIGHT_TOKENS;
  const trimmed = tokenOnSurface?.trim();
  if (!trimmed || LEGACY_DEFAULT_ON_SURFACES.has(trimmed.toUpperCase())) {
    return palette.onSurface;
  }
  return trimmed;
}

export interface UseAmbientStateResult {
  state: VoidAmbientState;
  label: string;
  hasGlow: boolean;
  attributes: {
    'data-ambient-state': VoidAmbientState;
  };
}

/**
 * React hook returning the resolved ambient state and ready-to-spread DOM attributes.
 */
export function useAmbientState(signals: AmbientStateSignals = {}): UseAmbientStateResult {
  const { firewallAlert, aiActive, hasAgentLease, activeAgentLeaseCount, verifiedReady } = signals;

  return useMemo(() => {
    const state = resolveAmbientState({
      firewallAlert,
      aiActive,
      hasAgentLease,
      activeAgentLeaseCount,
      verifiedReady,
    });
    const meta = AMBIENT_STATE_META[state];
    return {
      state,
      label: meta.label,
      hasGlow: meta.hasGlow,
      attributes: getAmbientStateAttributes(state),
    };
  }, [firewallAlert, aiActive, hasAgentLease, activeAgentLeaseCount, verifiedReady]);
}
