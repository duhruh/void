import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  ALABASTER_LIGHT_TOKENS,
  AMBIENT_STATE_META,
  AMBIENT_STATE_PRIORITY,
  OBSIDIAN_DARK_TOKENS,
  VOID_AMBIENT_STATES,
  getAmbientStateAttributes,
  getAmbientStateLabel,
  isValidAmbientState,
  resolveAmbientState,
  resolveCanvasSurface,
  resolveCustomAccent,
  resolveElevatedSurface,
  resolveHighestAmbientState,
  resolveOnSurfaceColor,
} from './ambientState';

const INDEX_CSS_PATH = path.resolve(__dirname, '../index.css');
const indexCss = fs.readFileSync(INDEX_CSS_PATH, 'utf-8');

describe('ambientState helpers', () => {
  it('exposes all five RFC 0002 ambient states in priority order', () => {
    expect(VOID_AMBIENT_STATES).toEqual([
      'idle',
      'ai-active',
      'agent-lease',
      'firewall-alert',
      'verified-ready',
    ]);
    expect(AMBIENT_STATE_PRIORITY).toEqual([
      'firewall-alert',
      'ai-active',
      'agent-lease',
      'verified-ready',
      'idle',
    ]);
  });

  it('defaults to idle with zero decorative glow', () => {
    expect(resolveAmbientState()).toBe('idle');
    expect(resolveAmbientState({})).toBe('idle');
    expect(AMBIENT_STATE_META.idle.hasGlow).toBe(false);
    expect(getAmbientStateAttributes('idle')).toEqual({
      'data-ambient-state': 'idle',
    });
    expect(getAmbientStateLabel('idle')).toBe('Secured');
  });

  it('resolves priority strictly: firewall-alert > ai-active > agent-lease > verified-ready > idle', () => {
    expect(
      resolveAmbientState({
        firewallAlert: true,
        aiActive: true,
        hasAgentLease: true,
        activeAgentLeaseCount: 3,
        verifiedReady: true,
      })
    ).toBe('firewall-alert');

    expect(
      resolveAmbientState({
        aiActive: true,
        hasAgentLease: true,
        activeAgentLeaseCount: 2,
        verifiedReady: true,
      })
    ).toBe('ai-active');

    expect(
      resolveAmbientState({
        hasAgentLease: true,
        verifiedReady: true,
      })
    ).toBe('agent-lease');

    expect(
      resolveAmbientState({
        activeAgentLeaseCount: 1,
        verifiedReady: true,
      })
    ).toBe('agent-lease');

    expect(
      resolveAmbientState({
        activeAgentLeaseCount: 0,
        verifiedReady: true,
      })
    ).toBe('verified-ready');

    expect(
      resolveAmbientState({
        activeAgentLeaseCount: 0,
      })
    ).toBe('idle');
  });

  it('picks the highest-priority state from an arbitrary list and ignores invalid entries', () => {
    expect(resolveHighestAmbientState([])).toBe('idle');
    expect(resolveHighestAmbientState([null, undefined, 'verified-ready'])).toBe('verified-ready');
    expect(resolveHighestAmbientState(['verified-ready', 'agent-lease', 'idle'])).toBe(
      'agent-lease'
    );
    expect(resolveHighestAmbientState(['agent-lease', 'ai-active'])).toBe('ai-active');
    expect(resolveHighestAmbientState(['ai-active', 'firewall-alert', 'agent-lease'])).toBe(
      'firewall-alert'
    );
    expect(isValidAmbientState('ai-active')).toBe(true);
    expect(isValidAmbientState('invalid-state')).toBe(false);
    expect(isValidAmbientState(null)).toBe(false);
  });

  it('preserves custom HSL and hex seed accents while upgrading untouched defaults', () => {
    expect(resolveCustomAccent('hsl(198, 93%, 60%)', undefined, true)).toBe(
      'hsl(198, 93%, 60%)'
    );
    expect(resolveCustomAccent('hsl(262, 83%, 58%)', '#6750A4', false)).toBe(
      'hsl(262, 83%, 58%)'
    );
    expect(resolveCustomAccent('#6750A4', '#0EA5E9', false)).toBe('#0EA5E9');
    expect(resolveCustomAccent(undefined, undefined, true)).toBe(OBSIDIAN_DARK_TOKENS.primary);
    expect(resolveCustomAccent(undefined, undefined, false)).toBe(ALABASTER_LIGHT_TOKENS.primary);
  });

  it('upgrades legacy default surfaces to Obsidian Dark / Alabaster Light while keeping custom surfaces', () => {
    expect(resolveCanvasSurface(undefined, true)).toBe('#0B0A10');
    expect(resolveCanvasSurface('#141218', true)).toBe('#0B0A10');
    expect(resolveCanvasSurface(undefined, false)).toBe('#FAF9FD');
    expect(resolveCanvasSurface('#FEF7FF', false)).toBe('#FAF9FD');
    expect(resolveCanvasSurface('#FDF7FF', false)).toBe('#FAF9FD');
    expect(resolveCanvasSurface('#08070D', true)).toBe('#08070D');

    expect(resolveElevatedSurface('#141218', true)).toBe('#111018');
    expect(resolveElevatedSurface('#FEF7FF', false)).toBe('#F4F1FA');
    expect(resolveOnSurfaceColor('#E6E1E5', true)).toBe('#F2EFF9');
    expect(resolveOnSurfaceColor('#1D1B20', false)).toBe('#171426');
    expect(resolveOnSurfaceColor('#FFFFFF', true)).toBe('#FFFFFF');
  });
});

describe('Obsidian & Spectral Light CSS tokens (src/renderer/index.css)', () => {
  it('defines Obsidian Dark and Alabaster Light canvas/surface tokens and calm titlebar tokens', () => {
    // Obsidian Dark
    expect(indexCss).toContain('#0B0A10');
    expect(indexCss).toContain('#111018');
    // Alabaster Light
    expect(indexCss).toContain('#FAF9FD');
    expect(indexCss).toContain('#F4F1FA');
    // Calm neutral titlebar tokens
    expect(indexCss).toContain('--color-titlebar-text: #E2E8F0;');
    expect(indexCss).toContain('--color-titlebar-text: #1E1B2E;');
  });

  it('preserves customizable HSL seed accent hook', () => {
    expect(indexCss).toContain('var(--color-accent-seed, #B599FF)');
    expect(indexCss).toContain('var(--color-accent-seed, #6D28D9)');
  });

  it('defines Specular Edge, Spectral Signature, Silver Core Mist, Alert Amber-Coral, and Verified Emerald tokens', () => {
    // Specular Edge
    expect(indexCss).toContain('--specular-edge: rgba(255, 255, 255, 0.08);');
    expect(indexCss).toContain('--specular-edge: rgba(74, 59, 117, 0.16);');
    expect(indexCss).toContain('.specular-edge');

    // Spectral Signature dark & light stops
    for (const stop of ['#7C3AED', '#B599FF', '#38BDF8', '#3CD3C1']) {
      expect(indexCss).toContain(stop);
    }
    for (const stop of ['#5B21B6', '#0284C7', '#0D9488']) {
      expect(indexCss).toContain(stop);
    }

    // Silver Core Mist stops (dark & light)
    for (const stop of ['#F8FAFC', '#CBD5E1', '#64748B', '#020105', '#070510']) {
      expect(indexCss).toContain(stop);
    }

    // Alert / Firewall Amber-Coral stops (dark & light)
    for (const stop of ['#F59E0B', '#FB7185', '#D97706', '#E11D48']) {
      expect(indexCss).toContain(stop);
    }

    // Verified / Ready Emerald (scoped to badges/checkmarks)
    expect(indexCss).toContain('--color-verified: #34D399;');
    expect(indexCss).toContain('--color-verified: #059669;');
    expect(indexCss).toContain('.verified-badge');
  });

  it('implements all five ambient glow states and zero-green Gravitational Lock exhale wave', () => {
    for (const state of VOID_AMBIENT_STATES) {
      expect(indexCss).toContain(`[data-ambient-state="${state}"]`);
    }

    // Ensure idle state enforces zero permanent decorative glow and disables entry animation replay
    const idleRuleMatch = indexCss.match(
      /\[data-ambient-state="idle"\]\s+\.ambient-surface[\s\S]*?\}/
    );
    expect(idleRuleMatch).not.toBeNull();
    expect(idleRuleMatch?.[0]).toContain('var(--specular-edge-highlight)');
    expect(idleRuleMatch?.[0]).toContain('animation: none;');

    const firewallRuleMatch = indexCss.match(
      /\[data-ambient-state="firewall-alert"\]\s+\.ambient-surface[\s\S]*?\}/
    );
    expect(firewallRuleMatch).not.toBeNull();
    expect(firewallRuleMatch?.[0]).toContain('animation: none;');

    // Ensure conditional error shake remains active on ambient surfaces
    expect(indexCss).toContain('.ambient-surface[data-ambient-state].animate-shake');

    // Ensure Gravitational Lock exhale stays silver-violet (#E2E8F0 -> #B599FF -> #7C3AED) with zero green
    const lockBlockMatch = indexCss.match(/@keyframes ambientGravitationalLock\s*\{[\s\S]*?\n\}/);
    expect(lockBlockMatch).not.toBeNull();
    const lockBlock = lockBlockMatch?.[0] ?? '';
    expect(lockBlock).toContain('rgba(226, 232, 240'); // #E2E8F0
    expect(lockBlock).toContain('rgba(181, 153, 255'); // #B599FF
    expect(lockBlock).toContain('rgba(124, 58, 237'); // #7C3AED
    expect(lockBlock).not.toMatch(/34D399|059669|52,\s*211,\s*153|5,\s*150,\s*105/i);
  });

  it('keeps animate-fade-in decoupled from ambient-surface in QuickAccess and GatekeeperPopup', () => {
    for (const relPath of [
      '../components/QuickAccess.tsx',
      '../components/GatekeeperPopup.tsx',
    ]) {
      const src = fs.readFileSync(path.resolve(__dirname, relPath), 'utf8');
      const paperBlocks = src.match(/<Paper[\s\S]*?>/g) ?? [];
      const ambientPapers = paperBlocks.filter((tag) => tag.includes('ambient-surface'));
      expect(ambientPapers.length).toBeGreaterThan(0);
      for (const tag of ambientPapers) {
        expect(tag).not.toContain('animate-fade-in');
      }
    }
  });

  it('respects prefers-reduced-motion for ambient animations and preserves legacy logo classes', () => {
    const reducedMotionIdx = indexCss.indexOf('@media (prefers-reduced-motion: reduce)');
    expect(reducedMotionIdx).toBeGreaterThan(-1);
    const reducedBlock = indexCss.slice(reducedMotionIdx);
    expect(reducedBlock).toContain('.ambient-surface');
    expect(reducedBlock).toContain('.gravitational-lock-pulse');
    expect(reducedBlock).toContain('[data-ambient-state="ai-active"]');
    expect(reducedBlock).toContain('[data-ambient-state="verified-ready"]');

    // Legacy classes used by VoidAnimatedLogo.tsx & UpdateSplash.tsx must remain intact
    for (const cls of [
      '.void-logo-stage',
      '.void-logo-halo',
      '.void-logo-ring',
      '.void-logo-indeterminate',
      '.void-splash-card',
      '.void-splash-shimmer',
      '.void-progress-active-bar',
    ]) {
      expect(indexCss).toContain(cls);
    }
  });

  it('defines semantic 3-pane surface tokens for both themes and removes hardcoded light overlays from Dashboard', () => {
    for (const token of ['--color-pane-folders', '--color-pane-list', '--color-pane-detail']) {
      expect(indexCss).toContain(token);
    }
    const dashboardPath = path.resolve(__dirname, '../components/Dashboard.tsx');
    const dashboardSrc = fs.readFileSync(dashboardPath, 'utf8');
    expect(dashboardSrc).not.toContain('rgba(254, 247, 255');
    expect(dashboardSrc).toContain('var(--color-pane-folders)');
    expect(dashboardSrc).toContain('var(--color-pane-list)');
    expect(dashboardSrc).toContain('var(--color-pane-detail)');

    const devViewPath = path.resolve(__dirname, '../components/DeveloperView.tsx');
    const devViewSrc = fs.readFileSync(devViewPath, 'utf8');
    expect(devViewSrc).not.toContain('rgba(254, 247, 255');
    expect(devViewSrc).toContain('var(--color-pane-folders)');
  });
});
