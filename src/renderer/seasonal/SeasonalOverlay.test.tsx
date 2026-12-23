import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import SeasonalOverlay from './SeasonalOverlay';
import HolidayTesterDialog from './HolidayTesterDialog';
import * as frostRenderer from './frostRenderer';
import type { SeasonalSurface } from './SeasonalEdges';
import type { AppConfig } from '../../main/config';

function makeConfig(overrides: {
  seasonal_effects?: 'full' | 'subtle' | 'off';
  devEnabled?: boolean;
  preview_holiday?: string;
}): AppConfig {
  return {
    version: '1.0.0',
    application: {
      start_at_login: false,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 30,
      global_hotkey: 'CommandOrControl+Shift+P',
      show_dashboard_on_startup: true,
      shortcut_copy_password: 'Control+C',
      shortcut_copy_username: 'Alt+U',
      shortcut_copy_totp: 'Alt+O',
      shortcut_edit_secret: 'Alt+E',
      global_pwgen_hotkey: 'CommandOrControl+Shift+G',
      pwgen_arguments: '20',
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: true,
      default_store: 'root',
    },
    theme: {
      mode: 'dark',
      profile: 'custom',
      allow_dynamic_system_accent: true,
      seasonal_effects: overrides.seasonal_effects ?? 'full',
      custom_profile_seed: {
        light: { seed_color: '#6750A4', tokens: {} },
        dark: { seed_color: '#D0BCFF', tokens: {} },
      },
    },
    developer: {
      enabled: overrides.devEnabled ?? false,
      preview_holiday: overrides.preview_holiday ?? 'auto',
    },
  };
}

describe('SeasonalOverlay', () => {
  let prefersReducedMotion = false;

  beforeEach(() => {
    prefersReducedMotion = false;
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: query.includes('prefers-reduced-motion') ? prefersReducedMotion : false,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    }));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('renders organic frost edges and canvas in full mode when Christmas is previewed', () => {
    render(
      <SeasonalOverlay
        surface="dashboard"
        isDarkMode={true}
        config={makeConfig({ devEnabled: true, preview_holiday: 'christmas' })}
      />
    );

    const overlay = screen.getByTestId('seasonal-overlay');
    expect(overlay).toHaveAttribute('data-holiday', 'christmas');
    expect(overlay).toHaveAttribute('data-seasonal-mode', 'full');
    expect(overlay).toHaveAttribute('data-frost-enabled', 'true');
    expect(screen.getByTestId('seasonal-frost-overlay')).toBeInTheDocument();
    expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
    expect(screen.getByTestId('seasonal-canvas')).toBeInTheDocument();
    expect(overlay.querySelectorAll('.seasonal-twinkle').length).toBeGreaterThan(0);
  });

  it.each(['christmas', 'winter-solstice', 'groundhog-day'] as const)(
    'enables frost overlay on dashboard for %s',
    (holiday) => {
      render(
        <SeasonalOverlay
          surface="dashboard"
          isDarkMode={true}
          config={makeConfig({ devEnabled: true, preview_holiday: holiday })}
        />
      );

      const overlay = screen.getByTestId('seasonal-overlay');
      expect(overlay).toHaveAttribute('data-frost-enabled', 'true');
      expect(screen.getByTestId('seasonal-frost-overlay')).toBeInTheDocument();
      expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
      expect(screen.getByTestId('seasonal-canvas')).toBeInTheDocument();
    }
  );

  it.each(['splash', 'quick-access', 'pwgen', 'pinentry'] as SeasonalSurface[])(
    'disables frost overlay on %s while preserving holiday whimsy',
    (surface) => {
      const { rerender } = render(
        <SeasonalOverlay
          surface={surface}
          isDarkMode={true}
          config={makeConfig({ devEnabled: true, preview_holiday: 'christmas' })}
        />
      );

      let overlay = screen.getByTestId('seasonal-overlay');
      expect(overlay).toHaveAttribute('data-frost-enabled', 'false');
      expect(screen.queryByTestId('seasonal-frost-overlay')).not.toBeInTheDocument();
      expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
      expect(screen.getByTestId('seasonal-canvas')).toBeInTheDocument();
      expect(overlay.querySelectorAll('.seasonal-twinkle').length).toBeGreaterThan(0);

      rerender(
        <SeasonalOverlay
          surface={surface}
          isDarkMode={true}
          config={makeConfig({ devEnabled: true, preview_holiday: 'winter-solstice' })}
        />
      );

      overlay = screen.getByTestId('seasonal-overlay');
      expect(overlay).toHaveAttribute('data-frost-enabled', 'false');
      expect(screen.queryByTestId('seasonal-frost-overlay')).not.toBeInTheDocument();
      expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
      expect(screen.getByTestId('seasonal-canvas')).toBeInTheDocument();
      expect(overlay.querySelectorAll('.seasonal-aurora').length).toBeGreaterThan(0);

      rerender(
        <SeasonalOverlay
          surface={surface}
          isDarkMode={true}
          config={makeConfig({ devEnabled: true, preview_holiday: 'groundhog-day' })}
        />
      );

      overlay = screen.getByTestId('seasonal-overlay');
      expect(overlay).toHaveAttribute('data-frost-enabled', 'false');
      expect(screen.queryByTestId('seasonal-frost-overlay')).not.toBeInTheDocument();
      expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
      expect(screen.getByTestId('seasonal-canvas')).toBeInTheDocument();
    }
  );

  it('calls renderFrostFrame only on dashboard for Christmas, not on small surfaces', () => {
    const fakeCtx = {
      setTransform: vi.fn(),
      clearRect: vi.fn(),
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      beginPath: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      quadraticCurveTo: vi.fn(),
      bezierCurveTo: vi.fn(),
      arc: vi.fn(),
      ellipse: vi.fn(),
      closePath: vi.fn(),
      fill: vi.fn(),
      stroke: vi.fn(),
      fillRect: vi.fn(),
      drawImage: vi.fn(),
      createRadialGradient: vi.fn(() => ({ addColorStop: vi.fn() })),
      createLinearGradient: vi.fn(() => ({ addColorStop: vi.fn() })),
    } as unknown as CanvasRenderingContext2D;

    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(fakeCtx);
    const frostSpy = vi.spyOn(frostRenderer, 'renderFrostFrame').mockReturnValue(null);

    const { rerender } = render(
      <SeasonalOverlay
        surface="dashboard"
        isDarkMode={true}
        config={makeConfig({ devEnabled: true, preview_holiday: 'christmas' })}
      />
    );
    expect(frostSpy).toHaveBeenCalledTimes(1);

    frostSpy.mockClear();
    for (const surface of ['splash', 'quick-access', 'pwgen', 'pinentry'] as SeasonalSurface[]) {
      rerender(
        <SeasonalOverlay
          surface={surface}
          isDarkMode={true}
          config={makeConfig({ devEnabled: true, preview_holiday: 'christmas' })}
        />
      );
      expect(frostSpy).not.toHaveBeenCalled();
    }
  });

  it('resets --seasonal-idle on visibilitychange to visible unless forcedIdleLevel is set', () => {
    vi.useFakeTimers();
    let fakeNow = 1000;
    vi.spyOn(performance, 'now').mockImplementation(() => fakeNow);
    let hidden = false;
    Object.defineProperty(document, 'hidden', {
      configurable: true,
      get: () => hidden,
    });

    try {
      const { rerender } = render(
        <SeasonalOverlay
          surface="dashboard"
          isDarkMode={true}
          config={makeConfig({ seasonal_effects: 'subtle', devEnabled: true, preview_holiday: 'christmas' })}
        />
      );

      const overlay = screen.getByTestId('seasonal-overlay');
      act(() => {
        for (let i = 0; i < 40; i++) {
          fakeNow += 150;
          vi.advanceTimersByTime(150);
        }
      });
      expect(Number(overlay.style.getPropertyValue('--seasonal-idle'))).toBeGreaterThan(0);

      act(() => {
        hidden = true;
        document.dispatchEvent(new Event('visibilitychange'));
        hidden = false;
        document.dispatchEvent(new Event('visibilitychange'));
      });
      expect(overlay.style.getPropertyValue('--seasonal-idle')).toBe('0.000');

      rerender(
        <SeasonalOverlay
          surface="dashboard"
          isDarkMode={true}
          forcedIdleLevel={0.75}
          config={makeConfig({ seasonal_effects: 'subtle', devEnabled: true, preview_holiday: 'christmas' })}
        />
      );
      expect(overlay.style.getPropertyValue('--seasonal-idle')).toBe('0.750');

      act(() => {
        hidden = true;
        document.dispatchEvent(new Event('visibilitychange'));
        hidden = false;
        document.dispatchEvent(new Event('visibilitychange'));
      });
      expect(overlay.style.getPropertyValue('--seasonal-idle')).toBe('0.750');
    } finally {
      delete (document as unknown as Record<string, unknown>).hidden;
    }
  });

  it('renders festive year badge for New Years', () => {
    render(
      <SeasonalOverlay
        surface="quick-access"
        isDarkMode={true}
        config={makeConfig({ devEnabled: true, preview_holiday: 'new-years' })}
      />
    );

    const badge = screen.getByTestId('new-years-badge');
    expect(badge).toBeInTheDocument();
    expect(badge.textContent).toMatch(/✦ \d{4} ✦/);
  });

  it('sets --seasonal-idle CSS custom property when forcedIdleLevel is provided', () => {
    render(
      <SeasonalOverlay
        surface="dashboard"
        isDarkMode={true}
        forcedIdleLevel={0.75}
        config={makeConfig({ devEnabled: true, preview_holiday: 'christmas' })}
      />
    );

    const overlay = screen.getByTestId('seasonal-overlay');
    expect(overlay.style.getPropertyValue('--seasonal-idle')).toBe('0.750');
  });

  it('renders cleanly in light mode as well', () => {
    render(
      <SeasonalOverlay
        surface="quick-access"
        isDarkMode={false}
        config={makeConfig({ devEnabled: true, preview_holiday: 'fall-equinox' })}
      />
    );

    const overlay = screen.getByTestId('seasonal-overlay');
    expect(overlay).toHaveAttribute('data-holiday', 'fall-equinox');
    expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
    expect(screen.getByTestId('seasonal-canvas')).toBeInTheDocument();
  });

  it('renders edges only (no canvas) in subtle mode', () => {
    render(
      <SeasonalOverlay
        surface="pwgen"
        isDarkMode={true}
        config={makeConfig({ seasonal_effects: 'subtle', devEnabled: true, preview_holiday: 'halloween' })}
      />
    );

    const overlay = screen.getByTestId('seasonal-overlay');
    expect(overlay).toHaveAttribute('data-holiday', 'halloween');
    expect(overlay).toHaveAttribute('data-seasonal-mode', 'subtle');
    expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
    expect(screen.queryByTestId('seasonal-canvas')).not.toBeInTheDocument();
  });

  it('downgrades to subtle mode when prefers-reduced-motion is enabled', () => {
    prefersReducedMotion = true;
    render(
      <SeasonalOverlay
        surface="splash"
        isDarkMode={true}
        config={makeConfig({ seasonal_effects: 'full', devEnabled: true, preview_holiday: 'new-years' })}
      />
    );

    const overlay = screen.getByTestId('seasonal-overlay');
    expect(overlay).toHaveAttribute('data-holiday', 'new-years');
    expect(overlay).toHaveAttribute('data-seasonal-mode', 'subtle');
    expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
    expect(screen.queryByTestId('seasonal-canvas')).not.toBeInTheDocument();
  });

  it('renders nothing when seasonal_effects is off or forced off by developer mode', () => {
    const { rerender } = render(
      <SeasonalOverlay
        surface="dashboard"
        isDarkMode={true}
        config={makeConfig({ seasonal_effects: 'off' })}
      />
    );
    expect(screen.queryByTestId('seasonal-overlay')).not.toBeInTheDocument();

    rerender(
      <SeasonalOverlay
        surface="pinentry"
        isDarkMode={true}
        config={makeConfig({ seasonal_effects: 'full', devEnabled: true, preview_holiday: 'none' })}
      />
    );
    expect(screen.queryByTestId('seasonal-overlay')).not.toBeInTheDocument();
  });

  it('renders live SeasonalOverlay inside HolidayTesterDialog with frost enabled for Christmas and updates config on toggle', () => {
    const onUpdateConfig = vi.fn();
    render(
      <HolidayTesterDialog
        open={true}
        onClose={vi.fn()}
        config={makeConfig({ devEnabled: true, preview_holiday: 'new-years' })}
        onUpdateConfig={onUpdateConfig}
      />
    );

    const overlay = screen.getByTestId('seasonal-overlay');
    expect(overlay).toHaveAttribute('data-holiday', 'new-years');
    expect(overlay).toHaveAttribute('data-frost-enabled', 'true');

    // Toggle Christmas ON
    const christmasToggle = screen.getByLabelText('Toggle Christmas');
    fireEvent.click(christmasToggle);
    expect(onUpdateConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        developer: expect.objectContaining({
          preview_holiday: 'christmas',
        }),
      })
    );

    // Clicking Idle (100%) updates --seasonal-idle inside the tester dialog
    fireEvent.click(screen.getByRole('button', { name: 'Idle (100%)' }));
    expect(overlay.style.getPropertyValue('--seasonal-idle')).toBe('1.000');
  });

  it('renders frost overlay inside HolidayTesterDialog when Christmas is active', () => {
    render(
      <HolidayTesterDialog
        open={true}
        onClose={vi.fn()}
        config={makeConfig({ devEnabled: true, preview_holiday: 'christmas' })}
        onUpdateConfig={vi.fn()}
      />
    );

    const overlay = screen.getByTestId('seasonal-overlay');
    expect(overlay).toHaveAttribute('data-holiday', 'christmas');
    expect(overlay).toHaveAttribute('data-frost-enabled', 'true');
    expect(screen.getByTestId('seasonal-frost-overlay')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Idle (100%)' }));
    expect(overlay.style.getPropertyValue('--seasonal-idle')).toBe('1.000');
  });
});
