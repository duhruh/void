import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import SeasonalOverlay from './SeasonalOverlay';
import HolidayTesterDialog from './HolidayTesterDialog';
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
    expect(screen.getByTestId('seasonal-edges')).toBeInTheDocument();
    expect(screen.getByTestId('seasonal-canvas')).toBeInTheDocument();
    expect(overlay.querySelectorAll('.seasonal-twinkle').length).toBeGreaterThan(0);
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

  it('renders live SeasonalOverlay inside HolidayTesterDialog and updates config on toggle', () => {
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
});
