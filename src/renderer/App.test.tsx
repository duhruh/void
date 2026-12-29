import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import App from './App';

// Mock child components to keep unit test isolated
vi.mock('./components/QuickAccess', () => {
  return {
    default: () => <div data-testid="quick-access-mock">Quick Access Mock</div>,
  };
});

vi.mock('./components/QuickCreatePopup', () => {
  return {
    default: () => <div data-testid="quick-create-mock">Quick Create Mock</div>,
  };
});

vi.mock('./components/Dashboard', () => {
  return {
    default: () => {
      if ((globalThis as any).__throwDashboardError) {
        throw new Error('Simulated dashboard crash');
      }
      return <div data-testid="dashboard-mock">Dashboard Mock</div>;
    },
  };
});

vi.mock('./components/PinentryPopup', () => {
  return {
    default: () => <div data-testid="pinentry-mock">Pinentry Mock</div>,
  };
});

vi.mock('./components/GatekeeperPopup', () => {
  return {
    default: () => <div data-testid="gatekeeper-mock">Gatekeeper Mock</div>,
  };
});

vi.mock('./components/UpdateSplash', () => {
  return {
    default: () => <div data-testid="splash-mock">Splash Mock</div>,
  };
});

describe('App component router', () => {
  beforeEach(() => {
    vi.clearAllMocks();

    // Mock window global properties
    window.config = {
      loadConfig: vi.fn().mockResolvedValue({
        version: '1.0.0',
        application: {
          start_at_login: false,
          hide_on_blur: true,
          clipboard_purge_delay_seconds: 45,
          global_hotkey: 'Ctrl+Shift+P',
          show_dashboard_on_startup: true,
        },
        gopass_core: {
          executable_path: 'gopass',
          auto_sync_on_write: true,
          default_store: 'root',
        },
        theme: {
          mode: 'system',
          profile: 'custom',
          allow_dynamic_system_accent: true,
          custom_profile_seed: {
            light: { seed_color: '#6750A4', tokens: {} },
            dark: { seed_color: '#D0BCFF', tokens: {} },
          },
        },
      }),
      saveConfig: vi.fn(),
      onConfigChanged: vi.fn().mockReturnValue(vi.fn()),
    };

    window.matchMedia = vi.fn().mockReturnValue({
      matches: false,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
  });

  it('renders loading state initially', async () => {
    let resolveConfig: any;
    const promise = new Promise((resolve) => {
      resolveConfig = resolve;
    });
    window.config.loadConfig = vi.fn().mockReturnValue(promise);

    render(<App />);
    expect(screen.getByText('Loading Void...')).toBeInTheDocument();

    await act(async () => {
      resolveConfig({
        version: '1.0.0',
        application: {
          start_at_login: false,
          hide_on_blur: true,
          clipboard_purge_delay_seconds: 45,
          global_hotkey: 'Ctrl+Shift+P',
          show_dashboard_on_startup: true,
        },
        gopass_core: {
          executable_path: 'gopass',
          auto_sync_on_write: true,
          default_store: 'root',
        },
        theme: {
          mode: 'system',
          profile: 'custom',
          allow_dynamic_system_accent: true,
          custom_profile_seed: {
            light: { seed_color: '#6750A4', tokens: {} },
            dark: { seed_color: '#D0BCFF', tokens: {} },
          },
        },
      });
    });
  });

  it('renders Dashboard component by default after config loads', async () => {
    await act(async () => {
      render(<App />);
    });

    expect(screen.queryByText('Loading Void...')).not.toBeInTheDocument();
    expect(screen.getByTestId('dashboard-mock')).toBeInTheDocument();
  });

  it('renders QuickAccess component when URL hash is quick-access', async () => {
    window.location.hash = '#/quick-access';
    
    await act(async () => {
      render(<App />);
    });

    expect(screen.getByTestId('quick-access-mock')).toBeInTheDocument();
    expect(screen.queryByTestId('dashboard-mock')).not.toBeInTheDocument();
    
    // Cleanup hash
    window.location.hash = '';
  });

  it('renders QuickCreatePopup component when URL hash is quick-create', async () => {
    window.location.hash = '#/quick-create';

    await act(async () => {
      render(<App />);
    });

    expect(screen.getByTestId('quick-create-mock')).toBeInTheDocument();
    expect(screen.queryByTestId('dashboard-mock')).not.toBeInTheDocument();

    window.location.hash = '';
  });

  it('renders PinentryPopup component when URL hash is pinentry', async () => {
    window.location.hash = '#/pinentry';

    await act(async () => {
      render(<App />);
    });

    expect(screen.getByTestId('pinentry-mock')).toBeInTheDocument();
    expect(screen.queryByTestId('dashboard-mock')).not.toBeInTheDocument();

    window.location.hash = '';
  });

  it('renders GatekeeperPopup component when URL hash is gatekeeper', async () => {
    window.location.hash = '#/gatekeeper';

    await act(async () => {
      render(<App />);
    });

    expect(screen.getByTestId('gatekeeper-mock')).toBeInTheDocument();
    expect(screen.queryByTestId('dashboard-mock')).not.toBeInTheDocument();

    window.location.hash = '';
  });

  it('renders UpdateSplash immediately when URL hash is splash', async () => {
    window.location.hash = '#/splash';
    window.config.loadConfig = vi.fn().mockReturnValue(new Promise(() => {}));

    await act(async () => {
      render(<App />);
    });

    expect(screen.getByTestId('splash-mock')).toBeInTheDocument();
    expect(screen.queryByText('Loading Void...')).not.toBeInTheDocument();

    // Cleanup hash
    window.location.hash = '';
  });

  it('applies Obsidian Dark theme class, idle ambient state, and custom HSL seed accent', async () => {
    window.config.loadConfig = vi.fn().mockResolvedValue({
      version: '1.0.0',
      application: {
        start_at_login: false,
        hide_on_blur: true,
        clipboard_purge_delay_seconds: 45,
        global_hotkey: 'Ctrl+Shift+P',
        show_dashboard_on_startup: true,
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
        custom_profile_seed: {
          light: { seed_color: '#6750A4', tokens: {} },
          dark: { seed_color: 'hsl(204, 94%, 64%)', tokens: {} },
        },
      },
    });

    await act(async () => {
      render(<App />);
    });

    expect(document.documentElement).toHaveClass('theme-dark');
    expect(document.documentElement).toHaveAttribute('data-ambient-state', 'idle');
    expect(document.documentElement.style.getPropertyValue('--color-accent-seed')).toBe(
      'hsl(204, 94%, 64%)'
    );
  });

  it('clears custom accent override when using default Alabaster Light seed', async () => {
    document.documentElement.style.setProperty('--color-accent-seed', 'hsl(12, 90%, 60%)');
    window.config.loadConfig = vi.fn().mockResolvedValue({
      version: '1.0.0',
      application: {
        start_at_login: false,
        hide_on_blur: true,
        clipboard_purge_delay_seconds: 45,
        global_hotkey: 'Ctrl+Shift+P',
        show_dashboard_on_startup: true,
      },
      gopass_core: {
        executable_path: 'gopass',
        auto_sync_on_write: true,
        default_store: 'root',
      },
      theme: {
        mode: 'light',
        profile: 'custom',
        allow_dynamic_system_accent: true,
        custom_profile_seed: {
          light: { seed_color: '#6750A4', tokens: {} },
          dark: { seed_color: '#D0BCFF', tokens: {} },
        },
      },
    });

    await act(async () => {
      render(<App />);
    });

    expect(document.documentElement).toHaveClass('theme-light');
    expect(document.documentElement).toHaveAttribute('data-ambient-state', 'idle');
    expect(document.documentElement.style.getPropertyValue('--color-accent-seed')).toBe('');
  });

  it('catches child render crashes in AppErrorBoundary instead of showing a blank screen', async () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    (globalThis as any).__throwDashboardError = true;
    try {
      await act(async () => {
        render(<App />);
      });
      const fallback = screen.getByTestId('app-error-boundary');
      expect(fallback).toBeInTheDocument();
      expect(fallback).toHaveTextContent('Simulated dashboard crash');
      expect(screen.getByRole('button', { name: 'Reload Void' })).toBeInTheDocument();
    } finally {
      delete (globalThis as any).__throwDashboardError;
      errSpy.mockRestore();
    }
  });
});
