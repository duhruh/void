import React, { useEffect, useState } from 'react';
import { ThemeProvider, createTheme, CssBaseline, Box, Typography, Button } from '@mui/material';
import QuickAccess from './components/QuickAccess';
import QuickCreatePopup from './components/QuickCreatePopup';
import Dashboard from './components/Dashboard';
import PwgenPopup from './components/PwgenPopup';
import PinentryPopup from './components/PinentryPopup';
import GatekeeperPopup from './components/GatekeeperPopup';
import FirewallInterceptCard from './components/FirewallInterceptCard';
import UpdateSplash from './components/UpdateSplash';
import { AppConfig } from '../main/config';
import {
  OBSIDIAN_DARK_TOKENS,
  ALABASTER_LIGHT_TOKENS,
  resolveAmbientState,
  resolveCanvasSurface,
  resolveCustomAccent,
  resolveElevatedSurface,
  resolveOnSurfaceColor,
} from './utils/ambientState';

interface AppErrorBoundaryState {
  hasError: boolean;
  message: string;
}

class AppErrorBoundary extends React.Component<
  { children: React.ReactNode },
  AppErrorBoundaryState
> {
  state: AppErrorBoundaryState = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): AppErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || 'An unexpected rendering error occurred.',
    };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error('Void UI ErrorBoundary caught error:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <Box
          data-testid="app-error-boundary"
          sx={{
            height: '100vh',
            width: '100vw',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            gap: 2,
            p: 3,
            textAlign: 'center',
          }}
        >
          <Typography variant="h6" sx={{ fontWeight: 600 }}>
            Something went wrong displaying Void
          </Typography>
          <Typography
            variant="body2"
            color="text.secondary"
            sx={{ maxWidth: 480, fontFamily: 'monospace', wordBreak: 'break-word' }}
          >
            {this.state.message}
          </Typography>
          <Button variant="contained" onClick={() => window.location.reload()}>
            Reload Void
          </Button>
        </Box>
      );
    }
    return this.props.children;
  }
}

export default function App() {
  const [route, setRoute] = useState<string>(() => {
    if (typeof window !== 'undefined') {
      const mode = new URLSearchParams(window.location.search).get('mode');
      if (mode === 'firewall-intercept') return 'firewall-intercept';
    }
    const hash = typeof window !== 'undefined' ? window.location.hash || '' : '';
    if (hash.includes('splash')) return 'splash';
    if (hash.includes('quick-create')) return 'quick-create';
    if (hash.includes('quick-access')) return 'quick-access';
    if (hash.includes('pwgen')) return 'pwgen';
    if (hash.includes('gatekeeper')) return 'gatekeeper';
    if (hash.includes('pinentry')) return 'pinentry';
    if (hash.includes('firewall-intercept')) return 'firewall-intercept';
    return 'dashboard';
  });
  const [config, setConfig] = useState<AppConfig | null>(null);

  // Hash-based router
  useEffect(() => {
    const handleHashChange = () => {
      const mode = new URLSearchParams(window.location.search).get('mode');
      if (mode === 'firewall-intercept') {
        setRoute('firewall-intercept');
        return;
      }
      const hash = window.location.hash || '';
      if (hash.includes('splash')) {
        setRoute('splash');
      } else if (hash.includes('quick-create')) {
        setRoute('quick-create');
      } else if (hash.includes('quick-access')) {
        setRoute('quick-access');
      } else if (hash.includes('pwgen')) {
        setRoute('pwgen');
      } else if (hash.includes('gatekeeper')) {
        setRoute('gatekeeper');
      } else if (hash.includes('pinentry')) {
        setRoute('pinentry');
      } else if (hash.includes('firewall-intercept')) {
        setRoute('firewall-intercept');
      } else {
        setRoute('dashboard');
      }
    };

    window.addEventListener('hashchange', handleHashChange);
    handleHashChange(); // Trigger initial parse

    return () => {
      window.removeEventListener('hashchange', handleHashChange);
    };
  }, []);

  // Load config on mount
  useEffect(() => {
    if (window.config) {
      window.config.loadConfig().then((loadedConfig) => {
        setConfig(loadedConfig);
      });

      const unsub = window.config.onConfigChanged((newConfig) => {
        setConfig(newConfig);
      });
      return unsub;
    }
  }, []);

  // Determine theme mode (light, dark, system)
  const [isDarkMode, setIsDarkMode] = useState(() => {
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      return window.matchMedia('(prefers-color-scheme: dark)').matches;
    }
    return false;
  });
  useEffect(() => {
    if (!config) return;

    const mode = config.theme.mode;
    if (mode === 'dark') {
      setIsDarkMode(true);
    } else if (mode === 'light') {
      setIsDarkMode(false);
    } else {
      // System
      const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
      setIsDarkMode(mediaQuery.matches);

      const handler = (e: MediaQueryListEvent) => {
        setIsDarkMode(e.matches);
      };
      mediaQuery.addEventListener('change', handler);
      return () => mediaQuery.removeEventListener('change', handler);
    }
  }, [config]);

  // Update HTML root theme class, ambient state attribute, and optional custom accent seed
  useEffect(() => {
    const root = document.documentElement;
    if (isDarkMode) {
      root.classList.remove('theme-light');
      root.classList.add('theme-dark');
    } else {
      root.classList.remove('theme-dark');
      root.classList.add('theme-light');
    }
    root.setAttribute('data-ambient-state', resolveAmbientState({}));

    const seed = config?.theme?.custom_profile_seed?.[isDarkMode ? 'dark' : 'light'];
    const tokenPrimary = seed?.tokens?.['md.sys.color.primary']?.trim();
    const seedColor = seed?.seed_color?.trim();
    const hasCustomAccent =
      (Boolean(tokenPrimary) && tokenPrimary !== '#D0BCFF' && tokenPrimary !== '#6750A4') ||
      (Boolean(seedColor) && seedColor !== '#D0BCFF' && seedColor !== '#6750A4');

    if (hasCustomAccent) {
      root.style.setProperty(
        '--color-accent-seed',
        resolveCustomAccent(seedColor, tokenPrimary, isDarkMode)
      );
    } else {
      root.style.removeProperty('--color-accent-seed');
    }
  }, [config, isDarkMode]);

  // Dynamically set background transparency for floating overlay views
  useEffect(() => {
    const body = document.body;
    const html = document.documentElement;
    if (
      route === 'quick-access' ||
      route === 'quick-create' ||
      route === 'pwgen' ||
      route === 'pinentry' ||
      route === 'gatekeeper' ||
      route === 'firewall-intercept' ||
      route === 'splash'
    ) {
      body.style.backgroundColor = 'transparent';
      html.style.backgroundColor = 'transparent';
    } else {
      body.style.backgroundColor = '';
      html.style.backgroundColor = '';
    }
  }, [route]);

  // Generate MUI Theme aligned with Obsidian Dark / Alabaster Light & Spectral tokens
  const muiTheme = React.useMemo(() => {
    const paletteTokens = isDarkMode ? OBSIDIAN_DARK_TOKENS : ALABASTER_LIGHT_TOKENS;
    const seed = config?.theme?.custom_profile_seed?.[isDarkMode ? 'dark' : 'light'];
    const primaryColor = resolveCustomAccent(
      seed?.seed_color,
      seed?.tokens?.['md.sys.color.primary'],
      isDarkMode
    );
    const surfaceColor = resolveCanvasSurface(seed?.tokens?.['md.sys.color.surface'], isDarkMode);
    const paperColor = resolveElevatedSurface(seed?.tokens?.['md.sys.color.surface'], isDarkMode);
    const onSurfaceColor = resolveOnSurfaceColor(
      seed?.tokens?.['md.sys.color.on-surface'],
      isDarkMode
    );

    return createTheme({
      palette: {
        mode: isDarkMode ? 'dark' : 'light',
        primary: {
          main: primaryColor,
        },
        secondary: {
          main: paletteTokens.spectral[2],
        },
        success: {
          main: paletteTokens.verifiedBadge,
        },
        warning: {
          main: paletteTokens.alert[0],
        },
        error: {
          main: paletteTokens.alert[1],
        },
        divider: paletteTokens.specularEdge,
        background: {
          default: surfaceColor,
          paper: paperColor,
        },
        text: {
          primary: onSurfaceColor,
          secondary: paletteTokens.onSurfaceVariant,
        },
      },
      typography: {
        fontFamily: '"Plus Jakarta Sans", "Inter", "Space Grotesk", sans-serif',
        h1: { fontFamily: '"Space Grotesk", sans-serif' },
        h2: { fontFamily: '"Space Grotesk", sans-serif' },
        h3: { fontFamily: '"Space Grotesk", sans-serif' },
        h4: { fontFamily: '"Space Grotesk", sans-serif' },
        h5: { fontFamily: '"Space Grotesk", sans-serif' },
        h6: { fontFamily: '"Space Grotesk", sans-serif' },
      },
      shape: {
        borderRadius: 16,
      },
      components: {
        MuiButton: {
          styleOverrides: {
            root: {
              textTransform: 'none',
              borderRadius: 100,
              padding: '10px 24px',
              fontFamily: '"Space Grotesk", sans-serif',
              fontWeight: 500,
            },
          },
        },
        MuiPaper: {
          styleOverrides: {
            root: {
              backgroundImage: 'none',
              borderColor: paletteTokens.specularEdge,
            },
          },
        },
        MuiTextField: {
          styleOverrides: {
            root: {
              '& .MuiOutlinedInput-root': {
                borderRadius: 12,
              },
            },
          },
        },
      },
    });
  }, [config, isDarkMode]);

  // Render the splash window immediately so there is zero blank loading flash.
  if (route === 'splash') {
    return (
      <ThemeProvider theme={muiTheme}>
        <CssBaseline />
        <UpdateSplash isDarkMode={isDarkMode} config={config} />
      </ThemeProvider>
    );
  }

  if (!config) {
    return <div style={{ padding: 24, textAlign: 'center' }}>Loading Void...</div>;
  }

  return (
    <ThemeProvider theme={muiTheme}>
      <CssBaseline />
      <AppErrorBoundary>
        {route === 'quick-access' ? (
          <QuickAccess config={config} />
        ) : route === 'quick-create' ? (
          <QuickCreatePopup config={config} />
        ) : route === 'pwgen' ? (
          <PwgenPopup config={config} />
        ) : route === 'gatekeeper' ? (
          <GatekeeperPopup config={config} />
        ) : route === 'firewall-intercept' ? (
          <FirewallInterceptCard onDismiss={() => window.close()} />
        ) : route === 'pinentry' ? (
          <PinentryPopup config={config} />
        ) : (
          <Dashboard config={config} setConfig={setConfig} />
        )}
      </AppErrorBoundary>
    </ThemeProvider>
  );
}
