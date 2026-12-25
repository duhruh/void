import React, { useEffect, useRef, useState } from 'react';
import { useTheme } from '@mui/material/styles';
import {
  Box,
  Button,
  Divider,
  FormControlLabel,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Switch,
  TextField,
  Typography,
} from '@mui/material';
import BugReportIcon from '@mui/icons-material/BugReportOutlined';
import CloudIcon from '@mui/icons-material/CloudOutlined';
import CelebrationIcon from '@mui/icons-material/CelebrationOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlineOutlined';
import SecurityIcon from '@mui/icons-material/SecurityOutlined';
import type { AppConfig } from '../../main/config';
import HolidayTesterPanel from '../seasonal/HolidayTesterPanel';
import RepoOnboardingWizard from './RepoOnboardingWizard';

export type DeveloperCategory = 'debug' | 'signaling' | 'holidays';

export interface DeveloperViewProps {
  config: AppConfig;
  onUpdateConfig: (updater: (prev: AppConfig) => AppConfig) => Promise<void>;
  onSimulateUpdatesChange: (enabled: boolean) => void;
  onDisableDeveloperMode: () => Promise<void> | void;
  seasonalIdleOverride: number | null;
  onSeasonalIdleOverrideChange: (val: number | null) => void;
  saveState: 'idle' | 'saving' | 'saved';
  category?: DeveloperCategory;
  onCategoryChange?: (next: DeveloperCategory) => void;
}

const CATEGORIES: Array<{
  id: DeveloperCategory;
  label: string;
  description: string;
  icon: React.ReactElement;
}> = [
  {
    id: 'debug',
    label: 'Updates & Security',
    description: 'Update simulation & capture',
    icon: <BugReportIcon fontSize="small" />,
  },
  {
    id: 'signaling',
    label: 'Void Drop Signaling',
    description: 'Firebase RTDB & API key',
    icon: <CloudIcon fontSize="small" />,
  },
  {
    id: 'holidays',
    label: 'Holiday Easter Eggs',
    description: 'Live seasonal effects tester',
    icon: <CelebrationIcon fontSize="small" />,
  },
];

const CARD_SX = {
  p: 2.5,
  borderRadius: '16px',
  border: '1px solid var(--color-surface-variant)',
  backgroundColor: 'rgba(103, 80, 164, 0.025)',
  display: 'flex',
  flexDirection: 'column',
  gap: 1.5,
} as const;

export default function DeveloperView({
  config,
  onUpdateConfig,
  onSimulateUpdatesChange,
  onDisableDeveloperMode,
  seasonalIdleOverride,
  onSeasonalIdleOverrideChange,
  saveState,
  category: controlledCategory,
  onCategoryChange,
}: DeveloperViewProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';

  const [internalCategory, setInternalCategory] = useState<DeveloperCategory>('debug');
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const category = controlledCategory ?? internalCategory;
  const setCategory = onCategoryChange ?? setInternalCategory;

  // Local draft state for debounced signaling inputs
  const [signalingUrlDraft, setSignalingUrlDraft] = useState(
    config.developer?.signaling_database_url || ''
  );
  const [signalingApiKeyDraft, setSignalingApiKeyDraft] = useState(
    config.developer?.signaling_api_key || ''
  );

  const focusedFieldRef = useRef<string | null>(null);
  const timersRef = useRef<Record<string, ReturnType<typeof setTimeout>>>({});
  const pendingCommitsRef = useRef<Record<string, () => void>>({});
  const onUpdateConfigRef = useRef(onUpdateConfig);
  onUpdateConfigRef.current = onUpdateConfig;

  useEffect(() => {
    if (
      focusedFieldRef.current !== 'signaling_database_url' &&
      !pendingCommitsRef.current['signaling_database_url']
    ) {
      setSignalingUrlDraft(config.developer?.signaling_database_url || '');
    }
  }, [config.developer?.signaling_database_url]);

  useEffect(() => {
    if (
      focusedFieldRef.current !== 'signaling_api_key' &&
      !pendingCommitsRef.current['signaling_api_key']
    ) {
      setSignalingApiKeyDraft(config.developer?.signaling_api_key || '');
    }
  }, [config.developer?.signaling_api_key]);

  const flushField = (fieldKey: string) => {
    if (timersRef.current[fieldKey]) {
      clearTimeout(timersRef.current[fieldKey]);
      delete timersRef.current[fieldKey];
    }
    const commit = pendingCommitsRef.current[fieldKey];
    if (commit) {
      delete pendingCommitsRef.current[fieldKey];
      commit();
    }
  };

  const flushAllPending = () => {
    Object.keys(pendingCommitsRef.current).forEach((key) => flushField(key));
  };

  const scheduleFieldSave = (fieldKey: string, commit: () => void) => {
    pendingCommitsRef.current[fieldKey] = commit;
    if (timersRef.current[fieldKey]) {
      clearTimeout(timersRef.current[fieldKey]);
    }
    timersRef.current[fieldKey] = setTimeout(() => {
      flushField(fieldKey);
    }, 450);
  };

  useEffect(() => {
    return () => {
      flushAllPending();
    };
  }, []);

  const handleSelectCategory = (next: DeveloperCategory) => {
    if (next !== category) {
      flushAllPending();
      setCategory(next);
    }
  };

  const handleSignalingUrlChange = (val: string) => {
    setSignalingUrlDraft(val);
    scheduleFieldSave('signaling_database_url', () => {
      onUpdateConfigRef.current((prev) => ({
        ...prev,
        developer: {
          ...prev.developer,
          signaling_database_url: val,
        },
      }));
    });
  };

  const handleSignalingApiKeyChange = (val: string) => {
    setSignalingApiKeyDraft(val);
    scheduleFieldSave('signaling_api_key', () => {
      onUpdateConfigRef.current((prev) => ({
        ...prev,
        developer: {
          ...prev.developer,
          signaling_api_key: val,
        },
      }));
    });
  };

  const saveIndicatorText =
    saveState === 'saving'
      ? 'Saving...'
      : saveState === 'saved'
      ? 'All changes saved'
      : 'Auto-save on';

  const activeMeta = CATEGORIES.find((c) => c.id === category)!;

  return (
    <Box sx={{ display: 'flex', flex: 1, overflow: 'hidden' }}>
      {/* Left Category Navigation Sidebar */}
      <Box
        sx={{
          width: '240px',
          flexShrink: 0,
          borderRight: '1px solid var(--specular-edge)',
          display: 'flex',
          flexDirection: 'column',
          backgroundColor: 'var(--color-pane-folders)',
        }}
      >
        <Box sx={{ p: '16px 16px 12px 16px', display: 'flex', flexDirection: 'column', gap: 0.75 }}>
          <Typography
            variant="h6"
            sx={{
              fontFamily: 'var(--font-heading)',
              fontWeight: 600,
              color: 'var(--color-primary)',
              lineHeight: 1.2,
            }}
          >
            Developer
          </Typography>
          <Box
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 0.5,
              color:
                saveState === 'saved'
                  ? 'var(--color-success)'
                  : saveState === 'saving'
                  ? 'var(--color-primary)'
                  : 'var(--color-outline)',
              fontSize: '11px',
              fontWeight: 500,
            }}
          >
            {saveState === 'saved' && <CheckCircleIcon sx={{ fontSize: '13px' }} />}
            <span>{saveIndicatorText}</span>
          </Box>
        </Box>

        <Divider />

        <List sx={{ flex: 1, overflowY: 'auto', p: '8px' }}>
          {CATEGORIES.map((item) => {
            const isSelected = category === item.id;
            return (
              <ListItem
                key={item.id}
                onClick={() => handleSelectCategory(item.id)}
                sx={{
                  borderRadius: '100px',
                  mb: '4px',
                  px: '12px',
                  py: '8px',
                  cursor: 'pointer',
                  backgroundColor: isSelected ? 'var(--color-primary-container)' : 'transparent',
                  color: isSelected ? 'var(--color-on-primary-container)' : 'inherit',
                  transition: 'background-color var(--transition-short)',
                  '&:hover': {
                    backgroundColor: isSelected
                      ? 'var(--color-primary-container)'
                      : 'rgba(103, 80, 164, 0.08)',
                  },
                }}
              >
                <ListItemIcon
                  sx={{
                    minWidth: '34px',
                    color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                  }}
                >
                  {item.icon}
                </ListItemIcon>
                <ListItemText
                  primary={item.label}
                  secondary={item.description}
                  primaryTypographyProps={{
                    fontSize: '13px',
                    fontWeight: isSelected ? 600 : 500,
                  }}
                  secondaryTypographyProps={{
                    fontSize: '11px',
                    noWrap: true,
                    sx: {
                      color: isSelected
                        ? 'var(--color-on-primary-container)'
                        : 'var(--color-on-surface-variant)',
                      opacity: isSelected ? 0.85 : 0.75,
                    },
                  }}
                />
              </ListItem>
            );
          })}
        </List>

        <Divider />
        <Box sx={{ p: 2, mt: 'auto' }}>
          <Button
            fullWidth
            size="small"
            variant="outlined"
            color="error"
            onClick={onDisableDeveloperMode}
            sx={{ textTransform: 'none', borderRadius: '10px' }}
          >
            Disable Developer Mode
          </Button>
        </Box>
      </Box>

      {/* Right Content Pane */}
      <Box sx={{ flex: 1, overflowY: 'auto', p: 4, minWidth: 0 }}>
        <Box sx={{ maxWidth: '780px', display: 'flex', flexDirection: 'column', gap: 3 }}>
          <Box>
            <Typography variant="h5" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
              {activeMeta.label}
            </Typography>
            <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)', mt: 0.5 }}>
              {activeMeta.description}. Hidden developer tools — changes auto-save immediately.
            </Typography>
          </Box>

          {category === 'debug' && (
            <>
              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Update Testing
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Simulate an available update or preview the Velopack update splash screen.
                  </Typography>
                </Box>
                <FormControlLabel
                  control={
                    <Switch
                      size="small"
                      checked={config.developer?.simulate_updates || false}
                      onChange={async (e) => {
                        const checked = e.target.checked;
                        await onUpdateConfig((prev) => ({
                          ...prev,
                          developer: {
                            ...prev.developer,
                            simulate_updates: checked,
                          },
                        }));
                        onSimulateUpdatesChange(checked);
                      }}
                    />
                  }
                  label={<Typography variant="body2">Simulate application updates (VOID_DEBUG_UPDATE)</Typography>}
                />
                <Divider sx={{ my: 0.5 }} />
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2 }}>
                  <Box>
                    <Typography variant="body2" sx={{ fontWeight: 500 }}>
                      Update Splash Preview
                    </Typography>
                    <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                      Launch the standalone animated update splash window.
                    </Typography>
                  </Box>
                  <Button
                    size="small"
                    variant="outlined"
                    onClick={() => {
                      if (window.gopass?.previewUpdateSplash) {
                        window.gopass.previewUpdateSplash().catch((err) => {
                          console.error('Failed to preview update splash:', err);
                        });
                      }
                    }}
                    sx={{ textTransform: 'none', borderRadius: '8px', flexShrink: 0 }}
                  >
                    Preview Update Splash
                  </Button>
                </Box>
              </Box>

              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Capture Protection
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Temporarily disable OS screen-capture protection for debugging or screenshots.
                  </Typography>
                </Box>
                <FormControlLabel
                  control={
                    <Switch
                      size="small"
                      checked={config.developer?.enable_screenshots || false}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        onUpdateConfig((prev) => ({
                          ...prev,
                          developer: {
                            ...prev.developer,
                            enable_screenshots: checked,
                          },
                        }));
                      }}
                    />
                  }
                  label={<Typography variant="body2">Allow screenshots and screen capturing</Typography>}
                />
              </Box>

              <Box sx={CARD_SX}>
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2 }}>
                  <Box>
                    <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                      AI Agent Repo Onboarding
                    </Typography>
                    <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                      Guided wizard to convert <code>.env.example</code> into opaque <code>.env.void</code> handles, least-privilege broker policies, and <code>void-mcp</code> config.
                    </Typography>
                  </Box>
                  <Button
                    size="small"
                    variant="outlined"
                    startIcon={<SecurityIcon fontSize="small" />}
                    onClick={() => setOnboardingOpen(true)}
                    sx={{ textTransform: 'none', borderRadius: '8px', flexShrink: 0 }}
                  >
                    Launch Repo Onboarding
                  </Button>
                </Box>
              </Box>
            </>
          )}

          {category === 'signaling' && (
            <Box sx={{ ...CARD_SX, gap: 2 }}>
              <Box>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  Void Drop Signaling Server
                </Typography>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Configure the Firebase Realtime Database endpoint used to broker WebRTC Void Drops.
                </Typography>
              </Box>
              <TextField
                label="Signaling Database URL"
                variant="outlined"
                fullWidth
                size="small"
                value={signalingUrlDraft}
                onFocus={() => {
                  focusedFieldRef.current = 'signaling_database_url';
                }}
                onChange={(e) => handleSignalingUrlChange(e.target.value)}
                onBlur={() => {
                  focusedFieldRef.current = null;
                  flushField('signaling_database_url');
                }}
                sx={{
                  '& .MuiInputBase-input': {
                    fontFamily: 'var(--font-mono)',
                    fontSize: '13px',
                  },
                }}
              />
              <TextField
                label="Firebase Web API Key (Anonymous Auth)"
                variant="outlined"
                fullWidth
                size="small"
                placeholder="AIza..."
                value={signalingApiKeyDraft}
                onFocus={() => {
                  focusedFieldRef.current = 'signaling_api_key';
                }}
                onChange={(e) => handleSignalingApiKeyChange(e.target.value)}
                onBlur={() => {
                  focusedFieldRef.current = null;
                  flushField('signaling_api_key');
                }}
                helperText="Optional. When set, Void uses Firebase Anonymous Auth and embeds the Web API key in drop link # fragments."
                sx={{
                  '& .MuiInputBase-input': {
                    fontFamily: 'var(--font-mono)',
                    fontSize: '13px',
                  },
                }}
              />
            </Box>
          )}

          {category === 'holidays' && (
            <HolidayTesterPanel
              embedded={true}
              config={config}
              onUpdateConfig={async (next) => {
                await onUpdateConfig(() => next);
              }}
              idleOverride={seasonalIdleOverride}
              onIdleOverrideChange={onSeasonalIdleOverrideChange}
            />
          )}
        </Box>
      </Box>

      <RepoOnboardingWizard
        open={onboardingOpen}
        onClose={() => setOnboardingOpen(false)}
      />
    </Box>
  );
}
