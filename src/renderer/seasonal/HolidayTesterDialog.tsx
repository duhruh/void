import React, { useState } from 'react';
import { useTheme } from '@mui/material/styles';
import {
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Slider,
  Switch,
  TextField,
  Typography,
} from '@mui/material';
import type { AppConfig } from '../../main/config';
import {
  HolidayId,
  SEASONAL_EVENTS,
  SEASONAL_EVENTS_BY_ID,
  SeasonGroup,
  formatEventRuntime,
  resolveSeasonalState,
} from './seasonalSchedule';
import SeasonalOverlay from './SeasonalOverlay';

interface HolidayTesterDialogProps {
  open: boolean;
  onClose: () => void;
  config: AppConfig;
  onUpdateConfig: (next: AppConfig) => Promise<void> | void;
}

const GROUP_LABELS: Array<{ key: SeasonGroup; label: string }> = [
  { key: 'winter', label: 'Winter' },
  { key: 'spring', label: 'Spring' },
  { key: 'summer', label: 'Summer' },
  { key: 'fall', label: 'Fall' },
];

export default function HolidayTesterDialog({
  open,
  onClose,
  config,
  onUpdateConfig,
}: HolidayTesterDialogProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [idleOverride, setIdleOverride] = useState<number | null>(null);
  const [sandboxText, setSandboxText] = useState('');

  const now = new Date();
  const year = now.getFullYear();
  const state = resolveSeasonalState(config, now, false);
  const currentPreview = config.developer?.preview_holiday || 'auto';

  const setPreview = async (value: 'auto' | 'none' | HolidayId) => {
    const updated: AppConfig = {
      ...config,
      developer: {
        ...config.developer,
        preview_holiday: value,
      },
    };
    await onUpdateConfig(updated);
  };

  const handleToggleEvent = async (id: HolidayId, checked: boolean) => {
    if (checked) {
      await setPreview(id);
    } else if (currentPreview === id) {
      await setPreview('auto');
    } else if (state.source === 'date' && state.holiday === id) {
      await setPreview('none');
    } else {
      await setPreview('auto');
    }
  };

  const statusText = (() => {
    if (state.source === 'forced-off') {
      return 'Forced Off (all holidays hidden for testing)';
    }
    if (state.source === 'preview' && state.holiday) {
      return `Preview Override: ${SEASONAL_EVENTS_BY_ID[state.holiday].name}`;
    }
    if (state.source === 'disabled') {
      return 'Seasonal effects are turned off in Settings';
    }
    if (state.holiday) {
      return `Active by Date: ${SEASONAL_EVENTS_BY_ID[state.holiday].name}`;
    }
    return 'No holiday active today (Auto)';
  })();

  return (
    <Dialog
      open={open}
      onClose={onClose}
      maxWidth="sm"
      fullWidth
      PaperProps={{
        sx: {
          position: 'relative',
          overflow: 'hidden',
          borderRadius: '20px',
        },
      }}
    >
      <SeasonalOverlay
        surface="quick-access"
        config={config}
        isDarkMode={isDarkMode}
        forcedIdleLevel={idleOverride}
      />

      <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, position: 'relative', zIndex: 1 }}>
        Holiday Easter Eggs Tester
      </DialogTitle>
      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1, position: 'relative', zIndex: 1 }}>
        <Box
          sx={{
            p: 1.5,
            borderRadius: '12px',
            border: '1px solid var(--color-surface-variant)',
            backgroundColor: 'rgba(103, 80, 164, 0.06)',
            display: 'flex',
            flexDirection: 'column',
            gap: 1.25,
          }}
        >
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            {statusText}
          </Typography>
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
            <Button
              size="small"
              variant={currentPreview === 'auto' ? 'contained' : 'outlined'}
              onClick={() => setPreview('auto')}
              sx={{ textTransform: 'none', borderRadius: '8px' }}
            >
              Auto (Real Date)
            </Button>
            <Button
              size="small"
              variant={currentPreview === 'none' ? 'contained' : 'outlined'}
              color={currentPreview === 'none' ? 'warning' : 'primary'}
              onClick={() => setPreview('none')}
              sx={{ textTransform: 'none', borderRadius: '8px' }}
            >
              Force Off
            </Button>
            <Button
              size="small"
              variant="outlined"
              onClick={() => {
                window.gopass?.previewUpdateSplash?.().catch((err) => {
                  console.error('Failed to preview update splash:', err);
                });
              }}
              sx={{ textTransform: 'none', borderRadius: '8px' }}
            >
              Preview Splash
            </Button>
          </Box>

          {/* Live Interactivity & Idle Freeze / Pile-up Tester */}
          <Divider sx={{ my: 0.25 }} />
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
              <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-on-surface-variant)' }}>
                Idle Freeze / Pile-up Preview
              </Typography>
              <Box sx={{ display: 'flex', gap: 0.5 }}>
                <Button
                  size="small"
                  variant={idleOverride === null ? 'contained' : 'text'}
                  onClick={() => setIdleOverride(null)}
                  sx={{ textTransform: 'none', borderRadius: '6px', minWidth: 'auto', px: 1, py: 0.25, fontSize: '11px' }}
                >
                  Live (Auto)
                </Button>
                <Button
                  size="small"
                  variant={idleOverride === 0 ? 'contained' : 'text'}
                  onClick={() => setIdleOverride(0)}
                  sx={{ textTransform: 'none', borderRadius: '6px', minWidth: 'auto', px: 1, py: 0.25, fontSize: '11px' }}
                >
                  Active (0%)
                </Button>
                <Button
                  size="small"
                  variant={idleOverride === 1 ? 'contained' : 'text'}
                  onClick={() => setIdleOverride(1)}
                  sx={{ textTransform: 'none', borderRadius: '6px', minWidth: 'auto', px: 1, py: 0.25, fontSize: '11px' }}
                >
                  Idle (100%)
                </Button>
              </Box>
            </Box>
            {idleOverride !== null && (
              <Slider
                size="small"
                min={0}
                max={100}
                value={Math.round(idleOverride * 100)}
                onChange={(_, val) => setIdleOverride((val as number) / 100)}
                aria-label="Idle accumulation preview"
                sx={{ py: 0.5 }}
              />
            )}
            <TextField
              size="small"
              fullWidth
              value={sandboxText}
              onChange={(e) => setSandboxText(e.target.value)}
              placeholder="Type or click anywhere here to test live reactions & thaw..."
              inputProps={{ 'aria-label': 'Interactive seasonal sandbox input' }}
            />
          </Box>

          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
            Effects render live right on this dialog and across all 5 Void windows. Preview overrides
            apply only to the current session and automatically reset to <code>Auto</code> when Void
            restarts. To change default runtimes permanently, edit{' '}
            <code>src/renderer/seasonal/seasonalSchedule.ts</code>.
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, maxHeight: '360px', overflowY: 'auto', pr: 0.5 }}>
          {GROUP_LABELS.map((group) => {
            const items = SEASONAL_EVENTS.filter((e) => e.seasonGroup === group.key);
            return (
              <Box key={group.key}>
                <Typography
                  variant="caption"
                  sx={{
                    fontWeight: 700,
                    textTransform: 'uppercase',
                    letterSpacing: '0.08em',
                    color: 'var(--color-primary)',
                    display: 'block',
                    mb: 0.75,
                  }}
                >
                  {group.label}
                </Typography>
                <Box
                  sx={{
                    border: '1px solid var(--color-surface-variant)',
                    borderRadius: '12px',
                    overflow: 'hidden',
                  }}
                >
                  {items.map((event, idx) => {
                    const isActive = state.holiday === event.id;
                    const isForced = state.source === 'preview' && state.holiday === event.id;
                    return (
                      <React.Fragment key={event.id}>
                        {idx > 0 && <Divider />}
                        <Box
                          sx={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 1.5,
                            px: 1.5,
                            py: 1,
                            backgroundColor: isActive ? 'rgba(103, 80, 164, 0.08)' : 'transparent',
                          }}
                        >
                          <Box sx={{ minWidth: 0, flex: 1 }}>
                            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                              <Typography variant="body2" sx={{ fontWeight: isActive ? 600 : 500 }}>
                                {event.name}
                              </Typography>
                              <Chip
                                size="small"
                                label={event.category === 'season' ? 'Season' : 'Holiday'}
                                variant="outlined"
                                sx={{ height: 18, fontSize: '10px' }}
                              />
                              <Typography
                                variant="caption"
                                sx={{
                                  fontFamily: 'var(--font-mono)',
                                  color: 'var(--color-on-surface-variant)',
                                  fontSize: '11px',
                                }}
                              >
                                {formatEventRuntime(event, year)}
                              </Typography>
                              {isForced && (
                                <Chip
                                  size="small"
                                  color="primary"
                                  label="Preview"
                                  sx={{ height: 18, fontSize: '10px' }}
                                />
                              )}
                            </Box>
                            <Typography
                              variant="caption"
                              sx={{ color: 'var(--color-on-surface-variant)', display: 'block' }}
                            >
                              {event.summary}
                            </Typography>
                          </Box>
                          <Switch
                            size="small"
                            checked={isActive}
                            onChange={(e) => handleToggleEvent(event.id, e.target.checked)}
                            inputProps={{ 'aria-label': `Toggle ${event.name}` }}
                          />
                        </Box>
                      </React.Fragment>
                    );
                  })}
                </Box>
              </Box>
            );
          })}
        </Box>
      </DialogContent>
      <DialogActions sx={{ px: 3, py: 2, position: 'relative', zIndex: 1 }}>
        <Button onClick={onClose} variant="contained">
          Done
        </Button>
      </DialogActions>
    </Dialog>
  );
}
