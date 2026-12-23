import React, { useState } from 'react';
import { useTheme } from '@mui/material/styles';
import {
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
} from '@mui/material';
import type { AppConfig } from '../../main/config';
import SeasonalOverlay from './SeasonalOverlay';
import HolidayTesterPanel from './HolidayTesterPanel';

interface HolidayTesterDialogProps {
  open: boolean;
  onClose: () => void;
  config: AppConfig;
  onUpdateConfig: (next: AppConfig) => Promise<void> | void;
}

export default function HolidayTesterDialog({
  open,
  onClose,
  config,
  onUpdateConfig,
}: HolidayTesterDialogProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [idleOverride, setIdleOverride] = useState<number | null>(null);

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
        allowFrost={true}
      />

      <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, position: 'relative', zIndex: 1 }}>
        Holiday Easter Eggs Tester
      </DialogTitle>
      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 1, position: 'relative', zIndex: 1 }}>
        <HolidayTesterPanel
          config={config}
          onUpdateConfig={onUpdateConfig}
          idleOverride={idleOverride}
          onIdleOverrideChange={setIdleOverride}
          embedded={false}
        />
      </DialogContent>
      <DialogActions sx={{ px: 3, py: 2, position: 'relative', zIndex: 1 }}>
        <Button onClick={onClose} variant="contained">
          Done
        </Button>
      </DialogActions>
    </Dialog>
  );
}
