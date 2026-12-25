import React, { useEffect, useState } from 'react';
import { Box, Typography, Button, Paper, TextField, Chip } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import CopyIcon from '@mui/icons-material/ContentCopyOutlined';
import ReRollIcon from '@mui/icons-material/AutorenewOutlined';
import TuneIcon from '@mui/icons-material/TuneOutlined';
import { AppConfig } from '../../main/config';
import SeasonalOverlay from '../seasonal/SeasonalOverlay';

interface PwgenPopupProps {
  config: AppConfig;
}

export default function PwgenPopup({ config }: PwgenPopupProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [password, setPassword] = useState('Generating...');
  const [copied, setCopied] = useState(false);
  const [constraintMode, setConstraintMode] = useState(false);
  const [constraintPrompt, setConstraintPrompt] = useState('');
  const [constraintSummary, setConstraintSummary] = useState<string[]>([]);
  const [constraintError, setConstraintError] = useState('');

  const generateStandard = async () => {
    const pwgenFn = window.vault?.pwgen ?? window.gopass?.pwgen;
    if (pwgenFn) {
      try {
        const argsStr = config.application.pwgen_arguments || '20';
        const result = await pwgenFn(argsStr);
        setPassword(result);
        setConstraintSummary([]);
        setConstraintError('');
        setCopied(false);
      } catch (err) {
        console.error('Failed to generate password:', err);
        setPassword('Error generating password');
      }
    }
  };

  const generateWithConstraints = async () => {
    const trimmed = constraintPrompt.trim();
    if (!trimmed) {
      setConstraintError('Enter a constraint (e.g. "easy to type on a TV remote").');
      return;
    }
    if (!window.workflows?.constraintPwgen) {
      setConstraintError('Constraint generator is unavailable.');
      return;
    }
    setConstraintError('');
    try {
      const res = await window.workflows.constraintPwgen({ prompt: trimmed });
      if (!res.ok) {
        setConstraintError(res.error);
        setConstraintSummary([]);
        return;
      }
      setPassword(res.value);
      setConstraintSummary(res.summary);
      setCopied(false);
    } catch (err: any) {
      setConstraintError(err?.message || 'Failed to generate constrained password.');
    }
  };

  const generate = async () => {
    if (constraintMode) {
      await generateWithConstraints();
    } else {
      await generateStandard();
    }
  };

  const copyAndClose = async () => {
    if (password && password !== 'Generating...' && password !== 'Error generating password') {
      try {
        await navigator.clipboard.writeText(password);
        setCopied(true);
        // Delay slightly for visual feedback before closing window
        setTimeout(async () => {
          if (window.windowControl) {
            await window.windowControl.hidePwgen();
          }
        }, 300);
      } catch (err) {
        console.error('Failed to copy to clipboard:', err);
      }
    }
  };

  useEffect(() => {
    generateStandard();

    // Listen to show event to regenerate
    if (window.windowControl) {
      const unsub = window.windowControl.onShowPwgen(() => {
        setPassword('Generating...');
        setConstraintError('');
        if (!constraintMode) {
          generateStandard();
        }
      });
      return unsub;
    }
  }, [config.application.pwgen_arguments]);

  // Keybindings (skip Space/Enter hijacking while typing inside constraint text input)
  useEffect(() => {
    const handleKeyDown = async (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isTyping = target?.tagName === 'INPUT' || target?.tagName === 'TEXTAREA';

      if (e.key === 'Escape') {
        e.preventDefault();
        if (window.windowControl) {
          await window.windowControl.hidePwgen();
        }
        return;
      }
      if (isTyping) {
        if (e.key === 'Enter') {
          e.preventDefault();
          await generateWithConstraints();
        }
        return;
      }

      if (e.key === 'Enter') {
        e.preventDefault();
        await copyAndClose();
      } else if (e.key === ' ') {
        e.preventDefault();
        setPassword('Generating...');
        await generate();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [password, constraintMode, constraintPrompt]);

  return (
    <Box
      sx={{
        width: '100vw',
        height: '100vh',
        padding: '8px',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        alignItems: 'center',
        background: 'transparent',
        boxSizing: 'border-box',
      }}
    >
      <Paper
        className="glass-panel animate-fade-in"
        elevation={3}
        sx={{
          width: '100%',
          height: '100%',
          borderRadius: '16px',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'center',
          alignItems: 'center',
          padding: '14px 16px',
          boxShadow: 'var(--elevation-3)',
          border: '1px solid var(--glass-border)',
          boxSizing: 'border-box',
          overflow: 'hidden',
          position: 'relative',
        }}
      >
        <SeasonalOverlay surface="pwgen" config={config} isDarkMode={isDarkMode} />
        <Box
          sx={{
            width: '100%',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            mb: 0.75,
          }}
        >
          <Typography
            variant="caption"
            sx={{
              color: 'var(--color-outline)',
              fontWeight: 600,
              letterSpacing: '0.1em',
              textTransform: 'uppercase',
            }}
          >
            One-Time Password
          </Typography>
          <Chip
            size="small"
            icon={<TuneIcon sx={{ fontSize: '14px !important' }} />}
            label="Constraints"
            clickable
            color={constraintMode ? 'primary' : 'default'}
            variant={constraintMode ? 'filled' : 'outlined'}
            data-testid="pwgen-constraint-toggle"
            onClick={() => {
              setConstraintMode((prev) => !prev);
              setConstraintError('');
            }}
            sx={{ height: 22, fontSize: '0.7rem' }}
          />
        </Box>

        {constraintMode && (
          <Box sx={{ width: '100%', mb: 1, display: 'flex', flexDirection: 'column', gap: 0.5 }}>
            <TextField
              size="small"
              fullWidth
              placeholder='e.g. "max 16 chars, no $ or quotes"'
              value={constraintPrompt}
              onChange={(e) => setConstraintPrompt(e.target.value)}
              inputProps={{ 'aria-label': 'Password constraints' }}
              data-testid="pwgen-constraint-input"
              sx={{
                '& .MuiInputBase-input': { py: 0.65, fontSize: '0.78rem' },
              }}
            />
            {constraintError && (
              <Typography
                variant="caption"
                color="error"
                role="alert"
                data-testid="pwgen-constraint-error"
                sx={{ fontSize: '0.68rem', lineHeight: 1.2 }}
              >
                {constraintError}
              </Typography>
            )}
            {constraintSummary.length > 0 && !constraintError && (
              <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                {constraintSummary.slice(0, 4).map((tag) => (
                  <Chip
                    key={tag}
                    size="small"
                    label={tag}
                    variant="outlined"
                    sx={{ height: 18, fontSize: '0.64rem' }}
                  />
                ))}
              </Box>
            )}
          </Box>
        )}

        <Typography
          variant="h5"
          sx={{
            fontFamily: 'var(--font-mono)',
            fontSize: password.length > 25 ? '0.9rem' : password.length > 15 ? '1.1rem' : '1.25rem',
            fontWeight: 500,
            letterSpacing: '0.05em',
            color: password === 'Generating...' ? 'var(--color-outline)' : 'var(--color-primary)',
            backgroundColor: 'var(--color-surface-variant)',
            py: 1,
            px: 2,
            borderRadius: '8px',
            width: '100%',
            maxWidth: '100%',
            maxHeight: '64px',
            overflowY: 'auto',
            textAlign: 'center',
            wordBreak: 'break-all',
            mb: 1.25,
            userSelect: 'text',
            boxSizing: 'border-box',
          }}
        >
          {password}
        </Typography>

        <Box sx={{ display: 'flex', gap: 1, width: '100%' }}>
          <Button
            variant="contained"
            fullWidth
            onClick={copyAndClose}
            startIcon={<CopyIcon />}
            sx={{
              height: '36px',
              backgroundColor: copied ? '#4caf50' : 'var(--color-primary)',
              color: copied ? '#ffffff' : 'var(--color-on-primary)',
              '&:hover': {
                backgroundColor: copied ? '#45a049' : 'rgba(103, 80, 164, 0.9)',
              },
              flex: 1,
              px: 1.5,
              fontSize: '0.85rem',
              whiteSpace: 'nowrap',
            }}
          >
            {copied ? 'Copied!' : 'Copy (⏎)'}
          </Button>

          <Button
            variant="outlined"
            onClick={generate}
            startIcon={<ReRollIcon />}
            sx={{
              height: '36px',
              borderColor: 'var(--color-outline)',
              color: 'var(--color-on-surface)',
              flex: 1,
              px: 1.5,
              fontSize: '0.85rem',
              whiteSpace: 'nowrap',
            }}
          >
            Re-roll (Space)
          </Button>
        </Box>
      </Paper>
    </Box>
  );
}
