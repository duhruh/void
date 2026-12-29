import React, { useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  Tab,
  Tabs,
  Typography,
} from '@mui/material';
import DescriptionIcon from '@mui/icons-material/DescriptionOutlined';
import VisibilityIcon from '@mui/icons-material/VisibilityOutlined';
import ContentCopyIcon from '@mui/icons-material/ContentCopyOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlined';
import CloudSyncIcon from '@mui/icons-material/CloudSyncOutlined';
import { isSafeExternalUrl, renderSafeMarkdown } from '../utils/markdownSanitizer';

export interface VaultReadmeOptionCardProps {
  mode: 'checkbox' | 'action';
  checked?: boolean;
  onCheckedChange?: (checked: boolean) => void;
  readmeExists?: boolean;
  readmeIsVoidManaged?: boolean;
  isNested?: boolean;
  relativeSubdir?: string;
  previewMarkdown?: string;
  onLoadPreview?: () => Promise<string | null>;
  onWrite?: (options: { overwrite: boolean; syncAfter: boolean }) => Promise<void>;
  hasRemote?: boolean;
  busy?: boolean;
  disabled?: boolean;
  statusMessage?: { severity: 'success' | 'warning' | 'error' | 'info'; text: string } | null;
  testIdPrefix?: string;
}

export default function VaultReadmeOptionCard({
  mode,
  checked = false,
  onCheckedChange,
  readmeExists = false,
  readmeIsVoidManaged = false,
  isNested = false,
  relativeSubdir,
  previewMarkdown,
  onLoadPreview,
  onWrite,
  hasRemote = false,
  busy = false,
  disabled = false,
  statusMessage = null,
  testIdPrefix = 'vault-readme',
}: VaultReadmeOptionCardProps) {
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewTab, setPreviewTab] = useState(0);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [loadedMarkdown, setLoadedMarkdown] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const effectiveMarkdown = loadedMarkdown ?? previewMarkdown ?? '';
  const targetNoun = isNested ? 'directory root' : 'repository root';

  const renderedHtml = useMemo(() => {
    if (!previewOpen || previewTab !== 0 || !effectiveMarkdown) {
      return '';
    }
    return renderSafeMarkdown(effectiveMarkdown);
  }, [previewOpen, previewTab, effectiveMarkdown]);

  const checkboxLabel = !readmeExists
    ? `Write a Void README.md at ${targetNoun}`
    : readmeIsVoidManaged
      ? `Overwrite Void README.md at ${targetNoun}`
      : `Overwrite existing README.md at ${targetNoun}`;

  const actionButtonLabel = readmeExists ? 'Overwrite README.md' : 'Write README.md';

  const handleOpenPreview = async () => {
    setPreviewOpen(true);
    setPreviewTab(0);
    setCopied(false);
    if (!previewMarkdown && onLoadPreview) {
      setPreviewLoading(true);
      try {
        const md = await onLoadPreview();
        if (md !== null) {
          setLoadedMarkdown(md);
        }
      } finally {
        setPreviewLoading(false);
      }
    } else if (onLoadPreview) {
      // Refresh preview in background if available
      onLoadPreview()
        .then((md) => {
          if (md !== null) setLoadedMarkdown(md);
        })
        .catch(() => {});
    }
  };

  const handleCopyMarkdown = async () => {
    if (!effectiveMarkdown) return;
    try {
      if (window.clipboard?.writeText) {
        await window.clipboard.writeText(effectiveMarkdown, false);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(effectiveMarkdown);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Ignore clipboard write failures silently
    }
  };

  const handleMarkdownClick = (e: React.MouseEvent<HTMLDivElement>) => {
    const target = (e.target as HTMLElement | null)?.closest('a');
    if (!target) return;
    const href = target.getAttribute('href');
    if (!href) return;
    e.preventDefault();
    if (isSafeExternalUrl(href)) {
      void window.windowControl?.openExternal?.(href);
    }
  };

  const canPreview = Boolean(previewMarkdown || onLoadPreview);

  return (
    <>
      <Box
        data-testid={`${testIdPrefix}-card`}
        sx={{
          border: '1px solid var(--color-surface-variant)',
          borderRadius: '10px',
          p: 1.5,
          display: 'flex',
          flexDirection: 'column',
          gap: 1,
          backgroundColor: 'rgba(255, 255, 255, 0.015)',
        }}
      >
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 1,
            flexWrap: 'wrap',
          }}
        >
          {mode === 'checkbox' ? (
            <FormControlLabel
              sx={{ m: 0 }}
              control={
                <Checkbox
                  size="small"
                  checked={checked}
                  disabled={disabled || busy}
                  onChange={(e) => onCheckedChange?.(e.target.checked)}
                  inputProps={{ 'data-testid': `${testIdPrefix}-checkbox` } as React.InputHTMLAttributes<HTMLInputElement>}
                />
              }
              label={
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                  <DescriptionIcon fontSize="small" color="primary" />
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>
                    {checkboxLabel}
                  </Typography>
                </Box>
              }
            />
          ) : (
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
              <DescriptionIcon fontSize="small" color="primary" />
              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                {isNested ? 'Directory README.md' : 'Repository README.md'}
              </Typography>
              {readmeExists ? (
                <Chip
                  size="small"
                  color={readmeIsVoidManaged ? 'success' : 'warning'}
                  variant="outlined"
                  label={readmeIsVoidManaged ? 'Void README exists' : 'Custom README exists'}
                  sx={{ height: 20, fontSize: '0.66rem' }}
                  data-testid={`${testIdPrefix}-status-chip`}
                />
              ) : (
                <Chip
                  size="small"
                  variant="outlined"
                  label="No README.md yet"
                  sx={{ height: 20, fontSize: '0.66rem' }}
                  data-testid={`${testIdPrefix}-status-chip`}
                />
              )}
            </Box>
          )}

          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
            {mode === 'checkbox' && readmeExists && !readmeIsVoidManaged && (
              <Chip
                size="small"
                color="warning"
                variant="outlined"
                label="Custom README exists"
                sx={{ height: 20, fontSize: '0.66rem' }}
              />
            )}
            {isNested && (
              <Chip
                size="small"
                color="info"
                variant="outlined"
                label={relativeSubdir ? `Nested directory (${relativeSubdir})` : 'Nested directory'}
                sx={{ height: 20, fontSize: '0.66rem' }}
                data-testid={`${testIdPrefix}-nested-chip`}
              />
            )}
            {canPreview && (
              <Button
                size="small"
                variant="text"
                disabled={disabled}
                startIcon={<VisibilityIcon fontSize="small" />}
                onClick={() => void handleOpenPreview()}
                sx={{ textTransform: 'none', py: 0.25, px: 1 }}
                data-testid={`${testIdPrefix}-preview-btn`}
              >
                Preview
              </Button>
            )}
          </Box>
        </Box>

        <Typography
          variant="caption"
          sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.45, pl: mode === 'checkbox' ? 3.75 : 0 }}
        >
          Generates a polished Void guide explaining this {isNested ? 'directory' : 'repository'}, its encryption format, handling tips, independent CLI recovery commands, and documentation links. Contains zero secrets.
        </Typography>

        {mode === 'action' && onWrite && (
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 1, flexWrap: 'wrap' }}>
            <Button
              size="small"
              variant={hasRemote ? 'outlined' : 'contained'}
              disabled={disabled || busy}
              startIcon={busy ? <CircularProgress size={14} /> : <DescriptionIcon fontSize="small" />}
              onClick={() => void onWrite({ overwrite: readmeExists, syncAfter: false })}
              sx={{ textTransform: 'none', borderRadius: '8px' }}
              data-testid={`${testIdPrefix}-write-btn`}
            >
              {busy ? 'Writing…' : actionButtonLabel}
            </Button>
            {hasRemote && (
              <Button
                size="small"
                variant="contained"
                disabled={disabled || busy}
                startIcon={busy ? <CircularProgress size={14} /> : <CloudSyncIcon fontSize="small" />}
                onClick={() => void onWrite({ overwrite: readmeExists, syncAfter: true })}
                sx={{ textTransform: 'none', borderRadius: '8px' }}
                data-testid={`${testIdPrefix}-write-sync-btn`}
              >
                {busy ? 'Syncing…' : `${readmeExists ? 'Overwrite' : 'Write'} & Sync`}
              </Button>
            )}
          </Box>
        )}

        {statusMessage && (
          <Alert severity={statusMessage.severity} sx={{ py: 0.25 }} data-testid={`${testIdPrefix}-status-alert`}>
            <Typography variant="caption">{statusMessage.text}</Typography>
          </Alert>
        )}
      </Box>

      {/* README Preview Dialog */}
      <Dialog
        open={previewOpen}
        onClose={() => setPreviewOpen(false)}
        maxWidth="md"
        fullWidth
        data-testid={`${testIdPrefix}-preview-dialog`}
      >
        <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, pb: 0 }}>
          README.md Preview
        </DialogTitle>
        <Box sx={{ borderBottom: 1, borderColor: 'divider', px: 3 }}>
          <Tabs value={previewTab} onChange={(_, v) => setPreviewTab(v)}>
            <Tab label="Rendered" sx={{ textTransform: 'none' }} />
            <Tab label="Raw Markdown" sx={{ textTransform: 'none' }} />
          </Tabs>
        </Box>
        <DialogContent sx={{ minHeight: 320, maxHeight: '65vh', overflowY: 'auto', pt: 2 }}>
          {previewLoading ? (
            <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', py: 6, gap: 1.5 }}>
              <CircularProgress size={20} />
              <Typography variant="body2">Generating preview…</Typography>
            </Box>
          ) : !effectiveMarkdown ? (
            <Typography variant="body2" color="text.secondary">
              Preview unavailable.
            </Typography>
          ) : previewTab === 0 ? (
            <Box
              onClick={handleMarkdownClick}
              sx={{
                fontSize: '0.88rem',
                lineHeight: 1.6,
                '& h1, & h2, & h3': { fontFamily: 'var(--font-heading)', mt: 2, mb: 1 },
                '& pre': {
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.78rem',
                  p: 1.5,
                  borderRadius: '8px',
                  overflowX: 'auto',
                  backgroundColor: 'rgba(0, 0, 0, 0.25)',
                },
                '& code': {
                  fontFamily: 'var(--font-mono)',
                  fontSize: '0.82em',
                },
                '& table': {
                  borderCollapse: 'collapse',
                  width: '100%',
                  my: 1.5,
                },
                '& th, & td': {
                  border: '1px solid var(--color-surface-variant)',
                  px: 1.25,
                  py: 0.75,
                  textAlign: 'left',
                },
                '& blockquote': {
                  borderLeft: '3px solid var(--color-primary)',
                  pl: 1.5,
                  ml: 0,
                  color: 'var(--color-on-surface-variant)',
                },
                '& a': {
                  color: 'var(--color-primary)',
                },
              }}
              data-testid={`${testIdPrefix}-preview-rendered`}
              dangerouslySetInnerHTML={{ __html: renderedHtml }}
            />
          ) : (
            <Box
              component="pre"
              data-testid={`${testIdPrefix}-preview-raw`}
              sx={{
                m: 0,
                p: 1.5,
                borderRadius: '8px',
                backgroundColor: 'rgba(0, 0, 0, 0.25)',
                fontFamily: 'var(--font-mono)',
                fontSize: '0.76rem',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
              }}
            >
              {effectiveMarkdown}
            </Box>
          )}
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2, justifyContent: 'space-between' }}>
          <Button
            size="small"
            variant="outlined"
            disabled={!effectiveMarkdown}
            startIcon={copied ? <CheckCircleIcon fontSize="small" color="success" /> : <ContentCopyIcon fontSize="small" />}
            onClick={() => void handleCopyMarkdown()}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
          >
            {copied ? 'Copied!' : 'Copy Markdown'}
          </Button>
          <Button onClick={() => setPreviewOpen(false)} variant="contained" sx={{ textTransform: 'none' }}>
            Close
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
