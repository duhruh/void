import React, { useEffect, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogContent,
  DialogTitle,
  IconButton,
  Tab,
  Tabs,
  TextField,
  Typography,
} from '@mui/material';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import CloudUploadIcon from '@mui/icons-material/CloudUploadOutlined';
import FolderSpecialIcon from '@mui/icons-material/FolderSpecialOutlined';
import LockIcon from '@mui/icons-material/LockOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlineOutlined';
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesomeOutlined';
import type { IngestedEntryDraft } from '../../main/core/ai/types';
import type { IngestParseSource } from '../../main/core/ai/ingestionService';
import IngestDraftCard from './IngestDraftCard';
import RepoOnboardingWizard from './RepoOnboardingWizard';

export const MAX_DROP_ANYTHING_FILE_BYTES = 128 * 1024;

export interface DropAnythingModalProps {
  open: boolean;
  onClose: () => void;
  secrets: string[];
  defaultVaultId?: string;
  isDarkMode: boolean;
  onSecretSaved?: (savedPath?: string) => void;
  initialTab?: 'paste' | 'repo';
}

export default function DropAnythingModal({
  open,
  onClose,
  secrets,
  defaultVaultId,
  isDarkMode,
  onSecretSaved,
  initialTab = 'paste',
}: DropAnythingModalProps) {
  const [activeTab, setActiveTab] = useState<'paste' | 'repo'>(initialTab);
  const [rawInput, setRawInput] = useState('');
  const [isDragActive, setIsDragActive] = useState(false);
  const [inputError, setInputError] = useState('');
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestParsing, setIngestParsing] = useState(false);
  const [ingestSaving, setIngestSaving] = useState(false);
  const [ingestDraft, setIngestDraft] = useState<IngestedEntryDraft | null>(null);
  const [ingestSource, setIngestSource] = useState<IngestParseSource>('heuristic');
  const [ingestSessionId, setIngestSessionId] = useState<string | null>(null);
  const [ingestError, setIngestError] = useState('');
  const [savedPathBanner, setSavedPathBanner] = useState<string | null>(null);
  const [repoWizardOpen, setRepoWizardOpen] = useState(false);

  const sessionIdRef = useRef<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setActiveTab(initialTab);
    }
  }, [open, initialTab]);

  const cancelAndReset = (cancelRemote: boolean) => {
    const activeId = sessionIdRef.current;
    sessionIdRef.current = null;
    if (cancelRemote && activeId && window.ai?.ingestCancel) {
      void window.ai.ingestCancel(activeId);
    }
    setRawInput('');
    setInputError('');
    setIsDragActive(false);
    setIngestOpen(false);
    setIngestParsing(false);
    setIngestSaving(false);
    setIngestDraft(null);
    setIngestSource('heuristic');
    setIngestSessionId(null);
    setIngestError('');
  };

  useEffect(() => {
    return () => {
      const activeId = sessionIdRef.current;
      sessionIdRef.current = null;
      if (activeId && window.ai?.ingestCancel) {
        void window.ai.ingestCancel(activeId);
      }
    };
  }, []);

  const handleDialogClose = () => {
    cancelAndReset(true);
    setSavedPathBanner(null);
    onClose();
  };

  const runParse = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed) {
      setInputError('Paste a secret, .env block, key, or recovery codes first.');
      return;
    }
    if (!window.ai?.ingestParse) {
      setInputError('Local ingestion parser is unavailable in this environment.');
      return;
    }

    setSavedPathBanner(null);
    setInputError('');
    setIngestError('');
    const previousSession = sessionIdRef.current;
    sessionIdRef.current = null;
    if (previousSession && window.ai?.ingestCancel) {
      void window.ai.ingestCancel(previousSession);
    }

    setIngestOpen(true);
    setIngestParsing(true);
    try {
      const result = await window.ai.ingestParse(trimmed, secrets, defaultVaultId);
      sessionIdRef.current = result.sessionId;
      setIngestSessionId(result.sessionId);
      setIngestDraft(result.draft);
      setIngestSource(result.source);
    } catch (err: any) {
      setIngestError(err?.message || 'Failed to parse pasted content locally.');
    } finally {
      setIngestParsing(false);
    }
  };

  const readDroppedFile = async (file: File) => {
    setInputError('');
    if (file.size > MAX_DROP_ANYTHING_FILE_BYTES) {
      setInputError(
        `File is too large (${Math.round(file.size / 1024)} KB). Maximum supported size is ${Math.round(
          MAX_DROP_ANYTHING_FILE_BYTES / 1024
        )} KB.`
      );
      return;
    }
    try {
      const content = await file.text();
      if (!content.trim()) {
        setInputError('That file appears to be empty.');
        return;
      }
      setRawInput(content);
      await runParse(content);
    } catch (err: any) {
      setInputError(err?.message || 'Could not read that file.');
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragActive(false);
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      void readDroppedFile(file);
      return;
    }
    const droppedText = e.dataTransfer?.getData('text/plain') || '';
    if (droppedText.trim()) {
      setRawInput(droppedText);
      void runParse(droppedText);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) {
      void readDroppedFile(file);
    }
  };

  const handleApprove = async (editedDraft: IngestedEntryDraft) => {
    if (!ingestSessionId || !window.ai?.ingestApprove) return;
    setIngestSaving(true);
    setIngestError('');
    try {
      const result = await window.ai.ingestApprove(ingestSessionId, editedDraft, defaultVaultId);
      const savedPath = result?.path || editedDraft.path;
      sessionIdRef.current = null;
      cancelAndReset(false);
      setSavedPathBanner(`Encrypted & saved to "${savedPath}"`);
      onSecretSaved?.(savedPath);
    } catch (err: any) {
      setIngestError(err?.message || 'Failed to save entry to vault.');
      setIngestSaving(false);
    }
  };

  const handleCancelDraft = () => {
    cancelAndReset(true);
  };

  return (
    <>
      <Dialog
        open={open}
        onClose={handleDialogClose}
        maxWidth="md"
        fullWidth
        data-testid="drop-anything-modal"
        PaperProps={{
          sx: {
            borderRadius: '20px',
            backgroundColor: 'var(--color-surface)',
            border: '1px solid var(--specular-edge)',
            boxShadow: 'var(--elevation-3)',
            overflow: 'hidden',
          },
        }}
      >
        <DialogTitle
          sx={{
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: 2,
            pb: 1,
          }}
        >
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
              <Typography
                variant="h6"
                component="span"
                sx={{ fontFamily: 'var(--font-heading)', fontWeight: 700 }}
              >
                Import / Drop Anything
              </Typography>
              <Chip
                size="small"
                icon={<LockIcon sx={{ fontSize: 13 }} />}
                label="100% Local RAM — never leaves your device"
                data-testid="drop-anything-trust-pill"
                sx={{
                  height: 24,
                  fontSize: '11px',
                  fontWeight: 600,
                  backgroundColor: isDarkMode
                    ? 'rgba(5, 150, 105, 0.14)'
                    : 'rgba(5, 150, 105, 0.10)',
                  color: 'var(--color-verified)',
                  border: '1px solid var(--lease-edge-soft)',
                  '& .MuiChip-icon': { color: 'var(--color-verified)' },
                }}
              />
            </Box>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              Safely classify and encrypt credentials, keys, recovery codes, or project .env files into Void.
            </Typography>
          </Box>
          <IconButton
            aria-label="Close Import dialog"
            onClick={handleDialogClose}
            size="small"
            sx={{ mt: 0.25 }}
          >
            <CloseIcon fontSize="small" />
          </IconButton>
        </DialogTitle>

        <Box sx={{ px: 3, borderBottom: '1px solid var(--specular-edge)' }}>
          <Tabs
            value={activeTab}
            onChange={(_e, next: 'paste' | 'repo') => {
              if (next !== activeTab) {
                if (ingestOpen) {
                  cancelAndReset(true);
                }
                setSavedPathBanner(null);
                setActiveTab(next);
              }
            }}
            sx={{
              minHeight: 40,
              '& .MuiTab-root': {
                minHeight: 40,
                textTransform: 'none',
                fontWeight: 600,
                fontSize: '13px',
              },
            }}
          >
            <Tab value="paste" label="Paste or Drop Secret" />
            <Tab value="repo" label="Scan a Project Repo (.env)" />
          </Tabs>
        </Box>

        <DialogContent sx={{ p: 3 }}>
          {activeTab === 'paste' ? (
            ingestOpen ? (
              <IngestDraftCard
                draft={ingestDraft}
                source={ingestSource}
                isParsing={ingestParsing}
                isSaving={ingestSaving}
                isDarkMode={isDarkMode}
                error={ingestError}
                onApprove={handleApprove}
                onCancel={handleCancelDraft}
              />
            ) : (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                {savedPathBanner && (
                  <Alert
                    severity="success"
                    icon={<CheckCircleIcon fontSize="small" />}
                    data-testid="drop-anything-saved-banner"
                    action={
                      <Button
                        size="small"
                        color="inherit"
                        onClick={handleDialogClose}
                        sx={{ textTransform: 'none', fontWeight: 600 }}
                      >
                        Done
                      </Button>
                    }
                  >
                    {savedPathBanner}
                  </Alert>
                )}

                <Box
                  data-testid="drop-anything-dropzone"
                  onDragOver={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    if (!isDragActive) setIsDragActive(true);
                  }}
                  onDragLeave={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    setIsDragActive(false);
                  }}
                  onDrop={handleDrop}
                  sx={{
                    borderRadius: '14px',
                    border: '1.5px dashed',
                    borderColor: isDragActive
                      ? 'var(--color-primary)'
                      : 'var(--specular-edge-strong)',
                    backgroundColor: isDragActive
                      ? 'rgba(124, 58, 237, 0.08)'
                      : isDarkMode
                        ? 'rgba(255, 255, 255, 0.02)'
                        : 'rgba(30, 27, 46, 0.02)',
                    p: 2,
                    transition: 'border-color 150ms ease, background-color 150ms ease',
                  }}
                >
                  <TextField
                    fullWidth
                    multiline
                    minRows={6}
                    maxRows={12}
                    value={rawInput}
                    onChange={(e) => {
                      setRawInput(e.target.value);
                      if (inputError) setInputError('');
                    }}
                    placeholder="Paste a .env block, API token (sk-..., ghp_...), PEM/SSH/age key, otpauth:// link, JSON credentials, or recovery codes — or drop a text file here."
                    inputProps={{
                      'aria-label': 'Paste secret content to import',
                      'data-testid': 'drop-anything-textarea',
                      style: {
                        fontFamily: 'var(--font-mono)',
                        fontSize: '12.5px',
                        lineHeight: 1.5,
                      },
                    }}
                    sx={{
                      '& .MuiOutlinedInput-root': {
                        backgroundColor: 'transparent',
                      },
                    }}
                  />

                  <Box
                    sx={{
                      mt: 1.5,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: 1,
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <input
                        ref={fileInputRef}
                        type="file"
                        accept=".env,.pem,.key,.json,.txt,.asc,.cfg,.conf,.ini,.yaml,.yml"
                        onChange={handleFileInputChange}
                        style={{ display: 'none' }}
                        data-testid="drop-anything-file-input"
                      />
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<CloudUploadIcon fontSize="small" />}
                        onClick={() => fileInputRef.current?.click()}
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        Choose a File
                      </Button>
                      <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                        or drag &amp; drop (max 128 KB)
                      </Typography>
                    </Box>

                    <Button
                      variant="contained"
                      disabled={!rawInput.trim() || ingestParsing}
                      startIcon={<AutoAwesomeIcon fontSize="small" />}
                      onClick={() => void runParse(rawInput)}
                      data-testid="drop-anything-analyze-btn"
                      sx={{
                        textTransform: 'none',
                        borderRadius: '10px',
                        fontWeight: 600,
                        px: 2.25,
                      }}
                    >
                      Analyze &amp; Preview
                    </Button>
                  </Box>
                </Box>

                {inputError && (
                  <Alert severity="error" data-testid="drop-anything-error">
                    {inputError}
                  </Alert>
                )}

                <Typography
                  variant="caption"
                  sx={{ color: 'var(--color-on-surface-variant)', textAlign: 'center' }}
                >
                  Nothing is saved until you review and confirm.
                </Typography>
              </Box>
            )
          ) : (
            <Box
              data-testid="drop-anything-repo-panel"
              sx={{
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'flex-start',
                gap: 2,
                p: 2.5,
                borderRadius: '14px',
                border: '1px solid var(--specular-edge)',
                backgroundColor: isDarkMode
                  ? 'rgba(255, 255, 255, 0.025)'
                  : 'rgba(30, 27, 46, 0.02)',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
                <FolderSpecialIcon sx={{ color: 'var(--color-primary)', fontSize: 28 }} />
                <Box>
                  <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
                    Move a project off plaintext .env files
                  </Typography>
                  <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Scan a local repository for .env and .env.example files, import secrets into Void, and generate .void.yaml so you can run with void-run instead of plaintext .env files.
                  </Typography>
                </Box>
              </Box>

              <Button
                variant="contained"
                startIcon={<FolderSpecialIcon fontSize="small" />}
                onClick={() => setRepoWizardOpen(true)}
                data-testid="drop-anything-launch-repo-wizard"
                sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: 600 }}
              >
                Launch Repo Onboarding Wizard
              </Button>
            </Box>
          )}
        </DialogContent>
      </Dialog>

      <RepoOnboardingWizard
        open={repoWizardOpen}
        onClose={() => setRepoWizardOpen(false)}
        onComplete={() => {
          onSecretSaved?.();
        }}
      />
    </>
  );
}
