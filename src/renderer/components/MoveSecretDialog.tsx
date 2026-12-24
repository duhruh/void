import React, { useEffect, useMemo, useState } from 'react';
import {
  Autocomplete,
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
  TextField,
  Typography,
} from '@mui/material';
import DriveFileMoveIcon from '@mui/icons-material/DriveFileMoveOutlined';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import CreateNewFolderIcon from '@mui/icons-material/CreateNewFolderOutlined';
import type { MoveOperation } from '../../main/core/types';
import {
  joinSecretPath,
  normalizeSecretPath,
  planFolderMove,
  planSecretsMoveToDirectory,
  splitSecretPath,
  validateSecretPath,
} from '../utils/secretPaths';

export type MoveDialogMode =
  | { kind: 'secret'; secretPath: string }
  | { kind: 'secrets'; secretPaths: string[] }
  | { kind: 'folder'; folderPath: string };

export interface MoveDialogConfirmMeta {
  renamedFolderFrom?: string;
  renamedFolderTo?: string;
  targetLabel?: string;
}

interface MoveSecretDialogProps {
  open: boolean;
  mode: MoveDialogMode | null;
  allSecrets: string[];
  existingDirectories: string[];
  busy: boolean;
  onClose: () => void;
  onConfirm: (moves: MoveOperation[], force: boolean, meta: MoveDialogConfirmMeta) => void;
}

const MAX_PREVIEW_ITEMS = 6;

export default function MoveSecretDialog({
  open,
  mode,
  allSecrets,
  existingDirectories,
  busy,
  onClose,
  onConfirm,
}: MoveSecretDialogProps) {
  const [directory, setDirectory] = useState('');
  const [secretName, setSecretName] = useState('');
  const [folderName, setFolderName] = useState('');
  const [confirmOverwrite, setConfirmOverwrite] = useState(false);

  useEffect(() => {
    if (!open || !mode) return;
    setConfirmOverwrite(false);

    if (mode.kind === 'secret') {
      const { directory: dir, name } = splitSecretPath(mode.secretPath);
      setDirectory(dir);
      setSecretName(name);
      setFolderName('');
    } else if (mode.kind === 'secrets') {
      const firstDir =
        mode.secretPaths.length > 0 ? splitSecretPath(mode.secretPaths[0]).directory : '';
      const allSameDir = mode.secretPaths.every(
        (p) => splitSecretPath(p).directory === firstDir
      );
      setDirectory(allSameDir ? firstDir : '');
      setSecretName('');
      setFolderName('');
    } else if (mode.kind === 'folder') {
      const { directory: parentDir, name } = splitSecretPath(mode.folderPath);
      setDirectory(parentDir);
      setFolderName(name);
      setSecretName('');
    }
  }, [open, mode]);

  const folderOptions = useMemo(() => {
    if (!mode || mode.kind !== 'folder') return existingDirectories;
    const norm = normalizeSecretPath(mode.folderPath);
    return existingDirectories.filter(
      (d) => d !== norm && !d.startsWith(`${norm}/`)
    );
  }, [mode, existingDirectories]);

  const secretCountInFolder = useMemo(() => {
    if (!mode || mode.kind !== 'folder') return 0;
    const prefix = `${normalizeSecretPath(mode.folderPath)}/`;
    return allSecrets.filter((s) => s.startsWith(prefix)).length;
  }, [mode, allSecrets]);

  const singleValidation = useMemo(() => {
    if (!mode || mode.kind !== 'secret') return null;
    const targetPath = joinSecretPath(directory, secretName);
    return validateSecretPath(targetPath, allSecrets, { sourcePath: mode.secretPath });
  }, [mode, directory, secretName, allSecrets]);

  const secretsPlan = useMemo(() => {
    if (!mode || mode.kind !== 'secrets') return null;
    return planSecretsMoveToDirectory(mode.secretPaths, directory, allSecrets);
  }, [mode, directory, allSecrets]);

  const folderPlan = useMemo(() => {
    if (!mode || mode.kind !== 'folder') return null;
    const normName = normalizeSecretPath(folderName);
    if (!normName) {
      return {
        valid: false,
        error: 'Directory name cannot be empty.',
        moves: [],
        conflicts: [],
        createsNewDirectory: false,
        targetDirectory: normalizeSecretPath(directory),
      };
    }
    const targetFolder = joinSecretPath(directory, normName);
    return planFolderMove(mode.folderPath, targetFolder, allSecrets);
  }, [mode, directory, folderName, allSecrets]);

  const hasConflicts = useMemo(() => {
    if (!mode) return false;
    if (mode.kind === 'secret') return Boolean(singleValidation?.willOverwrite);
    if (mode.kind === 'secrets') return Boolean(secretsPlan && secretsPlan.conflicts.length > 0);
    return Boolean(folderPlan && folderPlan.conflicts.length > 0);
  }, [mode, singleValidation, secretsPlan, folderPlan]);

  const conflictCount = useMemo(() => {
    if (!mode) return 0;
    if (mode.kind === 'secret') return singleValidation?.willOverwrite ? 1 : 0;
    if (mode.kind === 'secrets') return secretsPlan?.conflicts.length ?? 0;
    return folderPlan?.conflicts.length ?? 0;
  }, [mode, singleValidation, secretsPlan, folderPlan]);

  const errorMessage = useMemo(() => {
    if (!mode) return undefined;
    if (mode.kind === 'secret') return singleValidation?.error;
    if (mode.kind === 'secrets') return secretsPlan?.error;
    return folderPlan?.error;
  }, [mode, singleValidation, secretsPlan, folderPlan]);

  const createsNewDirectory = useMemo(() => {
    if (!mode) return false;
    if (mode.kind === 'secret') return Boolean(singleValidation?.createsNewDirectory);
    if (mode.kind === 'secrets') return Boolean(secretsPlan?.createsNewDirectory);
    return Boolean(folderPlan?.createsNewDirectory);
  }, [mode, singleValidation, secretsPlan, folderPlan]);

  const isValid = useMemo(() => {
    if (!mode) return false;
    if (mode.kind === 'secret') return Boolean(singleValidation?.valid);
    if (mode.kind === 'secrets') return Boolean(secretsPlan?.valid);
    return Boolean(folderPlan?.valid);
  }, [mode, singleValidation, secretsPlan, folderPlan]);

  const canSubmit = isValid && !busy && (!hasConflicts || confirmOverwrite);

  const handleSubmit = () => {
    if (!mode || !canSubmit) return;

    if (mode.kind === 'secret' && singleValidation) {
      onConfirm(
        [{ from: mode.secretPath, to: singleValidation.normalized }],
        singleValidation.willOverwrite && confirmOverwrite,
        { targetLabel: singleValidation.normalized }
      );
    } else if (mode.kind === 'secrets' && secretsPlan) {
      onConfirm(
        secretsPlan.moves,
        secretsPlan.conflicts.length > 0 && confirmOverwrite,
        { targetLabel: secretsPlan.targetDirectory || 'Root' }
      );
    } else if (mode.kind === 'folder' && folderPlan) {
      onConfirm(
        folderPlan.moves,
        folderPlan.conflicts.length > 0 && confirmOverwrite,
        {
          renamedFolderFrom: normalizeSecretPath(mode.folderPath),
          renamedFolderTo: folderPlan.targetDirectory,
          targetLabel: folderPlan.targetDirectory || 'Root',
        }
      );
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && canSubmit) {
      e.preventDefault();
      handleSubmit();
    }
  };

  const title = !mode
    ? ''
    : mode.kind === 'secret'
      ? 'Rename / Move Secret'
      : mode.kind === 'secrets'
        ? `Move ${mode.secretPaths.length} Secrets`
        : 'Rename / Move Directory';

  const confirmLabel = hasConflicts
    ? mode?.kind === 'secret'
      ? 'Overwrite & Move'
      : `Overwrite & Move (${conflictCount})`
    : 'Move';

  const previewMoves: MoveOperation[] =
    mode?.kind === 'secrets'
      ? secretsPlan?.moves ?? []
      : mode?.kind === 'folder'
        ? folderPlan?.moves ?? []
        : [];

  return (
    <Dialog
      open={open}
      onClose={busy ? undefined : onClose}
      maxWidth="sm"
      fullWidth
      PaperProps={{
        sx: {
          borderRadius: '20px',
          backgroundColor: 'var(--color-surface)',
          border: '1px solid var(--glass-border)',
          boxShadow: 'var(--elevation-3)',
        },
      }}
    >
      <DialogTitle
        sx={{
          fontFamily: 'var(--font-heading)',
          fontWeight: 600,
          display: 'flex',
          alignItems: 'center',
          gap: 1.5,
          pb: 1,
        }}
      >
        <DriveFileMoveIcon sx={{ color: 'var(--color-primary)' }} />
        <Box sx={{ flex: 1 }}>{title}</Box>
        {mode?.kind === 'folder' && (
          <Chip
            size="small"
            label={`${secretCountInFolder} secret${secretCountInFolder === 1 ? '' : 's'}`}
            sx={{ fontSize: '11px', fontWeight: 600 }}
          />
        )}
      </DialogTitle>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 1 }}>
        {mode?.kind === 'secret' && (
          <>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <Autocomplete
                freeSolo
                options={folderOptions}
                inputValue={directory}
                disabled={busy}
                onInputChange={(_event, newInputValue) => {
                  setDirectory(newInputValue);
                  setConfirmOverwrite(false);
                }}
                onChange={(_event, newValue) => {
                  setDirectory(typeof newValue === 'string' ? newValue : '');
                  setConfirmOverwrite(false);
                }}
                renderInput={(params) => (
                  <TextField
                    {...params}
                    label="Directory"
                    placeholder="Root (or select / type a new directory)"
                    size="small"
                    fullWidth
                    onKeyDown={handleKeyDown}
                  />
                )}
              />
              {directory && (
                <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Chip
                    size="small"
                    label="Move to Root"
                    variant="outlined"
                    onClick={() => {
                      setDirectory('');
                      setConfirmOverwrite(false);
                    }}
                    disabled={busy}
                    sx={{ fontSize: '11px', cursor: 'pointer' }}
                  />
                </Box>
              )}
            </Box>

            <TextField
              label="Secret Name"
              value={secretName}
              onChange={(e) => {
                setSecretName(e.target.value);
                setConfirmOverwrite(false);
              }}
              onKeyDown={handleKeyDown}
              disabled={busy}
              autoFocus
              size="small"
              fullWidth
            />

            <Box
              sx={{
                p: 1.5,
                borderRadius: '12px',
                border: '1px solid var(--color-surface-variant)',
                backgroundColor: 'rgba(103, 80, 164, 0.04)',
                fontFamily: 'var(--font-mono)',
                fontSize: '12px',
                display: 'flex',
                flexDirection: 'column',
                gap: 0.75,
              }}
            >
              <Box sx={{ display: 'flex', gap: 1, alignItems: 'baseline' }}>
                <Typography
                  variant="caption"
                  sx={{ minWidth: '40px', color: 'var(--color-outline)', fontWeight: 600 }}
                >
                  From:
                </Typography>
                <Typography
                  variant="caption"
                  sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}
                >
                  {mode.secretPath}
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
                <Typography
                  variant="caption"
                  sx={{ minWidth: '40px', color: 'var(--color-outline)', fontWeight: 600 }}
                >
                  To:
                </Typography>
                <Typography
                  variant="caption"
                  sx={{
                    fontFamily: 'var(--font-mono)',
                    fontWeight: 600,
                    color: errorMessage ? '#ba1a1a' : 'var(--color-primary)',
                    wordBreak: 'break-all',
                  }}
                >
                  {singleValidation?.normalized || '(empty)'}
                </Typography>
                {createsNewDirectory && !errorMessage && (
                  <Chip
                    size="small"
                    icon={<CreateNewFolderIcon sx={{ fontSize: '14px !important' }} />}
                    label="New directory"
                    color="primary"
                    variant="outlined"
                    sx={{ height: '20px', fontSize: '10px' }}
                  />
                )}
              </Box>
            </Box>
          </>
        )}

        {mode?.kind === 'secrets' && (
          <>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <Autocomplete
                freeSolo
                options={folderOptions}
                inputValue={directory}
                disabled={busy}
                onInputChange={(_event, newInputValue) => {
                  setDirectory(newInputValue);
                  setConfirmOverwrite(false);
                }}
                onChange={(_event, newValue) => {
                  setDirectory(typeof newValue === 'string' ? newValue : '');
                  setConfirmOverwrite(false);
                }}
                renderInput={(params) => (
                  <TextField
                    {...params}
                    label="Destination Directory"
                    placeholder="Root (or select / type a new directory)"
                    size="small"
                    fullWidth
                    autoFocus
                    onKeyDown={handleKeyDown}
                  />
                )}
              />
              {directory && (
                <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Chip
                    size="small"
                    label="Move to Root"
                    variant="outlined"
                    onClick={() => {
                      setDirectory('');
                      setConfirmOverwrite(false);
                    }}
                    disabled={busy}
                    sx={{ fontSize: '11px', cursor: 'pointer' }}
                  />
                </Box>
              )}
            </Box>

            <Box
              sx={{
                p: 1.5,
                borderRadius: '12px',
                border: '1px solid var(--color-surface-variant)',
                backgroundColor: 'rgba(103, 80, 164, 0.04)',
                display: 'flex',
                flexDirection: 'column',
                gap: 0.75,
                maxHeight: '180px',
                overflowY: 'auto',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 0.5 }}>
                <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
                  Preview
                </Typography>
                {createsNewDirectory && !errorMessage && (
                  <Chip
                    size="small"
                    icon={<CreateNewFolderIcon sx={{ fontSize: '14px !important' }} />}
                    label="New directory"
                    color="primary"
                    variant="outlined"
                    sx={{ height: '20px', fontSize: '10px' }}
                  />
                )}
              </Box>
              {previewMoves.slice(0, MAX_PREVIEW_ITEMS).map((m) => (
                <Typography
                  key={m.from}
                  variant="caption"
                  sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}
                >
                  {m.from} → <strong>{m.to}</strong>
                </Typography>
              ))}
              {previewMoves.length > MAX_PREVIEW_ITEMS && (
                <Typography variant="caption" color="text.secondary">
                  + {previewMoves.length - MAX_PREVIEW_ITEMS} more
                </Typography>
              )}
              {previewMoves.length === 0 && (
                <Typography variant="caption" color="text.secondary">
                  No changes to preview.
                </Typography>
              )}
            </Box>
          </>
        )}

        {mode?.kind === 'folder' && (
          <>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <Autocomplete
                freeSolo
                options={folderOptions}
                inputValue={directory}
                disabled={busy}
                onInputChange={(_event, newInputValue) => {
                  setDirectory(newInputValue);
                  setConfirmOverwrite(false);
                }}
                onChange={(_event, newValue) => {
                  setDirectory(typeof newValue === 'string' ? newValue : '');
                  setConfirmOverwrite(false);
                }}
                renderInput={(params) => (
                  <TextField
                    {...params}
                    label="Parent Directory"
                    placeholder="Top-level (or select / type a new parent)"
                    size="small"
                    fullWidth
                    onKeyDown={handleKeyDown}
                  />
                )}
              />
              {directory && (
                <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Chip
                    size="small"
                    label="Top-level"
                    variant="outlined"
                    onClick={() => {
                      setDirectory('');
                      setConfirmOverwrite(false);
                    }}
                    disabled={busy}
                    sx={{ fontSize: '11px', cursor: 'pointer' }}
                  />
                </Box>
              )}
            </Box>

            <TextField
              label="Directory Name"
              value={folderName}
              onChange={(e) => {
                setFolderName(e.target.value);
                setConfirmOverwrite(false);
              }}
              onKeyDown={handleKeyDown}
              disabled={busy}
              autoFocus
              size="small"
              fullWidth
            />

            <Box
              sx={{
                p: 1.5,
                borderRadius: '12px',
                border: '1px solid var(--color-surface-variant)',
                backgroundColor: 'rgba(103, 80, 164, 0.04)',
                display: 'flex',
                flexDirection: 'column',
                gap: 0.75,
                maxHeight: '180px',
                overflowY: 'auto',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                <Typography
                  variant="caption"
                  sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}
                >
                  {mode.folderPath}/* →{' '}
                  <strong style={{ color: errorMessage ? '#ba1a1a' : 'var(--color-primary)' }}>
                    {folderPlan?.targetDirectory ? `${folderPlan.targetDirectory}/*` : '(empty)'}
                  </strong>
                </Typography>
                {createsNewDirectory && !errorMessage && (
                  <Chip
                    size="small"
                    icon={<CreateNewFolderIcon sx={{ fontSize: '14px !important' }} />}
                    label="New directory"
                    color="primary"
                    variant="outlined"
                    sx={{ height: '20px', fontSize: '10px' }}
                  />
                )}
              </Box>
              {previewMoves.slice(0, MAX_PREVIEW_ITEMS).map((m) => (
                <Typography
                  key={m.from}
                  variant="caption"
                  sx={{ fontFamily: 'var(--font-mono)', color: 'var(--color-on-surface-variant)', wordBreak: 'break-all' }}
                >
                  {m.from} → {m.to}
                </Typography>
              ))}
              {previewMoves.length > MAX_PREVIEW_ITEMS && (
                <Typography variant="caption" color="text.secondary">
                  + {previewMoves.length - MAX_PREVIEW_ITEMS} more
                </Typography>
              )}
            </Box>
          </>
        )}

        {errorMessage && (
          <Typography variant="caption" sx={{ color: '#ba1a1a', fontWeight: 500 }}>
            {errorMessage}
          </Typography>
        )}

        {!errorMessage && hasConflicts && (
          <Box
            sx={{
              p: 1.5,
              borderRadius: '12px',
              border: '1px solid #ed6c02',
              backgroundColor: 'rgba(237, 108, 2, 0.08)',
              display: 'flex',
              flexDirection: 'column',
              gap: 0.75,
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, color: '#ed6c02' }}>
              <WarningAmberIcon fontSize="small" />
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                {mode?.kind === 'secret'
                  ? 'A secret already exists at this path.'
                  : `${conflictCount} existing secret${conflictCount === 1 ? '' : 's'} will be overwritten.`}
              </Typography>
            </Box>
            <FormControlLabel
              control={
                <Checkbox
                  size="small"
                  checked={confirmOverwrite}
                  onChange={(e) => setConfirmOverwrite(e.target.checked)}
                  disabled={busy}
                />
              }
              label={
                <Typography variant="caption">
                  {mode?.kind === 'secret'
                    ? 'Overwrite existing secret'
                    : `Overwrite ${conflictCount} existing secret${conflictCount === 1 ? '' : 's'}`}
                </Typography>
              }
            />
          </Box>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2.5, pt: 1, gap: 1 }}>
        <Button onClick={onClose} disabled={busy} variant="outlined" sx={{ borderRadius: '100px', textTransform: 'none' }}>
          Cancel
        </Button>
        <Button
          onClick={handleSubmit}
          disabled={!canSubmit}
          variant="contained"
          color={hasConflicts ? 'warning' : 'primary'}
          startIcon={busy ? <CircularProgress size={14} color="inherit" /> : <DriveFileMoveIcon />}
          sx={{ borderRadius: '100px', textTransform: 'none', px: 2.5 }}
        >
          {confirmLabel}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
