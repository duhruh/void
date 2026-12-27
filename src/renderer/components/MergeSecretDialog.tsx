import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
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
  Divider,
  FormControlLabel,
  IconButton,
  Paper,
  Radio,
  RadioGroup,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import SwapHorizIcon from '@mui/icons-material/SwapHorizOutlined';
import CallMergeIcon from '@mui/icons-material/CallMergeOutlined';
import EyeIcon from '@mui/icons-material/VisibilityOutlined';
import EyeOffIcon from '@mui/icons-material/VisibilityOffOutlined';
import type { MergeSecretPayload, MergeSecretResult, SecretData } from '../../main/gopass';
import {
  NotesMergeMode,
  analyzeSecretMerge,
  buildMergedSecret,
  formatTotpUriLabel,
  isBinarySecretData,
  rankMergeCandidates,
} from '../utils/secretMerge';

export interface MergeSecretDialogProps {
  open: boolean;
  onClose: () => void;
  secrets: string[];
  initialDestinationPath: string | null;
  initialSourcePath?: string | null;
  loadSecret: (secretPath: string) => Promise<SecretData>;
  executeMerge: (payload: MergeSecretPayload) => Promise<MergeSecretResult>;
  onMerged: (result: MergeSecretResult, mergedSecret: SecretData) => void;
}

function maskSecretValue(value: string, visible: boolean): string {
  if (!value) return '(empty)';
  if (visible) return value;
  return '•'.repeat(Math.min(16, Math.max(6, value.length)));
}

export default function MergeSecretDialog({
  open,
  onClose,
  secrets,
  initialDestinationPath,
  initialSourcePath = null,
  loadSecret,
  executeMerge,
  onMerged,
}: MergeSecretDialogProps) {
  const [destinationPath, setDestinationPath] = useState<string | null>(null);
  const [sourcePath, setSourcePath] = useState<string | null>(null);
  const [destData, setDestData] = useState<SecretData | null>(null);
  const [sourceData, setSourceData] = useState<SecretData | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [isMerging, setIsMerging] = useState(false);
  const [deleteSource, setDeleteSource] = useState(true);
  const [showPasswords, setShowPasswords] = useState(false);

  const [passwordChoice, setPasswordChoice] = useState<'destination' | 'source'>('destination');
  const [totpChoice, setTotpChoice] = useState<'destination' | 'source'>('destination');
  const [metadataChoices, setMetadataChoices] = useState<Record<string, 'destination' | 'source'>>({});
  const [notesMode, setNotesMode] = useState<NotesMergeMode>('combine');

  const requestSeqRef = useRef(0);
  const loadSecretRef = useRef(loadSecret);
  loadSecretRef.current = loadSecret;

  useEffect(() => {
    if (open) {
      requestSeqRef.current += 1;
      setDestinationPath(initialDestinationPath);
      setSourcePath(initialSourcePath ?? null);
      setDestData(null);
      setSourceData(null);
      setLoading(false);
      setLoadError(null);
      setSubmitError(null);
      setIsMerging(false);
      setDeleteSource(true);
      setShowPasswords(false);
      setPasswordChoice('destination');
      setTotpChoice('destination');
      setMetadataChoices({});
      setNotesMode('combine');
    }
  }, [open, initialDestinationPath, initialSourcePath]);

  useEffect(() => {
    if (!open) return;

    if (!destinationPath || !sourcePath || destinationPath === sourcePath) {
      setDestData(null);
      setSourceData(null);
      setLoadError(null);
      setLoading(false);
      return;
    }

    const seq = ++requestSeqRef.current;
    setLoading(true);
    setLoadError(null);
    setSubmitError(null);

    Promise.all([
      loadSecretRef.current(destinationPath),
      loadSecretRef.current(sourcePath),
    ])
      .then(([dest, src]) => {
        if (requestSeqRef.current !== seq) return;
        setDestData(dest);
        setSourceData(src);
        setLoading(false);
      })
      .catch((err: any) => {
        if (requestSeqRef.current !== seq) return;
        setDestData(null);
        setSourceData(null);
        setLoadError(err?.message || 'Failed to load selected secrets.');
        setLoading(false);
      });
  }, [open, destinationPath, sourcePath]);

  const binaryError = useMemo(() => {
    if (!destinationPath || !sourcePath || !destData || !sourceData) return null;
    const destBinary = isBinarySecretData(destinationPath, destData);
    const sourceBinary = isBinarySecretData(sourcePath, sourceData);
    if (destBinary && sourceBinary) {
      return 'Binary file secrets cannot be merged as text entries.';
    }
    if (destBinary) {
      return `"${destinationPath}" is a binary file secret and cannot be merged.`;
    }
    if (sourceBinary) {
      return `"${sourcePath}" is a binary file secret and cannot be merged.`;
    }
    return null;
  }, [destinationPath, sourcePath, destData, sourceData]);

  const analysis = useMemo(() => {
    if (!destData || !sourceData || binaryError) return null;
    return analyzeSecretMerge(destData, sourceData);
  }, [destData, sourceData, binaryError]);

  useEffect(() => {
    if (!analysis) return;
    setPasswordChoice(analysis.defaultPasswordChoice);
    setTotpChoice(analysis.defaultTotpChoice);
    const nextMetaChoices: Record<string, 'destination' | 'source'> = {};
    for (const conflict of analysis.metadataConflicts) {
      nextMetaChoices[conflict.key] = conflict.defaultChoice;
    }
    setMetadataChoices(nextMetaChoices);
    setNotesMode(analysis.defaultNotesMode);
  }, [analysis]);

  const preview = useMemo(() => {
    if (!destData || !sourceData || !analysis) return null;
    return buildMergedSecret(destData, sourceData, {
      passwordChoice,
      totpChoice,
      metadataChoices,
      notesMode,
    });
  }, [destData, sourceData, analysis, passwordChoice, totpChoice, metadataChoices, notesMode]);

  const destOptions = useMemo(() => {
    if (sourcePath) return rankMergeCandidates(sourcePath, secrets);
    return [...secrets].sort((a, b) => a.localeCompare(b));
  }, [secrets, sourcePath]);

  const sourceOptions = useMemo(() => {
    if (destinationPath) return rankMergeCandidates(destinationPath, secrets);
    return [...secrets].sort((a, b) => a.localeCompare(b));
  }, [secrets, destinationPath]);

  const handleSwap = () => {
    requestSeqRef.current += 1;
    setDestinationPath(sourcePath);
    setSourcePath(destinationPath);
    setDestData(sourceData);
    setSourceData(destData);
    setSubmitError(null);
  };

  const hasConflicts = Boolean(
    analysis &&
      (analysis.hasPasswordConflict ||
        analysis.hasTotpConflict ||
        analysis.metadataConflicts.length > 0 ||
        analysis.hasNotesConflict)
  );

  const canMerge = Boolean(
    destinationPath &&
      sourcePath &&
      destinationPath !== sourcePath &&
      destData &&
      sourceData &&
      preview &&
      !binaryError &&
      !loading &&
      !loadError &&
      !isMerging
  );

  const handleConfirmMerge = async () => {
    if (!canMerge || !destinationPath || !sourcePath || !preview) return;
    setIsMerging(true);
    setSubmitError(null);
    try {
      const result = await executeMerge({
        destinationPath,
        sourcePath,
        password: preview.password,
        metadata: preview.metadata,
        rawBody: preview.rawBody,
        ...(preview.totpUri ? { totpUri: preview.totpUri } : {}),
        deleteSource,
      });
      onMerged(result, preview);
      onClose();
    } catch (err: any) {
      setSubmitError(err?.message || 'Failed to merge secrets.');
    } finally {
      setIsMerging(false);
    }
  };

  const addedKeySet = useMemo(
    () => new Set((analysis?.addedMetadataKeys || []).map((k) => k.toLowerCase())),
    [analysis]
  );

  return (
    <Dialog open={open} onClose={isMerging ? undefined : onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, display: 'flex', alignItems: 'center', gap: 1 }}>
        <CallMergeIcon color="primary" />
        Merge Secrets
      </DialogTitle>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5, pt: 1 }}>
        <Typography variant="body2" color="text.secondary">
          Combine two secrets into a single entry. Standalone OTP tokens (<code>otpauth://</code> or <code>steam://</code>) are automatically attached as 2FA / TOTP.
        </Typography>

        {/* Destination / Source Pickers + Swap */}
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: { xs: 'wrap', sm: 'nowrap' } }}>
          <Autocomplete
            fullWidth
            size="small"
            options={destOptions}
            value={destinationPath}
            onChange={(_, val) => setDestinationPath(val)}
            getOptionDisabled={(opt) => opt === sourcePath}
            renderInput={(params) => (
              <TextField
                {...params}
                label="Keep (Destination)"
                placeholder="Select secret to keep..."
              />
            )}
          />

          <Tooltip title="Swap destination and source">
            <span>
              <IconButton
                aria-label="Swap destination and source"
                onClick={handleSwap}
                disabled={isMerging || (!destinationPath && !sourcePath)}
                sx={{
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '10px',
                  flexShrink: 0,
                }}
              >
                <SwapHorizIcon />
              </IconButton>
            </span>
          </Tooltip>

          <Autocomplete
            fullWidth
            size="small"
            options={sourceOptions}
            value={sourcePath}
            onChange={(_, val) => setSourcePath(val)}
            getOptionDisabled={(opt) => opt === destinationPath}
            renderInput={(params) => (
              <TextField
                {...params}
                label="Merge from (Source)"
                placeholder="Select secret to merge in..."
              />
            )}
          />
        </Box>

        {/* Loading / Errors */}
        {loading && (
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 1.5, py: 3 }}>
            <CircularProgress size={22} />
            <Typography variant="body2" color="text.secondary">
              Loading secrets to compare...
            </Typography>
          </Box>
        )}

        {loadError && <Alert severity="error">{loadError}</Alert>}
        {binaryError && <Alert severity="error">{binaryError}</Alert>}
        {submitError && <Alert severity="error">{submitError}</Alert>}

        {/* Swap Suggestion Banner */}
        {analysis?.suggestSwap && (
          <Alert
            severity="info"
            action={
              <Button color="inherit" size="small" onClick={handleSwap}>
                Swap
              </Button>
            }
          >
            It looks like <strong>{destinationPath}</strong> only holds an OTP token while <strong>{sourcePath}</strong> has the account password. Swap them to keep the account entry and attach the OTP token to it.
          </Alert>
        )}

        {/* Auto-resolved summary */}
        {analysis && analysis.autoResolvedSummary.length > 0 && (
          <Alert severity="success">
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
              {analysis.autoResolvedSummary.map((line, idx) => (
                <Typography key={idx} variant="body2">
                  {line}
                </Typography>
              ))}
            </Box>
          </Alert>
        )}

        {/* Conflict Resolution */}
        {hasConflicts && analysis && (
          <Paper
            variant="outlined"
            sx={{ p: 2, borderRadius: '12px', display: 'flex', flexDirection: 'column', gap: 2 }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                Resolve Conflicts
              </Typography>
              {analysis.hasPasswordConflict && (
                <Button
                  size="small"
                  startIcon={showPasswords ? <EyeOffIcon fontSize="small" /> : <EyeIcon fontSize="small" />}
                  onClick={() => setShowPasswords((v) => !v)}
                  sx={{ textTransform: 'none' }}
                >
                  {showPasswords ? 'Hide passwords' : 'Reveal passwords'}
                </Button>
              )}
            </Box>

            {analysis.hasPasswordConflict && (
              <Box>
                <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
                  Password
                </Typography>
                <RadioGroup
                  value={passwordChoice}
                  onChange={(e) => setPasswordChoice(e.target.value as 'destination' | 'source')}
                >
                  <FormControlLabel
                    value="destination"
                    control={<Radio size="small" />}
                    label={
                      <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)' }}>
                        Destination: {maskSecretValue(analysis.destPassword, showPasswords)}
                      </Typography>
                    }
                  />
                  <FormControlLabel
                    value="source"
                    control={<Radio size="small" />}
                    label={
                      <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)' }}>
                        Source: {maskSecretValue(analysis.sourcePassword, showPasswords)}
                      </Typography>
                    }
                  />
                </RadioGroup>
              </Box>
            )}

            {analysis.hasTotpConflict && analysis.destTotpUri && analysis.sourceTotpUri && (
              <Box>
                <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
                  2FA / TOTP Token
                </Typography>
                <RadioGroup
                  value={totpChoice}
                  onChange={(e) => setTotpChoice(e.target.value as 'destination' | 'source')}
                >
                  <FormControlLabel
                    value="destination"
                    control={<Radio size="small" />}
                    label={
                      <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                        Destination: {formatTotpUriLabel(analysis.destTotpUri)}
                      </Typography>
                    }
                  />
                  <FormControlLabel
                    value="source"
                    control={<Radio size="small" />}
                    label={
                      <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                        Source: {formatTotpUriLabel(analysis.sourceTotpUri)}
                      </Typography>
                    }
                  />
                </RadioGroup>
              </Box>
            )}

            {analysis.metadataConflicts.map((conflict) => (
              <Box key={conflict.key}>
                <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
                  Metadata field: {conflict.key}
                </Typography>
                <RadioGroup
                  value={metadataChoices[conflict.key] ?? conflict.defaultChoice}
                  onChange={(e) =>
                    setMetadataChoices((prev) => ({
                      ...prev,
                      [conflict.key]: e.target.value as 'destination' | 'source',
                    }))
                  }
                >
                  <FormControlLabel
                    value="destination"
                    control={<Radio size="small" />}
                    label={
                      <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                        Destination: {conflict.destValue}
                      </Typography>
                    }
                  />
                  <FormControlLabel
                    value="source"
                    control={<Radio size="small" />}
                    label={
                      <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                        Source: {conflict.sourceValue}
                      </Typography>
                    }
                  />
                </RadioGroup>
              </Box>
            ))}

            {analysis.hasNotesConflict && (
              <Box>
                <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
                  Notes
                </Typography>
                <RadioGroup
                  row
                  value={notesMode}
                  onChange={(e) => setNotesMode(e.target.value as NotesMergeMode)}
                >
                  <FormControlLabel value="combine" control={<Radio size="small" />} label="Combine both" />
                  <FormControlLabel value="destination" control={<Radio size="small" />} label="Keep destination only" />
                  <FormControlLabel value="source" control={<Radio size="small" />} label="Use source only" />
                </RadioGroup>
              </Box>
            )}
          </Paper>
        )}

        {/* Live Merged Result Preview */}
        {preview && destinationPath && (
          <Paper
            variant="outlined"
            sx={{ p: 2, borderRadius: '12px', display: 'flex', flexDirection: 'column', gap: 1.5, backgroundColor: 'rgba(103, 80, 164, 0.02)' }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, color: 'var(--color-primary)' }}>
                Merged Result Preview
              </Typography>
              <IconButton
                size="small"
                aria-label={showPasswords ? 'Hide preview password' : 'Show preview password'}
                onClick={() => setShowPasswords((v) => !v)}
              >
                {showPasswords ? <EyeOffIcon fontSize="small" /> : <EyeIcon fontSize="small" />}
              </IconButton>
            </Box>

            <Typography variant="caption" color="text.secondary">
              Target path: <strong>{destinationPath}</strong>
            </Typography>

            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Typography variant="caption" sx={{ minWidth: '90px', fontWeight: 600, color: 'var(--color-outline)' }}>
                Password
              </Typography>
              <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                {maskSecretValue(preview.password, showPasswords)}
              </Typography>
            </Box>

            {preview.totpUri && (
              <>
                <Divider />
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                  <Typography variant="caption" sx={{ minWidth: '90px', fontWeight: 600, color: 'var(--color-outline)' }}>
                    2FA / TOTP
                  </Typography>
                  <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all', flex: 1 }}>
                    {formatTotpUriLabel(preview.totpUri)}
                  </Typography>
                  {analysis?.addedTotpFromSource && (
                    <Chip label="+ Added" size="small" color="success" variant="outlined" sx={{ height: 20, fontSize: '11px' }} />
                  )}
                </Box>
              </>
            )}

            {Object.keys(preview.metadata).length > 0 && (
              <>
                <Divider />
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                  <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
                    Metadata
                  </Typography>
                  {Object.entries(preview.metadata).map(([key, value]) => (
                    <Box key={key} sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                      <Typography variant="caption" sx={{ fontWeight: 600, minWidth: '90px' }}>
                        {key}:
                      </Typography>
                      <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all', flex: 1 }}>
                        {value || '(empty)'}
                      </Typography>
                      {addedKeySet.has(key.toLowerCase()) && (
                        <Chip label="+ Added" size="small" color="success" variant="outlined" sx={{ height: 20, fontSize: '11px' }} />
                      )}
                    </Box>
                  ))}
                </Box>
              </>
            )}

            {preview.rawBody && (
              <>
                <Divider />
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                  <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
                    Notes
                  </Typography>
                  <Typography
                    variant="body2"
                    sx={{ whiteSpace: 'pre-wrap', fontFamily: 'var(--font-mono)', fontSize: '12px' }}
                  >
                    {preview.rawBody}
                  </Typography>
                </Box>
              </>
            )}
          </Paper>
        )}

        {/* Delete Source Checkbox */}
        {sourcePath && (
          <Box>
            <FormControlLabel
              control={
                <Checkbox
                  size="small"
                  checked={deleteSource}
                  onChange={(e) => setDeleteSource(e.target.checked)}
                  disabled={isMerging}
                />
              }
              label={
                <Typography variant="body2">
                  Delete <strong>{sourcePath}</strong> after merging
                </Typography>
              }
            />
            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', pl: 3.5 }}>
              The destination entry is always saved first. The source entry is only deleted if saving succeeds.
            </Typography>
          </Box>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2.5, pt: 1, gap: 1 }}>
        <Button onClick={onClose} disabled={isMerging} variant="outlined" sx={{ borderRadius: '100px', textTransform: 'none' }}>
          Cancel
        </Button>
        <Button
          variant="contained"
          color="primary"
          onClick={handleConfirmMerge}
          disabled={!canMerge}
          startIcon={isMerging ? <CircularProgress size={16} color="inherit" /> : <CallMergeIcon />}
          sx={{ borderRadius: '100px', textTransform: 'none', px: 2.5 }}
        >
          {isMerging ? 'Merging...' : 'Merge Secrets'}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
