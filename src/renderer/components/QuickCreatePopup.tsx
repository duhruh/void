import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Button,
  Checkbox,
  Chip,
  FormControlLabel,
  IconButton,
  InputAdornment,
  Paper,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
  Tooltip,
  Typography,
} from '@mui/material';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import CopyIcon from '@mui/icons-material/ContentCopyOutlined';
import ReRollIcon from '@mui/icons-material/AutorenewOutlined';
import VisibilityIcon from '@mui/icons-material/VisibilityOutlined';
import VisibilityOffIcon from '@mui/icons-material/VisibilityOffOutlined';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import ErrorOutlineIcon from '@mui/icons-material/ErrorOutline';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import ContentPasteGoIcon from '@mui/icons-material/ContentPasteGoOutlined';
import { AppConfig } from '../../main/config';
import type { IngestedEntryDraft } from '../../main/core/ai/types';
import type { IngestParseSource } from '../../main/core/ai/ingestionService';
import IngestDraftCard from './IngestDraftCard';
import {
  DEFAULT_PASSWORD_LENGTH,
  DEFAULT_PIN_LENGTH,
  QuickCreateDraft,
  QuickCreateType,
  buildPwgenArgs,
  buildQuickCreateSecret,
  extractGeneratedPassword,
  generateNumericPin,
} from '../utils/quickCreate';

interface QuickCreatePopupProps {
  config: AppConfig;
}

const PIN_LENGTH_OPTIONS = [4, 6, 8];

export default function QuickCreatePopup({ config }: QuickCreatePopupProps) {
  const [type, setType] = useState<QuickCreateType>('website');
  const [domain, setDomain] = useState('');
  const [username, setUsername] = useState('');
  const [store, setStore] = useState<string>(config.gopass_core.default_store || 'root');
  const [mounts, setMounts] = useState<Array<{ alias: string; path: string; isRoot: boolean }>>([]);
  const [existingSecrets, setExistingSecrets] = useState<string[]>([]);

  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(true);
  const [useSymbols, setUseSymbols] = useState(false);
  const [usePassphrase, setUsePassphrase] = useState(false);
  const [length, setLength] = useState(DEFAULT_PASSWORD_LENGTH);
  const [pinLength, setPinLength] = useState(DEFAULT_PIN_LENGTH);

  const [isGenerating, setIsGenerating] = useState(false);
  const [isSaving, setIsSaving] = useState(false);
  const [copiedFeedback, setCopiedFeedback] = useState(false);
  const [error, setError] = useState('');
  const [ingestMode, setIngestMode] = useState(false);
  const [ingestRawText, setIngestRawText] = useState('');
  const [ingestParsing, setIngestParsing] = useState(false);
  const [ingestSaving, setIngestSaving] = useState(false);
  const [ingestDraft, setIngestDraft] = useState<IngestedEntryDraft | null>(null);
  const [ingestSource, setIngestSource] = useState<IngestParseSource>('heuristic');
  const [ingestSessionId, setIngestSessionId] = useState<string | null>(null);
  const [ingestError, setIngestError] = useState('');

  const domainInputRef = useRef<HTMLInputElement>(null);
  const usernameInputRef = useRef<HTMLInputElement>(null);
  const cardRef = useRef<HTMLFormElement>(null);
  const genRequestIdRef = useRef(0);
  const defaultVaultIdRef = useRef<string | null>(null);
  const defaultVaultKindRef = useRef<'gopass' | 'age-git' | 'void-native' | null>(null);

  // Auto-size the native window to hug the card tightly with zero dead space
  useEffect(() => {
    const el = cardRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;

    const notifyResize = () => {
      const rectHeight = el.getBoundingClientRect().height;
      if (rectHeight > 0 && window.windowControl?.resizeQuickCreate) {
        window.windowControl.resizeQuickCreate(Math.ceil(rectHeight) + 16);
      }
    };

    notifyResize();
    const observer = new ResizeObserver(notifyResize);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const loadMetadata = useCallback(async () => {
    let defaultVault: {
      id: string;
      kind: 'gopass' | 'age-git' | 'void-native';
      indexLocked?: boolean;
    } | null = null;
    if (window.vault?.listVaults) {
      try {
        const vaults = await window.vault.listVaults();
        const found = vaults.find((v) => v.isDefault) || vaults[0] || null;
        if (found) {
          defaultVault = {
            id: found.id,
            kind: found.kind,
            ...(found.indexLocked !== undefined ? { indexLocked: found.indexLocked } : {}),
          };
        }
      } catch {
        defaultVault = null;
      }
    }
    defaultVaultIdRef.current = defaultVault?.id ?? null;
    defaultVaultKindRef.current = defaultVault?.kind ?? null;

    if (defaultVault && defaultVault.kind !== 'gopass' && window.vault?.listEntries) {
      if (defaultVault.indexLocked) {
        setExistingSecrets([]);
        return;
      }
      try {
        const entries = await window.vault.listEntries(defaultVault.id);
        setExistingSecrets(entries.map((e) => e.path || e.id));
        return;
      } catch (err) {
        console.error('Failed to list entries in QuickCreate:', err);
        return;
      }
    }

    if (!window.gopass) return;
    try {
      const paths = await window.gopass.listSecrets();
      setExistingSecrets(paths);
    } catch (err) {
      console.error('Failed to list secrets in QuickCreate:', err);
    }
    if (window.gopass.listMounts) {
      try {
        const mountList = await window.gopass.listMounts();
        setMounts(mountList);
      } catch (err) {
        console.error('Failed to list mounts in QuickCreate:', err);
      }
    }
  }, []);

  const generateSecretValue = useCallback(
    async (opts: {
      targetType: QuickCreateType;
      targetLength: number;
      targetSymbols: boolean;
      targetPassphrase: boolean;
      targetPinLength: number;
    }) => {
      const reqId = ++genRequestIdRef.current;
      if (opts.targetType === 'pin') {
        setPassword(generateNumericPin(opts.targetPinLength));
        setIsGenerating(false);
        return;
      }

      const pwgenFn = window.vault?.pwgen ?? window.gopass?.pwgen;
      if (!pwgenFn) return;
      setIsGenerating(true);
      setError('');
      try {
        const argsStr = buildPwgenArgs({
          length: opts.targetLength,
          useSymbols: opts.targetSymbols,
          usePassphrase: opts.targetPassphrase,
        });
        const generated = await pwgenFn(argsStr);
        if (genRequestIdRef.current === reqId) {
          setPassword(extractGeneratedPassword(generated, opts.targetPassphrase));
        }
      } catch (err: any) {
        if (genRequestIdRef.current === reqId) {
          console.error('Failed to generate password in QuickCreate:', err);
          setError(err?.message || 'Failed to generate password');
        }
      } finally {
        if (genRequestIdRef.current === reqId) {
          setIsGenerating(false);
        }
      }
    },
    []
  );

  const applyDraft = useCallback(
    (draft?: QuickCreateDraft | null) => {
      const nextType: QuickCreateType = draft?.type || 'website';
      const nextDomain = draft?.domain || (nextType === 'generic' ? draft?.path || '' : '');
      const nextUsername = draft?.username || '';

      setType(nextType);
      setDomain(nextDomain);
      setUsername(nextUsername);
      setStore(config.gopass_core.default_store || 'root');
      setUseSymbols(false);
      setUsePassphrase(false);
      setLength(DEFAULT_PASSWORD_LENGTH);
      setPinLength(DEFAULT_PIN_LENGTH);
      setShowPassword(true);
      setError('');
      setCopiedFeedback(false);
      setIsSaving(false);
      setIngestMode(false);
      setIngestRawText('');
      setIngestParsing(false);
      setIngestSaving(false);
      setIngestDraft(null);
      setIngestSource('heuristic');
      setIngestSessionId(null);
      setIngestError('');

      if (draft?.password) {
        setPassword(draft.password);
      } else {
        generateSecretValue({
          targetType: nextType,
          targetLength: DEFAULT_PASSWORD_LENGTH,
          targetSymbols: false,
          targetPassphrase: false,
          targetPinLength: DEFAULT_PIN_LENGTH,
        });
      }

      loadMetadata();

      setTimeout(() => {
        if (nextDomain && !nextUsername) {
          usernameInputRef.current?.focus();
        } else {
          domainInputRef.current?.focus();
        }
      }, 40);
    },
    [config.gopass_core.default_store, generateSecretValue, loadMetadata]
  );

  // Initial load & listen for show events
  useEffect(() => {
    let active = true;
    const init = async () => {
      if (window.windowControl?.getQuickCreateDraft) {
        try {
          const initialDraft = await window.windowControl.getQuickCreateDraft();
          if (active) applyDraft(initialDraft);
          return;
        } catch {
          // Fall through to default draft
        }
      }
      if (active) applyDraft({});
    };
    init();

    const unsub = window.windowControl?.onShowQuickCreate?.((draft) => {
      applyDraft(draft);
    });
    return () => {
      active = false;
      if (unsub) unsub();
    };
  }, [applyDraft]);

  const builtSecret = useMemo(
    () =>
      buildQuickCreateSecret({
        type,
        store,
        domain,
        username,
        genericPath: type === 'generic' ? domain : undefined,
      }),
    [type, store, domain, username]
  );

  const isDuplicate = useMemo(
    () => Boolean(builtSecret.path && existingSecrets.includes(builtSecret.path)),
    [builtSecret.path, existingSecrets]
  );

  const handleReroll = useCallback(() => {
    generateSecretValue({
      targetType: type,
      targetLength: length,
      targetSymbols: useSymbols,
      targetPassphrase: usePassphrase,
      targetPinLength: pinLength,
    });
  }, [generateSecretValue, type, length, useSymbols, usePassphrase, pinLength]);

  const handleTypeChange = useCallback(
    (nextType: QuickCreateType) => {
      setType(nextType);
      setError('');
      generateSecretValue({
        targetType: nextType,
        targetLength: length,
        targetSymbols: useSymbols,
        targetPassphrase: usePassphrase,
        targetPinLength: pinLength,
      });
    },
    [generateSecretValue, length, useSymbols, usePassphrase, pinLength]
  );

  const handleToggleSymbols = (checked: boolean) => {
    setUseSymbols(checked);
    generateSecretValue({
      targetType: type,
      targetLength: length,
      targetSymbols: checked,
      targetPassphrase: usePassphrase,
      targetPinLength: pinLength,
    });
  };

  const handleTogglePassphrase = (checked: boolean) => {
    setUsePassphrase(checked);
    generateSecretValue({
      targetType: type,
      targetLength: length,
      targetSymbols: useSymbols,
      targetPassphrase: checked,
      targetPinLength: pinLength,
    });
  };

  const handleLengthChange = (rawVal: string) => {
    const parsed = parseInt(rawVal, 10);
    if (Number.isNaN(parsed)) {
      setLength(DEFAULT_PASSWORD_LENGTH);
      return;
    }
    const clamped = Math.max(8, Math.min(64, parsed));
    setLength(clamped);
    generateSecretValue({
      targetType: type,
      targetLength: clamped,
      targetSymbols: useSymbols,
      targetPassphrase: usePassphrase,
      targetPinLength: pinLength,
    });
  };

  const handlePinLengthSelect = (nextPinLen: number) => {
    setPinLength(nextPinLen);
    generateSecretValue({
      targetType: 'pin',
      targetLength: length,
      targetSymbols: useSymbols,
      targetPassphrase: usePassphrase,
      targetPinLength: nextPinLen,
    });
  };

  const copyPassword = async (value: string) => {
    if (window.clipboard) {
      await window.clipboard.writeText(value, true);
    } else if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
    }
  };

  const handleCopyOnly = async () => {
    if (!password) return;
    try {
      await copyPassword(password);
      setCopiedFeedback(true);
      setTimeout(() => setCopiedFeedback(false), 1200);
    } catch (err) {
      console.error('Failed to copy password:', err);
    }
  };

  const resetIngestState = useCallback((cancelRemote = false) => {
    if (cancelRemote && ingestSessionId && window.ai?.ingestCancel) {
      void window.ai.ingestCancel(ingestSessionId);
    }
    setIngestMode(false);
    setIngestRawText('');
    setIngestParsing(false);
    setIngestSaving(false);
    setIngestDraft(null);
    setIngestSource('heuristic');
    setIngestSessionId(null);
    setIngestError('');
  }, [ingestSessionId]);

  const handleParseUnstructured = useCallback(async (textOverride?: string) => {
    const payload = (textOverride ?? ingestRawText).trim();
    if (!payload) {
      setIngestError('Paste unstructured text before parsing.');
      return;
    }
    if (!window.ai?.ingestParse) {
      setIngestError('Local ingestion service is unavailable.');
      return;
    }
    setIngestParsing(true);
    setIngestError('');
    try {
      const targetVaultId = defaultVaultIdRef.current ?? undefined;
      const result = await window.ai.ingestParse(payload, existingSecrets, targetVaultId);
      setIngestSessionId(result.sessionId);
      setIngestDraft(result.draft);
      setIngestSource(result.source);
    } catch (err: any) {
      setIngestError(err?.message || 'Failed to parse unstructured text');
    } finally {
      setIngestParsing(false);
    }
  }, [existingSecrets, ingestRawText]);

  const handleApproveIngest = useCallback(async (editedDraft: IngestedEntryDraft) => {
    if (!ingestSessionId || !window.ai?.ingestApprove) return;
    setIngestSaving(true);
    setIngestError('');
    try {
      const targetVaultId = defaultVaultIdRef.current ?? undefined;
      await window.ai.ingestApprove(ingestSessionId, editedDraft, targetVaultId);
      setIngestSessionId(null);
      resetIngestState(false);
      if (window.windowControl?.hideQuickCreate) {
        await window.windowControl.hideQuickCreate();
      }
    } catch (err: any) {
      setIngestError(err?.message || 'Failed to save ingested entry');
      setIngestSaving(false);
    }
  }, [ingestSessionId, resetIngestState]);

  const handleCancel = useCallback(async () => {
    resetIngestState(true);
    if (window.windowControl?.hideQuickCreate) {
      await window.windowControl.hideQuickCreate();
    }
  }, [resetIngestState]);

  const handleOpenFullEditor = async () => {
    const draft: QuickCreateDraft = {
      type,
      domain,
      username,
      path: builtSecret.path,
      password,
      metadata: builtSecret.metadata,
    };
    if (window.windowControl?.openDashboard) {
      await window.windowControl.openDashboard({ action: 'create', draft });
    }
    if (window.windowControl?.hideQuickCreate) {
      await window.windowControl.hideQuickCreate();
    }
  };

  const canSubmit = Boolean(builtSecret.path && password && !isSaving && !isGenerating);

  const handleSubmit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (ingestMode) return;
    if (!canSubmit || (!window.gopass && !window.vault?.putEntry)) return;

    setIsSaving(true);
    setError('');
    try {
      const activeVaultId = defaultVaultIdRef.current;
      const activeVaultKind = defaultVaultKindRef.current;
      if (
        activeVaultId &&
        activeVaultKind &&
        activeVaultKind !== 'gopass' &&
        window.vault?.putEntry
      ) {
        await window.vault.putEntry(activeVaultId, {
          id: builtSecret.path,
          path: builtSecret.path,
          type: 'login',
          tags: [],
          updatedAt: Date.now(),
          brokerable: false,
          secret: password,
          metadata: builtSecret.metadata,
          body: '',
        });
      } else if (window.gopass) {
        await window.gopass.quickCreateSecret(builtSecret.path, password, builtSecret.metadata, '');
      }
      await copyPassword(password);
      if (window.windowControl?.hideQuickCreate) {
        await window.windowControl.hideQuickCreate();
      }
    } catch (err: any) {
      console.error('Failed to quick create secret:', err);
      setError(err?.message || 'Failed to create secret');
      setIsSaving(false);
    }
  };

  // Local keyboard shortcuts inside Quick Create
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        handleCancel();
        return;
      }
      if (ingestMode) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'r') {
        e.preventDefault();
        handleReroll();
      } else if (e.altKey && e.key === '1') {
        e.preventDefault();
        handleTypeChange('website');
      } else if (e.altKey && e.key === '2') {
        e.preventDefault();
        handleTypeChange('pin');
      } else if (e.altKey && e.key === '3') {
        e.preventDefault();
        handleTypeChange('generic');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleCancel, handleReroll, handleTypeChange, ingestMode]);

  const leftLabel = type === 'website' ? 'Domain / URL' : type === 'pin' ? 'Authority' : 'Secret Path';
  const leftPlaceholder =
    type === 'website' ? 'github.com' : type === 'pin' ? 'chase' : 'work/api/stripe';
  const rightLabel = type === 'website' ? 'Username' : type === 'pin' ? 'Name' : 'Username';
  const rightPlaceholder =
    type === 'website' ? 'you@example.com' : type === 'pin' ? 'debit (optional)' : 'optional';

  return (
    <Box
      sx={{
        width: '100vw',
        padding: '8px',
        display: 'flex',
        flexDirection: 'column',
        background: 'transparent',
        boxSizing: 'border-box',
      }}
    >
      <Paper
        ref={cardRef}
        component="form"
        onSubmit={handleSubmit}
        className="glass-panel animate-fade-in"
        elevation={3}
        sx={{
          width: '100%',
          height: 'auto',
          borderRadius: '22px',
          display: 'flex',
          flexDirection: 'column',
          padding: 0,
          boxShadow: 'var(--elevation-3)',
          border: '1px solid var(--glass-border)',
          boxSizing: 'border-box',
          overflow: 'hidden',
        }}
      >
        {/* Full-bleed Draggable Header */}
        <Box
          className="quick-create-drag-bar"
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 1.5,
            px: '24px',
            pt: '18px',
            pb: '14px',
            borderBottom: '1px solid var(--glass-border)',
            flexShrink: 0,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <Box
              sx={{
                width: 34,
                height: 34,
                borderRadius: '10px',
                backgroundColor: 'var(--color-primary-container)',
                color: 'var(--color-on-primary-container)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                flexShrink: 0,
              }}
            >
              <KeyIcon sx={{ fontSize: 18 }} />
            </Box>
            <Typography
              variant="caption"
              sx={{
                color: 'var(--color-outline)',
                fontWeight: 700,
                fontSize: '0.78rem',
                letterSpacing: '0.09em',
                textTransform: 'uppercase',
                fontFamily: 'var(--font-heading)',
              }}
            >
              Quick Create
            </Typography>
          </Box>

          <Box
            className="quick-create-no-drag"
            sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}
          >
            <ToggleButtonGroup
              size="small"
              exclusive
              value={type}
              onChange={(_, val) => {
                if (val) handleTypeChange(val);
              }}
              aria-label="Secret type"
              sx={{
                height: 32,
                '& .MuiToggleButton-root': {
                  px: 1.75,
                  py: 0,
                  fontSize: '0.8rem',
                  fontWeight: 600,
                  textTransform: 'none',
                  borderColor: 'var(--glass-border)',
                  color: 'var(--color-on-surface-variant)',
                },
                '& .MuiToggleButton-root.Mui-selected': {
                  backgroundColor: 'var(--color-primary-container)',
                  color: 'var(--color-on-primary-container)',
                },
              }}
            >
              <ToggleButton value="website">Website</ToggleButton>
              <ToggleButton value="pin">PIN</ToggleButton>
              <ToggleButton value="generic">Generic</ToggleButton>
            </ToggleButtonGroup>

            <IconButton
              size="small"
              aria-label="Close"
              onClick={handleCancel}
              sx={{ color: 'var(--color-on-surface-variant)', p: 0.75 }}
            >
              <CloseIcon sx={{ fontSize: 19 }} />
            </IconButton>
          </Box>
        </Box>

        {/* Form Body with exact symmetric vertical padding */}
        <Box
          sx={{
            px: '24px',
            py: '24px',
            display: 'flex',
            flexDirection: 'column',
            gap: '22px',
          }}
        >
          {ingestMode ? (
            ingestParsing || ingestDraft ? (
              <IngestDraftCard
                draft={ingestDraft}
                source={ingestSource}
                isParsing={ingestParsing}
                isSaving={ingestSaving}
                error={ingestError}
                onApprove={handleApproveIngest}
                onCancel={() => resetIngestState(true)}
              />
            ) : (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
                <TextField
                  multiline
                  minRows={4}
                  maxRows={9}
                  autoFocus
                  label="Paste unstructured text"
                  placeholder="Paste an onboarding email, .env dump, service-account JSON, recovery codes, router sticker, or otpauth:// URI..."
                  value={ingestRawText}
                  onChange={(e) => setIngestRawText(e.target.value)}
                  InputLabelProps={{ shrink: true }}
                  inputProps={{
                    style: { fontFamily: 'var(--font-mono)', fontSize: '0.8rem' },
                  }}
                />
                {ingestError && (
                  <Typography variant="caption" role="alert" sx={{ color: '#ff6b6b', fontWeight: 500 }}>
                    {ingestError}
                  </Typography>
                )}
                <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1 }}>
                  <Button
                    type="button"
                    size="small"
                    variant="outlined"
                    onClick={() => resetIngestState(true)}
                    sx={{ textTransform: 'none' }}
                  >
                    Back
                  </Button>
                  <Button
                    type="button"
                    size="small"
                    variant="contained"
                    onClick={() => void handleParseUnstructured()}
                    disabled={!ingestRawText.trim()}
                    sx={{ textTransform: 'none' }}
                  >
                    Parse Draft
                  </Button>
                </Box>
              </Box>
            )
          ) : (
          <>
          {/* Side-by-side Primary Inputs (no slash, no websites/ or pins/ prefix) */}
          <Box sx={{ display: 'flex', gap: 2 }}>
            <TextField
              inputRef={domainInputRef}
              size="small"
              label={leftLabel}
              placeholder={leftPlaceholder}
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              sx={{
                flex: type === 'generic' ? 1.3 : 1,
                '& .MuiInputBase-input': { py: '10px' },
              }}
              InputLabelProps={{ shrink: true }}
            />
            <TextField
              inputRef={usernameInputRef}
              size="small"
              label={rightLabel}
              placeholder={rightPlaceholder}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              sx={{
                flex: type === 'generic' ? 0.7 : 1,
                '& .MuiInputBase-input': { py: '10px' },
              }}
              InputLabelProps={{ shrink: true }}
            />
          </Box>

          {/* Store / Mount Selector (only shown when multiple mounts exist) */}
          {mounts.length > 1 && (
            <TextField
              select
              size="small"
              label="Store"
              value={store}
              onChange={(e) => setStore(e.target.value)}
              SelectProps={{ native: true }}
              sx={{
                '& .MuiInputBase-input': { fontSize: '0.84rem', py: '8px' },
                '& .MuiInputLabel-root': { fontSize: '0.82rem' },
              }}
            >
              {mounts.map((m) => (
                <option key={m.alias} value={m.alias}>
                  {m.alias === 'root' ? 'Root Store' : m.alias}
                </option>
              ))}
            </TextField>
          )}

          {/* Password / PIN Input */}
          <TextField
            fullWidth
            size="small"
            label={type === 'pin' ? 'PIN' : 'Password'}
            type={showPassword ? 'text' : 'password'}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            InputLabelProps={{ shrink: true }}
            InputProps={{
              endAdornment: (
                <InputAdornment position="end" sx={{ gap: 0.5 }}>
                  <Tooltip title={showPassword ? 'Hide' : 'Show'}>
                    <IconButton
                      size="small"
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      onClick={() => setShowPassword((v) => !v)}
                    >
                      {showPassword ? (
                        <VisibilityOffIcon sx={{ fontSize: 18 }} />
                      ) : (
                        <VisibilityIcon sx={{ fontSize: 18 }} />
                      )}
                    </IconButton>
                  </Tooltip>
                  <Tooltip title={copiedFeedback ? 'Copied!' : 'Copy'}>
                    <IconButton
                      size="small"
                      aria-label="Copy password"
                      onClick={handleCopyOnly}
                      sx={{ color: copiedFeedback ? 'var(--color-success)' : undefined }}
                    >
                      <CopyIcon sx={{ fontSize: 17 }} />
                    </IconButton>
                  </Tooltip>
                  <Tooltip title="Re-roll (Ctrl+R)">
                    <IconButton
                      size="small"
                      aria-label="Re-roll password"
                      onClick={handleReroll}
                      edge="end"
                    >
                      <ReRollIcon sx={{ fontSize: 18 }} />
                    </IconButton>
                  </Tooltip>
                </InputAdornment>
              ),
            }}
            sx={{
              '& .MuiInputBase-input': {
                fontFamily: 'var(--font-mono)',
                fontSize: password.length > 28 ? '0.84rem' : '0.94rem',
                letterSpacing: '0.03em',
                py: '10px',
              },
            }}
          />

          {/* Compact Options Row */}
          {type === 'pin' ? (
            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: 1.25,
                px: 1.75,
                py: 1,
                borderRadius: '12px',
                backgroundColor: 'rgba(103, 80, 164, 0.05)',
                border: '1px solid var(--glass-border)',
              }}
            >
              <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontWeight: 600, fontSize: '0.8rem' }}>
                Digits:
              </Typography>
              {PIN_LENGTH_OPTIONS.map((len) => (
                <Chip
                  key={len}
                  size="small"
                  label={`${len} digits`}
                  onClick={() => handlePinLengthSelect(len)}
                  color={pinLength === len ? 'primary' : 'default'}
                  variant={pinLength === len ? 'filled' : 'outlined'}
                  sx={{ height: 28, px: 0.75, fontSize: '0.78rem', fontWeight: 600 }}
                />
              ))}
            </Box>
          ) : (
            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 2,
                px: 1.75,
                py: 1,
                borderRadius: '12px',
                backgroundColor: 'rgba(103, 80, 164, 0.05)',
                border: '1px solid var(--glass-border)',
                flexWrap: 'nowrap',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <FormControlLabel
                  control={
                    <Checkbox
                      size="small"
                      checked={useSymbols}
                      disabled={usePassphrase}
                      onChange={(e) => handleToggleSymbols(e.target.checked)}
                      sx={{ p: 0.5 }}
                    />
                  }
                  label={
                    <Typography variant="caption" sx={{ fontSize: '0.82rem' }}>
                      Special characters
                    </Typography>
                  }
                  sx={{ mr: 0 }}
                />
                <FormControlLabel
                  control={
                    <Checkbox
                      size="small"
                      checked={usePassphrase}
                      onChange={(e) => handleTogglePassphrase(e.target.checked)}
                      sx={{ p: 0.5 }}
                    />
                  }
                  label={
                    <Typography variant="caption" sx={{ fontSize: '0.82rem' }}>
                      Passphrase
                    </Typography>
                  }
                  sx={{ mr: 0 }}
                />
              </Box>
              <TextField
                size="small"
                type="number"
                label="Length"
                value={length}
                disabled={usePassphrase}
                onChange={(e) => handleLengthChange(e.target.value)}
                inputProps={{ min: 8, max: 64 }}
                sx={{
                  width: 88,
                  '& .MuiInputBase-input': { py: '6px', px: '10px', fontSize: '0.84rem' },
                  '& .MuiInputLabel-root': { fontSize: '0.78rem' },
                }}
              />
            </Box>
          )}

          {/* Duplicate Warning Banner */}
          {isDuplicate && (
            <Box
              role="status"
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: 0.75,
                px: 1.5,
                py: 0.75,
                borderRadius: '10px',
                backgroundColor: 'rgba(245, 158, 11, 0.14)',
                border: '1px solid rgba(245, 158, 11, 0.35)',
                color: '#f59e0b',
              }}
            >
              <WarningAmberIcon sx={{ fontSize: 16, flexShrink: 0 }} />
              <Typography variant="caption" sx={{ fontSize: '0.76rem', fontWeight: 500 }}>
                A secret already exists at this location — saving will overwrite it
              </Typography>
            </Box>
          )}

          {/* Error Banner */}
          {error && (
            <Box
              role="alert"
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: 0.75,
                px: 1.5,
                py: 0.75,
                borderRadius: '10px',
                backgroundColor: 'rgba(186, 26, 26, 0.14)',
                border: '1px solid rgba(186, 26, 26, 0.35)',
                color: '#ff6b6b',
              }}
            >
              <ErrorOutlineIcon sx={{ fontSize: 16, flexShrink: 0 }} />
              <Typography variant="caption" sx={{ fontSize: '0.76rem', fontWeight: 500 }}>
                {error}
              </Typography>
            </Box>
          )}
          </>
          )}
        </Box>

        {/* Full-bleed Footer (hidden in ingest mode since IngestDraftCard renders its own actions) */}
        {!ingestMode && (
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            px: '24px',
            py: '14px',
            borderTop: '1px solid var(--glass-border)',
            flexShrink: 0,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
            <Button
              type="button"
              size="small"
              variant="text"
              endIcon={<OpenInNewIcon sx={{ fontSize: '15px !important' }} />}
              onClick={handleOpenFullEditor}
              sx={{
                px: 1.25,
                py: 0.75,
                fontSize: '0.82rem',
                color: 'var(--color-on-surface-variant)',
                textTransform: 'none',
              }}
            >
              Full Editor
            </Button>
            <Button
              type="button"
              size="small"
              variant="text"
              startIcon={<ContentPasteGoIcon sx={{ fontSize: '15px !important' }} />}
              onClick={() => {
                setIngestError('');
                setIngestMode(true);
              }}
              sx={{
                px: 1.25,
                py: 0.75,
                fontSize: '0.82rem',
                color: 'var(--color-primary)',
                textTransform: 'none',
                whiteSpace: 'nowrap',
              }}
            >
              Paste unstructured text
            </Button>
          </Box>

          <Box sx={{ display: 'flex', gap: 1.25 }}>
            <Button
              type="button"
              size="small"
              variant="outlined"
              onClick={handleCancel}
              sx={{
                height: 38,
                px: 2.5,
                fontSize: '0.85rem',
                borderColor: 'var(--color-outline)',
                color: 'var(--color-on-surface)',
              }}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              size="small"
              variant="contained"
              disabled={!canSubmit}
              sx={{
                height: 38,
                px: 2.5,
                fontSize: '0.85rem',
                backgroundColor: isDuplicate ? '#d97706' : 'var(--color-primary)',
                color: isDuplicate ? '#ffffff' : 'var(--color-on-primary)',
                whiteSpace: 'nowrap',
              }}
            >
              {isSaving ? 'Saving...' : isDuplicate ? 'Overwrite & Copy (⏎)' : 'Create & Copy (⏎)'}
            </Button>
          </Box>
        </Box>
        )}
      </Paper>
    </Box>
  );
}
