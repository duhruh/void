import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  CircularProgress,
  IconButton,
  InputBase,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Paper,
  Typography,
} from '@mui/material';
import { useTheme } from '@mui/material/styles';
import FolderIcon from '@mui/icons-material/FolderOpenOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import SearchIcon from '@mui/icons-material/SearchOutlined';
import AddCircleIcon from '@mui/icons-material/AddCircleOutlineOutlined';
import FlashOnIcon from '@mui/icons-material/FlashOnOutlined';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import VisibilityIcon from '@mui/icons-material/VisibilityOutlined';
import CopyIcon from '@mui/icons-material/ContentCopyOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import ShareIcon from '@mui/icons-material/ShareOutlined';
import HistoryIcon from '@mui/icons-material/HistoryOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import HelpOutlineIcon from '@mui/icons-material/HelpOutlineOutlined';
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesomeOutlined';
import EditIcon from '@mui/icons-material/EditOutlined';
import PhonelinkLockIcon from '@mui/icons-material/PhonelinkLockOutlined';
import PersonIcon from '@mui/icons-material/PersonOutlineOutlined';
import MoreHorizIcon from '@mui/icons-material/MoreHorizOutlined';
import Fuse from 'fuse.js';
import { AppConfig } from '../../main/config';
import type { TotpEncoder } from '../../main/totp';
import type { LocalContextSnapshot } from '../../main/firewall/contextAwareness';
import type { SemanticIndexSearchResult } from '../../main/core/ai/semanticIndexManager';
import {
  boostPathsByLocalContext,
  parseIntentCommand,
  toDashboardAction,
  type ParsedIntentCommand,
} from '../../main/core/ai/intentCommandParser';
import {
  DEFAULT_PASSWORD_LENGTH,
  QuickAccessCommand,
  QuickCreateDraft,
  buildPwgenArgs,
  extractGeneratedPassword,
  parseQuickAccessCommand,
  parseTotpModeQuery,
} from '../utils/quickCreate';
import {
  KNOWN_TOTP_PATHS_STORAGE_KEY,
  TotpPathCacheSnapshot,
  TotpPathStatus,
  getTotpPathStatus,
  loadTotpPathCache,
  recordKnownTotpPath,
} from '../utils/totpPathCache';
import SeasonalOverlay from '../seasonal/SeasonalOverlay';
import { resolveAmbientState } from '../utils/ambientState';
import type { IngestedEntryDraft } from '../../main/core/ai/types';
import type { IngestParseSource } from '../../main/core/ai/ingestionService';
import IngestDraftCard, { isUnstructuredPasteInput } from './IngestDraftCard';
import VoidSingularity from './motion/VoidSingularity';

interface TotpPreviewState {
  path: string;
  code: string;
  formattedCode: string;
  nextCode?: string;
  nextFormattedCode?: string;
  remainingSeconds: number;
  period: number;
  usedNextCode: boolean;
  expired: boolean;
  encoder?: TotpEncoder;
}

const TOTP_PRIORITY: Record<TotpPathStatus, number> = {
  known: 0,
  unknown: 1,
  absent: 2,
};

const matchesShortcut = (e: React.KeyboardEvent, shortcutStr: string): boolean => {
  if (!shortcutStr) return false;

  const parts = shortcutStr.split('+');
  const targetKey = parts[parts.length - 1].toLowerCase();

  const hasCtrl = parts.some(
    (p) =>
      p.toLowerCase() === 'control' ||
      p.toLowerCase() === 'ctrl' ||
      p.toLowerCase() === 'commandorcontrol' ||
      p.toLowerCase() === 'cmdorctrl'
  );
  const hasAlt = parts.some((p) => p.toLowerCase() === 'alt');
  const hasShift = parts.some((p) => p.toLowerCase() === 'shift');
  const hasMeta = parts.some(
    (p) => p.toLowerCase() === 'command' || p.toLowerCase() === 'cmd' || p.toLowerCase() === 'meta'
  );

  const ctrlOk = hasCtrl === e.ctrlKey;
  const altOk = hasAlt === e.altKey;
  const shiftOk = hasShift === e.shiftKey;
  const metaOk = hasMeta === e.metaKey;

  let eventKey = e.key.toLowerCase();
  if (e.key === ' ') {
    eventKey = 'space';
  }

  const codeKey = e.code.startsWith('Key') ? e.code.slice(3).toLowerCase() : e.code.toLowerCase();
  const keyMatches = eventKey === targetKey || codeKey === targetKey;

  return ctrlOk && altOk && shiftOk && metaOk && keyMatches;
};

const formatShortcutForDisplay = (shortcutStr: string): string => {
  if (!shortcutStr) return '';
  return shortcutStr
    .replace(/CommandOrControl/g, 'Ctrl')
    .replace(/Control/g, 'Ctrl')
    .replace(/Command/g, '⌘')
    .replace(/Meta/g, '⌘')
    .replace(/Alt/g, '⌥')
    .replace(/Shift/g, '⇧');
};

interface QuickAccessProps {
  config: AppConfig;
}

const renderIntentIcon = (kind: ParsedIntentCommand['kind']) => {
  switch (kind) {
    case 'share':
      return <ShareIcon fontSize="small" />;
    case 'lease':
      return <KeyIcon fontSize="small" />;
    case 'audit':
      return <HistoryIcon fontSize="small" />;
    case 'redact-drop':
      return <ShieldIcon fontSize="small" />;
    case 'ask':
      return <HelpOutlineIcon fontSize="small" />;
    case 'scan':
    case 'cleanup':
    case 'workflows':
      return <ShieldIcon fontSize="small" />;
  }
};

interface QuickAccessPaletteCommand {
  command: string;
  title: string;
  description: string;
  syntax?: string;
  immediate: boolean;
  kind: 'share' | 'lease' | 'redact' | 'ask' | 'audit' | 'new' | 'totp';
}

export const QUICK_ACCESS_COMMANDS: QuickAccessPaletteCommand[] = [
  {
    command: '/share',
    title: 'Send one-time secret',
    description: 'Create an encrypted, self-destructing Void Drop link or QR',
    syntax: '/share <secret> 10m',
    immediate: false,
    kind: 'share',
  },
  {
    command: '/lease',
    title: 'Grant agent access',
    description: 'Give an AI agent temporary scoped access without revealing the secret',
    syntax: '/lease <handle> 5m',
    immediate: false,
    kind: 'lease',
  },
  {
    command: '/redact',
    title: 'Scrub secrets from text',
    description: 'Strip API keys and tokens before sharing',
    immediate: true,
    kind: 'redact',
  },
  {
    command: '/ask',
    title: 'Ask local AI about a note',
    description: 'Private RAM-only Q&A on notes and PDFs',
    syntax: '/ask <question>',
    immediate: false,
    kind: 'ask',
  },
  {
    command: '/audit',
    title: 'Inspect activity log',
    description: 'Filter verified vault access and touch events',
    immediate: true,
    kind: 'audit',
  },
  {
    command: '/new',
    title: 'Quick-create secret',
    description: 'Generate and save a new login',
    syntax: '/new domain user',
    immediate: false,
    kind: 'new',
  },
  {
    command: '/totp',
    title: '2FA codes only',
    description: 'Filter to secrets with authenticator codes',
    immediate: true,
    kind: 'totp',
  },
];

const renderPaletteCommandIcon = (kind: QuickAccessPaletteCommand['kind']) => {
  switch (kind) {
    case 'share':
      return <ShareIcon fontSize="small" />;
    case 'lease':
      return <KeyIcon fontSize="small" />;
    case 'redact':
      return <ShieldIcon fontSize="small" />;
    case 'ask':
      return <HelpOutlineIcon fontSize="small" />;
    case 'audit':
      return <HistoryIcon fontSize="small" />;
    case 'new':
      return <AddCircleIcon fontSize="small" />;
    case 'totp':
      return <PhonelinkLockIcon fontSize="small" />;
  }
};

export default function QuickAccess({ config }: QuickAccessProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [query, setQuery] = useState('');
  const [secrets, setSecrets] = useState<string[]>([]);
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);
  const [isCreatingInstant, setIsCreatingInstant] = useState(false);
  const [commandError, setCommandError] = useState('');
  const [totpCache, setTotpCache] = useState<TotpPathCacheSnapshot>(() => loadTotpPathCache());
  const [totpPreview, setTotpPreview] = useState<TotpPreviewState | null>(null);
  const [previewLoadingPath, setPreviewLoadingPath] = useState<string | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestParsing, setIngestParsing] = useState(false);
  const [ingestSaving, setIngestSaving] = useState(false);
  const [ingestDraft, setIngestDraft] = useState<IngestedEntryDraft | null>(null);
  const [ingestSource, setIngestSource] = useState<IngestParseSource>('heuristic');
  const [ingestSessionId, setIngestSessionId] = useState<string | null>(null);
  const [ingestError, setIngestError] = useState('');
  const ingestSessionIdRef = useRef<string | null>(null);
  const [localContext, setLocalContext] = useState<LocalContextSnapshot | null>(null);
  const [semanticResults, setSemanticResults] = useState<SemanticIndexSearchResult[]>([]);
  const [isSemanticLoading, setIsSemanticLoading] = useState(false);
  const [actionsMenuOpen, setActionsMenuOpen] = useState(false);
  const [actionsMenuIndex, setActionsMenuIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const previewRequestIdRef = useRef(0);
  const semanticRequestIdRef = useRef(0);
  const semanticTimerRef = useRef<number | null>(null);

  const resetIngestState = (cancelRemote = false) => {
    const activeSessionId = ingestSessionIdRef.current;
    ingestSessionIdRef.current = null;
    if (cancelRemote && activeSessionId && window.ai?.ingestCancel) {
      void window.ai.ingestCancel(activeSessionId);
    }
    setIngestOpen(false);
    setIngestParsing(false);
    setIngestSaving(false);
    setIngestDraft(null);
    setIngestSource('heuristic');
    setIngestSessionId(null);
    setIngestError('');
  };

  const activeCommand = useMemo(
    () => (query.trim() === '/' ? null : parseQuickAccessCommand(query)),
    [query]
  );
  const totpMode = useMemo(() => parseTotpModeQuery(query), [query]);
  const parsedIntent = useMemo(
    () => (activeCommand || totpMode.active ? null : parseIntentCommand(query)),
    [query, activeCommand, totpMode.active]
  );
  const directIntentCommand = parsedIntent?.mode === 'command' ? parsedIntent : null;
  const suggestedIntentAction = parsedIntent?.mode === 'suggestion' ? parsedIntent : null;
  const slashPaletteQuery = query.trim();
  const isSlashPaletteOpen =
    slashPaletteQuery.startsWith('/') &&
    !activeCommand &&
    !directIntentCommand &&
    !totpMode.active;
  const filteredPaletteCommands = useMemo(() => {
    if (!isSlashPaletteOpen) return [];
    const token = slashPaletteQuery.split(/\s+/)[0].toLowerCase();
    if (token === '/') return QUICK_ACCESS_COMMANDS;
    return QUICK_ACCESS_COMMANDS.filter(
      (cmd) =>
        cmd.command.toLowerCase().startsWith(token) ||
        cmd.title.toLowerCase().includes(token.slice(1))
    );
  }, [isSlashPaletteOpen, slashPaletteQuery]);
  const instantDuplicate =
    activeCommand?.kind === 'instant-create' && secrets.includes(activeCommand.path);

  const fuseIndex = useMemo(
    () =>
      new Fuse(secrets, {
        threshold: 0.4,
        distance: 100,
      }),
    [secrets]
  );

  const contextBoost = useMemo(
    () => boostPathsByLocalContext(secrets, localContext),
    [secrets, localContext]
  );
  const contextReasonMap = contextBoost.reasonsByPath;

  const filtered = useMemo(() => {
    if (activeCommand || directIntentCommand) {
      return [];
    }

    if (totpMode.active) {
      if (!totpMode.searchTerm) {
        const known = secrets.filter((s) => getTotpPathStatus(s, totpCache) === 'known');
        return (known.length > 0 ? known : secrets).slice(0, 50);
      }
      const results = fuseIndex.search(totpMode.searchTerm).map((r) => r.item);
      return results
        .map((item, idx) => ({ item, idx, rank: TOTP_PRIORITY[getTotpPathStatus(item, totpCache)] }))
        .sort((a, b) => (a.rank !== b.rank ? a.rank - b.rank : a.idx - b.idx))
        .map((entry) => entry.item);
    }

    if (!query) {
      return contextBoost.orderedPaths.slice(0, 50);
    }

    const start = performance.now();
    const rawResults = fuseIndex.search(query).map((r) => r.item);
    const results = localContext
      ? boostPathsByLocalContext(rawResults, localContext).orderedPaths
      : rawResults;
    const latency = performance.now() - start;
    if (latency > 50) {
      console.warn(`Fuzzy search latency exceeded 50ms: ${latency.toFixed(2)}ms`);
    }
    return results.slice(0, 50);
  }, [
    query,
    secrets,
    fuseIndex,
    contextBoost,
    localContext,
    activeCommand,
    directIntentCommand,
    totpMode,
    totpCache,
  ]);

  const visibleSemanticResults = useMemo(() => {
    if (semanticResults.length === 0) return [];
    const seen = new Set(filtered);
    return semanticResults.filter((item) => item.entryId && !seen.has(item.entryId));
  }, [filtered, semanticResults]);

  const totalResultCount = filtered.length + visibleSemanticResults.length;

  const getPathAtIndex = (index: number): string | undefined => {
    if (index < filtered.length) return filtered[index];
    return visibleSemanticResults[index - filtered.length]?.entryId;
  };

  const defaultVaultIdRef = useRef<string | null>(null);
  const defaultVaultKindRef = useRef<'gopass' | 'age-git' | 'void-native' | null>(null);

  const clearPreviewState = () => {
    previewRequestIdRef.current += 1;
    setTotpPreview(null);
    setPreviewLoadingPath(null);
  };

  const clearSemanticState = () => {
    semanticRequestIdRef.current += 1;
    if (semanticTimerRef.current !== null) {
      window.clearTimeout(semanticTimerRef.current);
      semanticTimerRef.current = null;
    }
    setSemanticResults([]);
    setIsSemanticLoading(false);
  };

  const fetchLocalContext = async () => {
    if (!window.firewall?.getContext) {
      return;
    }
    try {
      const snapshot = await window.firewall.getContext();
      setLocalContext(snapshot ?? null);
    } catch {
      // Context awareness is optional and must never block QuickAccess search.
    }
  };

  const resolveDefaultVault = async () => {
    if (!window.vault?.listVaults) {
      defaultVaultIdRef.current = null;
      defaultVaultKindRef.current = null;
      return null;
    }
    try {
      const list = await window.vault.listVaults();
      const target = list.find((v) => v.isDefault) || list[0] || null;
      defaultVaultIdRef.current = target?.id ?? null;
      defaultVaultKindRef.current = target?.kind ?? null;
      return target;
    } catch {
      defaultVaultIdRef.current = null;
      defaultVaultKindRef.current = null;
      return null;
    }
  };

  // Load secret paths on startup
  const fetchSecrets = async (options?: { allowLockedIndex?: boolean }) => {
    const defaultVault = await resolveDefaultVault();
    if (defaultVault && defaultVault.kind !== 'gopass' && window.vault?.listEntries) {
      if (defaultVault.indexLocked && !options?.allowLockedIndex) {
        setSecrets([]);
        return;
      }
      try {
        const entries = await window.vault.listEntries(defaultVault.id);
        const paths = entries.map((e) => e.path || e.id);
        setSecrets(paths);
        return;
      } catch (err) {
        console.error('Failed to load secrets from default vault in QuickAccess:', err);
        return;
      }
    }
    if (window.gopass) {
      try {
        const paths = await window.gopass.listSecrets();
        setSecrets(paths);
      } catch (err) {
        console.error('Failed to load secrets in QuickAccess:', err);
      }
    }
  };

  useEffect(() => {
    fetchSecrets({ allowLockedIndex: false });
    fetchLocalContext();

    const cleanups: Array<() => void> = [];

    const handleStorage = (e: StorageEvent) => {
      if (e.key === KNOWN_TOTP_PATHS_STORAGE_KEY || e.key === null) {
        setTotpCache(loadTotpPathCache());
      }
    };
    window.addEventListener('storage', handleStorage);
    cleanups.push(() => window.removeEventListener('storage', handleStorage));

    // Listen to focus / show events from main process
    if (window.windowControl) {
      const unsub = window.windowControl.onShowQuickAccess(() => {
        setQuery('');
        setCommandError('');
        setIsCreatingInstant(false);
        setSelectedIndex(0);
        setHoveredIndex(null);
        clearPreviewState();
        resetIngestState(true);
        clearSemanticState();
        setTotpCache(loadTotpPathCache());
        fetchSecrets({ allowLockedIndex: true });
        fetchLocalContext();
        setTimeout(() => {
          inputRef.current?.focus();
        }, 50);
      });
      if (unsub) cleanups.push(unsub);
    }

    if (window.windowControl?.onPurgeVolatileState) {
      const unsubPurge = window.windowControl.onPurgeVolatileState(() => {
        setQuery('');
        setSecrets([]);
        setCommandError('');
        setIsCreatingInstant(false);
        setSelectedIndex(0);
        setHoveredIndex(null);
        clearPreviewState();
        resetIngestState(true);
        clearSemanticState();
        setLocalContext(null);
        setActionsMenuOpen(false);
        setActionsMenuIndex(0);
      });
      if (unsubPurge) cleanups.push(unsubPurge);
    }

    if (window.gopass?.onSecretsChanged) {
      const unsubSecrets = window.gopass.onSecretsChanged(() => {
        fetchSecrets();
      });
      if (unsubSecrets) cleanups.push(unsubSecrets);
    }

    return () => {
      clearSemanticState();
      cleanups.forEach((fn) => fn());
    };
  }, []);

  // Clear transient error message when the user changes the search query
  useEffect(() => {
    setCommandError('');
  }, [query]);

  // Reset selection to the top match whenever the query or active mode changes
  useEffect(() => {
    setSelectedIndex(0);
    setActionsMenuOpen(false);
    setActionsMenuIndex(0);
  }, [query, activeCommand, directIntentCommand, totpMode.active, totpMode.searchTerm]);

  // Layer asynchronous encrypted semantic search (ai-index.age) beneath deterministic matches
  useEffect(() => {
    clearSemanticState();

    const trimmed = query.trim();
    if (
      activeCommand ||
      totpMode.active ||
      directIntentCommand ||
      trimmed.length < 3 ||
      config.ai?.enabled === false
    ) {
      return;
    }

    const searchFn = window.ai?.semanticSearch
      ? (q: string, topK: number, vaultId?: string) => window.ai!.semanticSearch!(q, topK, vaultId)
      : window.ai?.searchIndex
        ? (q: string, topK: number, vaultId?: string) =>
            window.ai!.searchIndex!(q, vaultId !== undefined ? { topK, vaultId } : { topK })
        : null;

    if (!searchFn) {
      return;
    }

    const requestId = semanticRequestIdRef.current;
    semanticTimerRef.current = window.setTimeout(async () => {
      if (semanticRequestIdRef.current !== requestId) return;
      setIsSemanticLoading(true);
      try {
        const activeVaultId = defaultVaultIdRef.current ?? undefined;
        const hits = await searchFn(trimmed, 8, activeVaultId);
        if (semanticRequestIdRef.current !== requestId) return;
        setSemanticResults(Array.isArray(hits) ? hits : []);
      } catch {
        if (semanticRequestIdRef.current !== requestId) return;
        setSemanticResults([]);
      } finally {
        if (semanticRequestIdRef.current === requestId) {
          setIsSemanticLoading(false);
        }
      }
    }, 120);

    return () => {
      if (semanticTimerRef.current !== null) {
        window.clearTimeout(semanticTimerRef.current);
        semanticTimerRef.current = null;
      }
    };
  }, [query, activeCommand, totpMode.active, directIntentCommand, config.ai?.enabled]);

  // Countdown tick for inline live TOTP preview
  useEffect(() => {
    if (!totpPreview || totpPreview.expired) return;

    const timer = window.setInterval(() => {
      setTotpPreview((prev) => {
        if (!prev || prev.expired) return prev;
        if (prev.remainingSeconds <= 1) {
          if (!prev.usedNextCode && prev.nextCode) {
            return {
              ...prev,
              code: prev.nextCode,
              formattedCode: prev.nextFormattedCode || prev.nextCode,
              nextCode: undefined,
              nextFormattedCode: undefined,
              remainingSeconds: prev.period,
              usedNextCode: true,
            };
          }
          return {
            ...prev,
            remainingSeconds: 0,
            expired: true,
          };
        }
        return {
          ...prev,
          remainingSeconds: prev.remainingSeconds - 1,
        };
      });
    }, 1000);

    return () => {
      window.clearInterval(timer);
    };
  }, [totpPreview?.path, totpPreview?.expired]);

  const executeIntentCommand = async (cmd: ParsedIntentCommand) => {
    if (!window.windowControl?.openDashboard) return;
    clearPreviewState();
    clearSemanticState();
    await window.windowControl.openDashboard(toDashboardAction(cmd));
    if (window.windowControl.hideQuickAccess) {
      await window.windowControl.hideQuickAccess();
    }
  };

  const openQuickCreateWithDraft = async (draft?: QuickCreateDraft) => {
    if (!window.windowControl) return;
    clearPreviewState();
    if (window.windowControl.openQuickCreate) {
      await window.windowControl.openQuickCreate(draft);
    }
    if (window.windowControl.hideQuickAccess) {
      await window.windowControl.hideQuickAccess();
    }
  };

  const executeCommand = async (cmd: QuickAccessCommand) => {
    if (cmd.kind === 'open-quick-create') {
      await openQuickCreateWithDraft({
        type: 'website',
        domain: cmd.domain,
        username: cmd.username,
      });
      return;
    }

    // Avoid silently overwriting an existing secret on instant create
    if (secrets.includes(cmd.path)) {
      await openQuickCreateWithDraft({
        type: 'website',
        domain: cmd.domain,
        username: cmd.username,
      });
      return;
    }

    const pwgenFn = window.vault?.pwgen ?? window.gopass?.pwgen;
    if (isCreatingInstant || !pwgenFn || !window.windowControl) return;
    setIsCreatingInstant(true);
    setCommandError('');
    try {
      const rawGenerated = await pwgenFn(
        buildPwgenArgs({
          length: DEFAULT_PASSWORD_LENGTH,
          useSymbols: false,
          usePassphrase: false,
        })
      );
      const generatedPwd = extractGeneratedPassword(rawGenerated, false);
      const activeVaultId = defaultVaultIdRef.current;
      const activeVaultKind = defaultVaultKindRef.current;
      if (
        activeVaultId &&
        activeVaultKind &&
        activeVaultKind !== 'gopass' &&
        window.vault?.putEntry
      ) {
        await window.vault.putEntry(activeVaultId, {
          id: cmd.path,
          path: cmd.path,
          type: 'login',
          tags: [],
          updatedAt: Date.now(),
          brokerable: false,
          secret: generatedPwd,
          metadata: { username: cmd.username, url: cmd.url },
          body: '',
        });
      } else if (window.gopass) {
        await window.gopass.quickCreateSecret(
          cmd.path,
          generatedPwd,
          { username: cmd.username, url: cmd.url },
          ''
        );
      } else {
        throw new Error('No vault write API available.');
      }
      if (window.clipboard) {
        await window.clipboard.writeText(generatedPwd, true);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(generatedPwd);
      }
      clearPreviewState();
      await window.windowControl.hideQuickAccess();
    } catch (err: any) {
      console.error('Instant create failed:', err);
      setCommandError(err?.message || 'Instant create failed');
    } finally {
      setIsCreatingInstant(false);
    }
  };

  const togglePreviewTotp = async (path: string, forceRefresh = false) => {
    if (!forceRefresh && totpPreview?.path === path && !totpPreview.expired) {
      clearPreviewState();
      return;
    }

    const requestId = previewRequestIdRef.current + 1;
    previewRequestIdRef.current = requestId;
    setCommandError('');
    setPreviewLoadingPath(path);

    try {
      const activeVaultId = defaultVaultIdRef.current;
      const activeVaultKind = defaultVaultKindRef.current;
      const targetVaultId =
        activeVaultId && activeVaultKind && activeVaultKind !== 'gopass' ? activeVaultId : undefined;

      if (window.totp?.previewCodeForSecret) {
        const res =
          targetVaultId !== undefined
            ? await window.totp.previewCodeForSecret(path, targetVaultId)
            : await window.totp.previewCodeForSecret(path);
        if (previewRequestIdRef.current !== requestId) return;

        if (!res.hasTotp || !res.code) {
          setTotpCache(recordKnownTotpPath(path, false));
          setTotpPreview(null);
          setCommandError(res.reason || 'No TOTP configured for this secret');
          return;
        }

        setTotpCache(recordKnownTotpPath(path, true));
        setTotpPreview({
          path,
          code: res.code,
          formattedCode: res.formattedCode || res.code,
          nextCode: res.nextCode,
          nextFormattedCode: res.nextFormattedCode,
          remainingSeconds: res.remainingSeconds ?? 30,
          period: res.period ?? 30,
          usedNextCode: false,
          expired: false,
          encoder: res.encoder,
        });
      } else if (window.gopass && window.totp?.generate) {
        const data = await window.gopass.showSecret(path);
        if (previewRequestIdRef.current !== requestId) return;

        const uri = data.totpUri;
        if (!uri) {
          setTotpCache(recordKnownTotpPath(path, false));
          setTotpPreview(null);
          setCommandError('No TOTP configured for this secret');
          return;
        }

        const generated = await window.totp.generate(uri);
        if (previewRequestIdRef.current !== requestId) return;

        setTotpCache(recordKnownTotpPath(path, true));
        setTotpPreview({
          path,
          code: generated.code,
          formattedCode: generated.formattedCode,
          nextCode: generated.nextCode,
          nextFormattedCode: generated.nextCode,
          remainingSeconds: generated.remainingSeconds,
          period: generated.period,
          usedNextCode: false,
          expired: false,
          encoder: generated.config?.encoder,
        });
      } else {
        setCommandError('TOTP preview is not available in this environment');
      }
    } catch (err: any) {
      if (previewRequestIdRef.current !== requestId) return;
      console.error('Failed to preview TOTP code:', err);
      setTotpPreview(null);
      setCommandError(err?.message || 'Failed to generate TOTP code');
    } finally {
      if (previewRequestIdRef.current === requestId) {
        setPreviewLoadingPath(null);
      }
    }
  };

  const copyPreviewCodeAndClose = async () => {
    if (!totpPreview || totpPreview.expired) return;
    const code = totpPreview.code;
    try {
      if (window.clipboard) {
        await window.clipboard.writeText(code, true);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(code);
      }
      clearPreviewState();
      await window.windowControl?.hideQuickAccess();
    } catch (err: any) {
      console.error('Failed to copy preview TOTP code:', err);
      setCommandError(err?.message || 'Failed to copy TOTP code');
    }
  };

  const copyToClipboardAndClose = async (
    path: string,
    type: 'password' | 'username' | 'totp' = 'password'
  ) => {
    if (!window.windowControl) return;
    if (!window.vault?.copyField && !window.totp?.copyCodeForSecret && !window.gopass) return;
    try {
      setCommandError('');
      if (window.vault?.copyField) {
        const activeVaultId = defaultVaultIdRef.current;
        const activeVaultKind = defaultVaultKindRef.current;
        const result =
          activeVaultId && activeVaultKind && activeVaultKind !== 'gopass'
            ? await window.vault.copyField(path, type, activeVaultId)
            : await window.vault.copyField(path, type);
        if (type === 'totp') {
          if (result && !result.copied) {
            setTotpCache(recordKnownTotpPath(path, false));
            setCommandError('No TOTP configured for this secret');
            return;
          }
          setTotpCache(recordKnownTotpPath(path, true));
        }
      } else if (type === 'totp' && window.totp?.copyCodeForSecret) {
        const activeVaultId = defaultVaultIdRef.current;
        const activeVaultKind = defaultVaultKindRef.current;
        const result =
          activeVaultId && activeVaultKind && activeVaultKind !== 'gopass'
            ? await window.totp.copyCodeForSecret(path, activeVaultId)
            : await window.totp.copyCodeForSecret(path);
        if (!result.copied) {
          setTotpCache(recordKnownTotpPath(path, false));
          setCommandError(result.reason || 'No TOTP configured for this secret');
          return;
        }
        setTotpCache(recordKnownTotpPath(path, true));
      } else if (window.gopass) {
        const data = await window.gopass.showSecret(path);
        let textToCopy = '';

        const getMetaCaseInsensitive = (obj: Record<string, string> | undefined, targetKey: string) => {
          if (!obj) return '';
          const foundKey = Object.keys(obj).find((k) => k.toLowerCase() === targetKey.toLowerCase());
          return foundKey ? obj[foundKey] : '';
        };

        if (type === 'password') {
          textToCopy = data.password;
        } else if (type === 'username') {
          textToCopy =
            getMetaCaseInsensitive(data.metadata, 'username') ||
            getMetaCaseInsensitive(data.metadata, 'login') ||
            getMetaCaseInsensitive(data.metadata, 'user') ||
            '';
        } else if (type === 'totp') {
          textToCopy =
            data.totpUri ||
            getMetaCaseInsensitive(data.metadata, 'totp') ||
            getMetaCaseInsensitive(data.metadata, 'otp') ||
            '';
          if (!textToCopy) {
            setTotpCache(recordKnownTotpPath(path, false));
            setCommandError('No TOTP configured for this secret');
            return;
          }
          setTotpCache(recordKnownTotpPath(path, true));
        }

        if (textToCopy) {
          if (window.clipboard) {
            await window.clipboard.writeText(textToCopy, type !== 'username');
          } else if (navigator.clipboard?.writeText) {
            await navigator.clipboard.writeText(textToCopy);
          }
        }
      }

      // Auto-close
      clearPreviewState();
      await window.windowControl.hideQuickAccess();
    } catch (err: any) {
      console.error(`Failed to retrieve secret to copy ${type}:`, err);
      if (type === 'totp') {
        setCommandError(err?.message || 'Failed to generate TOTP code');
      }
    }
  };

  const scPassword = config.application.shortcut_copy_password || 'Control+C';
  const scUsername = config.application.shortcut_copy_username || 'Alt+U';
  const scTotp = config.application.shortcut_copy_totp || 'Alt+O';
  const scPreviewTotp = config.application.shortcut_preview_totp || 'Alt+T';
  const scEdit = config.application.shortcut_edit_secret || 'Alt+E';

  const executePaletteCommand = async (cmd: QuickAccessPaletteCommand) => {
    if (cmd.immediate) {
      if (cmd.kind === 'totp') {
        setQuery('/totp ');
        setTimeout(() => inputRef.current?.focus(), 10);
        return;
      }
      if (cmd.kind === 'audit') {
        const parsed = parseIntentCommand('/audit');
        if (parsed) {
          await executeIntentCommand(parsed);
        }
        return;
      }
      if (cmd.kind === 'redact') {
        const parsed = parseIntentCommand('/redact');
        if (parsed) {
          await executeIntentCommand(parsed);
        }
        return;
      }
    }
    setQuery(`${cmd.command} `);
    setSelectedIndex(0);
    setTimeout(() => inputRef.current?.focus(), 10);
  };

  const buildQuickActions = (activePath: string) => [
    {
      id: 'copy-password',
      label: 'Copy Password',
      shortcut: 'Enter',
      icon: <CopyIcon fontSize="small" />,
      run: () => void copyToClipboardAndClose(activePath, 'password'),
    },
    {
      id: 'copy-username',
      label: 'Copy Username',
      shortcut: formatShortcutForDisplay(scUsername),
      icon: <PersonIcon fontSize="small" />,
      run: () => void copyToClipboardAndClose(activePath, 'username'),
    },
    {
      id: 'copy-totp',
      label: 'Copy 2FA Code',
      shortcut: formatShortcutForDisplay(scTotp),
      icon: <PhonelinkLockIcon fontSize="small" />,
      run: () => void copyToClipboardAndClose(activePath, 'totp'),
    },
    {
      id: 'preview-totp',
      label: 'Live 2FA Preview',
      shortcut: formatShortcutForDisplay(scPreviewTotp),
      icon: <VisibilityIcon fontSize="small" />,
      run: () => {
        setActionsMenuOpen(false);
        void togglePreviewTotp(activePath);
      },
    },
    {
      id: 'edit-secret',
      label: 'Edit & Agent Policy in Vault',
      shortcut: formatShortcutForDisplay(scEdit),
      icon: <EditIcon fontSize="small" />,
      run: () => {
        setActionsMenuOpen(false);
        clearPreviewState();
        if (window.windowControl) {
          if (typeof localStorage !== 'undefined' && typeof localStorage.setItem === 'function') {
            localStorage.setItem('focused-secret-path', activePath);
          }
          void window.windowControl.openDashboard({ action: 'edit', path: activePath });
          void window.windowControl.hideQuickAccess();
        }
      },
    },
    {
      id: 'share-drop',
      label: 'Share via Void Drop',
      shortcut: '/share',
      icon: <ShareIcon fontSize="small" />,
      run: () => {
        setActionsMenuOpen(false);
        setQuery(`/share ${activePath} 10m`);
        setTimeout(() => inputRef.current?.focus(), 10);
      },
    },
    {
      id: 'lease-agent',
      label: 'Grant Agent Lease',
      shortcut: '/lease',
      icon: <KeyIcon fontSize="small" />,
      run: () => {
        setActionsMenuOpen(false);
        setQuery(`/lease ${activePath} 5m`);
        setTimeout(() => inputRef.current?.focus(), 10);
      },
    },
  ];

  // Keyboard Navigation
  const handleKeyDown = async (e: React.KeyboardEvent) => {
    // Local Ctrl+N / Ctrl+Shift+N (Cmd on macOS): open Quick Create even when search has 0 results
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') {
      e.preventDefault();
      if (activeCommand) {
        await openQuickCreateWithDraft({
          type: 'website',
          domain: activeCommand.domain,
          username: activeCommand.username,
        });
      } else {
        const trimmed = query.trim();
        await openQuickCreateWithDraft(
          trimmed && !trimmed.startsWith('/') ? { type: 'website', domain: trimmed } : { type: 'website' }
        );
      }
      return;
    }

    if (e.key === 'Tab') {
      const activePath = getPathAtIndex(selectedIndex);
      if (activePath && !ingestOpen && !activeCommand && !directIntentCommand && !isSlashPaletteOpen) {
        e.preventDefault();
        setActionsMenuOpen((prev) => !prev);
        setActionsMenuIndex(0);
        return;
      }
    }

    if (actionsMenuOpen) {
      const activePath = getPathAtIndex(selectedIndex);
      const actions = activePath ? buildQuickActions(activePath) : [];
      if (e.key === 'Escape') {
        e.preventDefault();
        setActionsMenuOpen(false);
        return;
      }
      if (e.key === 'ArrowDown' && actions.length > 0) {
        e.preventDefault();
        setActionsMenuIndex((prev) => (prev < actions.length - 1 ? prev + 1 : 0));
        return;
      }
      if (e.key === 'ArrowUp' && actions.length > 0) {
        e.preventDefault();
        setActionsMenuIndex((prev) => (prev > 0 ? prev - 1 : actions.length - 1));
        return;
      }
      if (e.key === 'Enter' && actions[actionsMenuIndex]) {
        e.preventDefault();
        actions[actionsMenuIndex].run();
        return;
      }
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (isSlashPaletteOpen && filteredPaletteCommands.length > 0) {
        setSelectedIndex((prev) => (prev < filteredPaletteCommands.length - 1 ? prev + 1 : prev));
      } else {
        setSelectedIndex((prev) => (prev < totalResultCount - 1 ? prev + 1 : prev));
      }
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev > 0 ? prev - 1 : prev));
    } else if (e.key === 'Escape') {
      e.preventDefault();
      if (actionsMenuOpen) {
        setActionsMenuOpen(false);
        return;
      }
      if (ingestOpen) {
        void handleIngestCancel();
        return;
      }
      clearPreviewState();
      clearSemanticState();
      if (window.windowControl) {
        await window.windowControl.hideQuickAccess();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();

      if (activeCommand) {
        await executeCommand(activeCommand);
        return;
      }

      if (directIntentCommand) {
        await executeIntentCommand(directIntentCommand);
        return;
      }

      if (isSlashPaletteOpen && filteredPaletteCommands[selectedIndex]) {
        await executePaletteCommand(filteredPaletteCommands[selectedIndex]);
        return;
      }

      const activePath = getPathAtIndex(selectedIndex);
      if (activePath) {
        await copyToClipboardAndClose(
          activePath,
          totpMode.active ? 'totp' : 'password'
        );
      }
    } else {
      const activePath = getPathAtIndex(selectedIndex);
      if (!activePath) return;

      if (matchesShortcut(e, scPassword)) {
        e.preventDefault();
        await copyToClipboardAndClose(activePath, 'password');
      } else if (matchesShortcut(e, scUsername)) {
        e.preventDefault();
        await copyToClipboardAndClose(activePath, 'username');
      } else if (matchesShortcut(e, scTotp)) {
        e.preventDefault();
        await copyToClipboardAndClose(activePath, 'totp');
      } else if (matchesShortcut(e, scPreviewTotp)) {
        e.preventDefault();
        await togglePreviewTotp(activePath);
      } else if (matchesShortcut(e, scEdit)) {
        e.preventDefault();
        clearPreviewState();
        if (window.windowControl) {
          if (typeof localStorage !== 'undefined' && typeof localStorage.setItem === 'function') {
            localStorage.setItem('focused-secret-path', activePath);
          }
          await window.windowControl.openDashboard({ action: 'edit', path: activePath });
          await window.windowControl.hideQuickAccess();
        }
      }
    }
  };

  // Scroll active item into view
  useEffect(() => {
    if (listRef.current) {
      const activeElement = listRef.current.querySelector(
        `[data-result-index="${selectedIndex}"]`
      ) as HTMLElement | null;
      if (activeElement) {
        activeElement.scrollIntoView({ block: 'nearest' });
      }
    }
  }, [selectedIndex]);

  const handleSearchPaste = async (e: React.ClipboardEvent<HTMLElement>) => {
    const pasted = e.clipboardData?.getData('text/plain') ?? '';
    if (!pasted || !isUnstructuredPasteInput(pasted) || !window.ai?.ingestParse) {
      return;
    }
    e.preventDefault();
    clearPreviewState();
    clearSemanticState();
    resetIngestState(true);
    setCommandError('');
    setIngestOpen(true);
    setIngestParsing(true);
    try {
      const targetVaultId = defaultVaultIdRef.current ?? undefined;
      const result = await window.ai.ingestParse(pasted, secrets, targetVaultId);
      ingestSessionIdRef.current = result.sessionId;
      setIngestSessionId(result.sessionId);
      setIngestDraft(result.draft);
      setIngestSource(result.source);
    } catch (err: any) {
      console.error('Unstructured paste ingestion failed:', err);
      setIngestError(err?.message || 'Failed to parse pasted content');
    } finally {
      setIngestParsing(false);
    }
  };

  const handleIngestApprove = async (editedDraft: IngestedEntryDraft) => {
    if (!ingestSessionId || !window.ai?.ingestApprove) return;
    setIngestSaving(true);
    setIngestError('');
    try {
      const targetVaultId = defaultVaultIdRef.current ?? undefined;
      await window.ai.ingestApprove(ingestSessionId, editedDraft, targetVaultId);
      ingestSessionIdRef.current = null;
      resetIngestState(false);
      setQuery('');
      await fetchSecrets();
      setTimeout(() => {
        inputRef.current?.focus();
      }, 30);
    } catch (err: any) {
      console.error('Failed to approve ingested entry:', err);
      setIngestError(err?.message || 'Failed to save ingested entry');
      setIngestSaving(false);
    }
  };

  const handleIngestCancel = async () => {
    resetIngestState(true);
    setTimeout(() => {
      inputRef.current?.focus();
    }, 30);
  };

  const ambientState = resolveAmbientState({
    aiActive: isCreatingInstant || isSemanticLoading || ingestParsing,
  });

  const previewRemaining = totpPreview?.remainingSeconds ?? 0;
  const previewPeriod = totpPreview?.period ?? 30;
  const previewProgress = previewPeriod > 0 ? (previewRemaining / previewPeriod) * 100 : 0;
  const previewExpiring = previewRemaining > 0 && previewRemaining <= 5;
  const previewName = totpPreview ? totpPreview.path.split('/').pop() || totpPreview.path : '';

  return (
    <Box
      className="animate-fade-in"
      sx={{
        width: '100vw',
        height: '100vh',
        padding: '12px',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        alignItems: 'center',
        background: 'transparent',
      }}
    >
      <Paper
        data-ambient-state={ambientState}
        className="glass-panel ambient-surface specular-edge"
        elevation={3}
        sx={{
          width: '100%',
          height: '100%',
          borderRadius: '24px',
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
          boxShadow: 'var(--elevation-3)',
          position: 'relative',
        }}
      >
        <SeasonalOverlay surface="quick-access" config={config} isDarkMode={isDarkMode} />
        {/* Search Input Area */}
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            padding: '16px 20px',
            borderBottom: '1px solid var(--color-surface-variant)',
            gap: 1.5,
          }}
        >
          <SearchIcon sx={{ color: 'var(--color-outline)' }} />
          <InputBase
            inputRef={inputRef}
            fullWidth
            autoFocus
            placeholder="Search secrets, paths, or commands..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            onPaste={handleSearchPaste}
            sx={{
              fontSize: '16px',
              fontFamily: 'var(--font-body)',
              color: 'var(--color-on-surface)',
            }}
          />
          {isSemanticLoading && (
            <Box
              data-testid="semantic-search-indicator"
              sx={{ display: 'flex', alignItems: 'center', flexShrink: 0 }}
            >
              <VoidSingularity
                variant="aurora-tide"
                size={18}
                isDarkMode={isDarkMode}
                label="Searching semantic index"
              />
            </Box>
          )}
          {totpMode.active && (
            <Chip
              size="small"
              label="2FA Mode"
              color="primary"
              variant="outlined"
              sx={{ height: 22, fontSize: '11px', fontWeight: 600, flexShrink: 0 }}
            />
          )}
          {directIntentCommand && (
            <Chip
              size="small"
              label="Command"
              color="primary"
              variant="outlined"
              sx={{ height: 22, fontSize: '11px', fontWeight: 600, flexShrink: 0 }}
            />
          )}
        </Box>

        {/* Results list */}
        <Box sx={{ flex: 1, overflowY: 'auto', padding: '8px' }}>
          {ingestOpen ? (
            <IngestDraftCard
              draft={ingestDraft}
              source={ingestSource}
              isParsing={ingestParsing}
              isSaving={ingestSaving}
              isDarkMode={isDarkMode}
              error={ingestError}
              onApprove={handleIngestApprove}
              onCancel={handleIngestCancel}
            />
          ) : activeCommand ? (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <List disablePadding>
                <ListItem
                  disablePadding
                  onClick={() => executeCommand(activeCommand)}
                  sx={{
                    padding: '10px 16px',
                    borderRadius: '12px',
                    cursor: isCreatingInstant ? 'wait' : 'pointer',
                    backgroundColor: instantDuplicate
                      ? 'rgba(245, 158, 11, 0.14)'
                      : 'var(--color-primary-container)',
                    color: instantDuplicate
                      ? '#f59e0b'
                      : 'var(--color-on-primary-container)',
                    border: instantDuplicate
                      ? '1px solid rgba(245, 158, 11, 0.4)'
                      : '1px solid transparent',
                  }}
                >
                  <ListItemIcon
                    sx={{
                      minWidth: 40,
                      color: instantDuplicate ? '#f59e0b' : 'var(--color-primary)',
                    }}
                  >
                    {instantDuplicate ? (
                      <WarningAmberIcon />
                    ) : activeCommand.kind === 'instant-create' ? (
                      <FlashOnIcon />
                    ) : (
                      <AddCircleIcon />
                    )}
                  </ListItemIcon>
                  <ListItemText
                    primary={
                      isCreatingInstant
                        ? `Creating ${activeCommand.label}...`
                        : activeCommand.label
                    }
                    secondary={
                      instantDuplicate
                        ? 'Already exists — press Enter to open Quick Create instead of overwriting'
                        : activeCommand.description
                    }
                    primaryTypographyProps={{ fontWeight: 600, fontSize: '14px' }}
                    secondaryTypographyProps={{
                      fontSize: '11.5px',
                      color: instantDuplicate ? '#f59e0b' : 'var(--color-primary)',
                    }}
                  />
                </ListItem>
              </List>
              {commandError && (
                <Typography
                  variant="caption"
                  role="alert"
                  sx={{ px: 2, color: '#ff6b6b', fontWeight: 500 }}
                >
                  {commandError}
                </Typography>
              )}
            </Box>
          ) : directIntentCommand ? (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <List disablePadding>
                <ListItem
                  disablePadding
                  data-testid="intent-command-card"
                  onClick={() => void executeIntentCommand(directIntentCommand)}
                  sx={{
                    padding: '12px 16px',
                    borderRadius: '12px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 1.5,
                    backgroundColor: 'var(--color-primary-container)',
                    color: 'var(--color-on-primary-container)',
                    border: '1px solid rgba(181, 153, 255, 0.35)',
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', minWidth: 0, flex: 1 }}>
                    <ListItemIcon sx={{ minWidth: 40, color: 'var(--color-primary)' }}>
                      {renderIntentIcon(directIntentCommand.kind)}
                    </ListItemIcon>
                    <ListItemText
                      primary={directIntentCommand.label}
                      secondary={directIntentCommand.description}
                      primaryTypographyProps={{ fontWeight: 600, fontSize: '14px' }}
                      secondaryTypographyProps={{
                        fontSize: '11.5px',
                        color: 'var(--color-primary)',
                      }}
                    />
                  </Box>
                  <Chip
                    size="small"
                    label="Confirm UI ↵"
                    color="primary"
                    variant="outlined"
                    sx={{ height: 22, fontSize: '10.5px', fontWeight: 600, flexShrink: 0 }}
                  />
                </ListItem>
              </List>
            </Box>
          ) : isSlashPaletteOpen && filteredPaletteCommands.length > 0 ? (
            <List
              disablePadding
              data-testid="quick-access-command-palette"
              aria-label="Quick Access commands"
            >
              <Typography
                variant="caption"
                sx={{
                  px: 2,
                  py: 0.75,
                  display: 'block',
                  color: 'var(--color-outline)',
                  fontWeight: 600,
                  letterSpacing: '0.04em',
                  textTransform: 'uppercase',
                  fontSize: '10.5px',
                }}
              >
                Commands — Select to run or fill in
              </Typography>
              {filteredPaletteCommands.map((cmd, idx) => {
                const isSelected = idx === selectedIndex;
                return (
                  <ListItem
                    key={cmd.command}
                    data-testid={`palette-cmd-${cmd.kind}`}
                    onClick={() => void executePaletteCommand(cmd)}
                    onMouseEnter={() => setSelectedIndex(idx)}
                    sx={{
                      padding: '10px 16px',
                      borderRadius: '12px',
                      mb: '2px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1.5,
                      backgroundColor: isSelected
                        ? 'var(--color-primary-container)'
                        : 'transparent',
                      color: isSelected
                        ? 'var(--color-on-primary-container)'
                        : 'inherit',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', minWidth: 0, flex: 1 }}>
                      <ListItemIcon
                        sx={{
                          minWidth: 36,
                          color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                        }}
                      >
                        {renderPaletteCommandIcon(cmd.kind)}
                      </ListItemIcon>
                      <ListItemText
                        primary={
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                            <Typography
                              component="span"
                              sx={{
                                fontFamily: 'var(--font-mono)',
                                fontSize: '12.5px',
                                fontWeight: 700,
                                color: 'var(--color-primary)',
                              }}
                            >
                              {cmd.command}
                            </Typography>
                            <Typography component="span" sx={{ fontSize: '13.5px', fontWeight: 600 }}>
                              {cmd.title}
                            </Typography>
                          </Box>
                        }
                        secondary={cmd.description}
                        secondaryTypographyProps={{
                          fontSize: '11.5px',
                          color: 'var(--color-on-surface-variant)',
                        }}
                      />
                    </Box>
                    <Chip
                      size="small"
                      label={cmd.immediate ? 'Run ↵' : cmd.syntax || 'Fill ↵'}
                      variant="outlined"
                      sx={{
                        height: 21,
                        fontSize: '10.5px',
                        fontFamily: cmd.immediate ? 'inherit' : 'var(--font-mono)',
                        flexShrink: 0,
                      }}
                    />
                  </ListItem>
                );
              })}
            </List>
          ) : filtered.length === 0 && visibleSemanticResults.length === 0 ? (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <Box sx={{ padding: '32px', textAlign: 'center', display: 'flex', flexDirection: 'column', gap: 1 }}>
                <Typography variant="body2" sx={{ color: 'var(--color-outline)' }}>
                  No secrets found matching "{query}"
                </Typography>
                <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                  Press <strong>Ctrl+N</strong> to create one in Quick Create
                </Typography>
              </Box>
              {suggestedIntentAction && (
                <List disablePadding>
                  <ListItem
                    disablePadding
                    data-testid="intent-suggestion-row"
                    onClick={() => void executeIntentCommand(suggestedIntentAction)}
                    sx={{
                      padding: '8px 16px',
                      borderRadius: '12px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1,
                      border: '1px dashed rgba(181, 153, 255, 0.35)',
                      backgroundColor: 'rgba(103, 80, 164, 0.06)',
                      color: 'var(--color-on-surface)',
                      '&:hover': {
                        backgroundColor: 'rgba(103, 80, 164, 0.12)',
                      },
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', minWidth: 0, flex: 1 }}>
                      <ListItemIcon sx={{ minWidth: 40, color: 'var(--color-primary)' }}>
                        {renderIntentIcon(suggestedIntentAction.kind)}
                      </ListItemIcon>
                      <ListItemText
                        primary={suggestedIntentAction.label}
                        secondary={suggestedIntentAction.description}
                        primaryTypographyProps={{ fontWeight: 500, fontSize: '13.5px', noWrap: true }}
                        secondaryTypographyProps={{ fontSize: '11px', noWrap: true, color: 'var(--color-outline)' }}
                      />
                    </Box>
                    <Chip
                      size="small"
                      label="Action"
                      variant="outlined"
                      sx={{
                        height: 20,
                        fontSize: '10.5px',
                        fontWeight: 600,
                        flexShrink: 0,
                        color: 'var(--color-primary)',
                        borderColor: 'rgba(181, 153, 255, 0.45)',
                      }}
                    />
                  </ListItem>
                </List>
              )}
            </Box>
          ) : (
            <List ref={listRef} disablePadding>
              {filtered.map((item, index) => {
                const parts = item.split('/');
                const name = parts[parts.length - 1];
                const folder = parts.slice(0, -1).join(' / ');
                const isSelected = index === selectedIndex;
                const showRowActions = isSelected || hoveredIndex === index;
                const totpStatus = getTotpPathStatus(item, totpCache);
                const isPreviewActive = totpPreview?.path === item && !totpPreview.expired;
                const contextReasons = contextReasonMap[item];

                return (
                  <ListItem
                    key={item}
                    data-result-index={index}
                    disablePadding
                    onClick={() => copyToClipboardAndClose(item, totpMode.active ? 'totp' : 'password')}
                    onMouseEnter={() => setHoveredIndex(index)}
                    onMouseLeave={() => setHoveredIndex((c) => (c === index ? null : c))}
                    sx={{
                      padding: '8px 16px',
                      borderRadius: '12px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1,
                      backgroundColor: isSelected ? 'var(--color-primary-container)' : 'transparent',
                      color: isSelected ? 'var(--color-on-primary-container)' : 'var(--color-on-surface)',
                      transition: 'background-color 100ms var(--easing-standard)',
                      '&:hover': {
                        backgroundColor: isSelected
                          ? 'var(--color-primary-container)'
                          : 'rgba(103, 80, 164, 0.08)',
                      },
                      marginBottom: '4px',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', minWidth: 0, flex: 1 }}>
                      <ListItemIcon
                        sx={{
                          minWidth: 40,
                          color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                        }}
                      >
                        {parts.length > 1 ? <FolderIcon fontSize="small" /> : <KeyIcon fontSize="small" />}
                      </ListItemIcon>
                      <ListItemText
                        primary={name}
                        secondary={folder || 'root'}
                        sx={{ minWidth: 0 }}
                        primaryTypographyProps={{
                          fontWeight: isSelected ? 500 : 400,
                          fontSize: '14px',
                          noWrap: true,
                        }}
                        secondaryTypographyProps={{
                          fontSize: '11px',
                          noWrap: true,
                          color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                        }}
                      />
                    </Box>

                    {contextReasons && contextReasons.length > 0 && (
                      <Chip
                        size="small"
                        label="Context"
                        variant="outlined"
                        title={`Matched local context: ${contextReasons.join(', ')}`}
                        sx={{
                          height: 20,
                          fontSize: '10px',
                          fontWeight: 600,
                          flexShrink: 0,
                          color: 'var(--color-primary)',
                          borderColor: 'rgba(181, 153, 255, 0.45)',
                        }}
                      />
                    )}

                    {!showRowActions && totpStatus === 'known' && (
                      <Chip
                        size="small"
                        label="2FA"
                        variant="outlined"
                        sx={{
                          height: 20,
                          fontSize: '10.5px',
                          fontWeight: 600,
                          flexShrink: 0,
                          color: 'var(--color-outline)',
                          borderColor: 'var(--color-outline)',
                        }}
                      />
                    )}

                    {showRowActions && (totpStatus !== 'absent' || totpMode.active) && (
                      <Box
                        onClick={(e) => e.stopPropagation()}
                        sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexShrink: 0 }}
                      >
                        <IconButton
                          size="small"
                          aria-label={`Preview TOTP for ${name}`}
                          title={`Preview live TOTP (${formatShortcutForDisplay(scPreviewTotp)})`}
                          onClick={() => void togglePreviewTotp(item)}
                          sx={{
                            padding: '4px',
                            border: '1px solid',
                            borderColor: isPreviewActive
                              ? 'var(--color-primary)'
                              : 'rgba(103, 80, 164, 0.3)',
                            backgroundColor: isPreviewActive
                              ? 'rgba(103, 80, 164, 0.16)'
                              : 'transparent',
                            color: isPreviewActive
                              ? 'var(--color-primary)'
                              : isSelected
                                ? 'var(--color-on-primary-container)'
                                : 'var(--color-on-surface)',
                          }}
                        >
                          <VisibilityIcon sx={{ fontSize: 16 }} />
                        </IconButton>

                        <Button
                          size="small"
                          variant={totpStatus === 'known' || totpMode.active ? 'contained' : 'outlined'}
                          aria-label={`Copy TOTP for ${name}`}
                          title={`Copy TOTP code (${formatShortcutForDisplay(scTotp)})`}
                          onClick={() => void copyToClipboardAndClose(item, 'totp')}
                          startIcon={<CopyIcon sx={{ fontSize: 13 }} />}
                          sx={{
                            minWidth: 0,
                            px: 1,
                            py: 0.25,
                            fontSize: '11px',
                            fontWeight: 600,
                            lineHeight: 1.4,
                            textTransform: 'none',
                            borderRadius: '8px',
                            boxShadow: 'none',
                          }}
                        >
                          {totpMode.active && isSelected ? 'Enter ↵ 2FA' : '2FA'}
                        </Button>
                      </Box>
                    )}
                  </ListItem>
                );
              })}

              {visibleSemanticResults.length > 0 && (
                <>
                  <Box
                    sx={{
                      px: 2,
                      pt: filtered.length > 0 ? 1 : 0.25,
                      pb: 0.5,
                      display: 'flex',
                      alignItems: 'center',
                      gap: 0.75,
                    }}
                  >
                    <AutoAwesomeIcon sx={{ fontSize: 13, color: 'var(--color-primary)' }} />
                    <Typography
                      variant="caption"
                      sx={{
                        fontSize: '10.5px',
                        fontWeight: 600,
                        letterSpacing: '0.04em',
                        textTransform: 'uppercase',
                        color: 'var(--color-outline)',
                      }}
                    >
                      Semantic Matches
                    </Typography>
                  </Box>
                  {visibleSemanticResults.map((hit, sIdx) => {
                    const index = filtered.length + sIdx;
                    const item = hit.entryId;
                    const parts = item.split('/');
                    const name = parts[parts.length - 1];
                    const folder = parts.slice(0, -1).join(' / ');
                    const isSelected = index === selectedIndex;

                    return (
                      <ListItem
                        key={`semantic:${item}`}
                        data-result-index={index}
                        data-testid="semantic-result-row"
                        disablePadding
                        onClick={() => copyToClipboardAndClose(item, totpMode.active ? 'totp' : 'password')}
                        onMouseEnter={() => setHoveredIndex(index)}
                        onMouseLeave={() => setHoveredIndex((c) => (c === index ? null : c))}
                        sx={{
                          padding: '8px 16px',
                          borderRadius: '12px',
                          cursor: 'pointer',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 1,
                          backgroundColor: isSelected ? 'var(--color-primary-container)' : 'transparent',
                          color: isSelected ? 'var(--color-on-primary-container)' : 'var(--color-on-surface)',
                          transition: 'background-color 100ms var(--easing-standard)',
                          '&:hover': {
                            backgroundColor: isSelected
                              ? 'var(--color-primary-container)'
                              : 'rgba(103, 80, 164, 0.08)',
                          },
                          marginBottom: '4px',
                        }}
                      >
                        <Box sx={{ display: 'flex', alignItems: 'center', minWidth: 0, flex: 1 }}>
                          <ListItemIcon
                            sx={{
                              minWidth: 40,
                              color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                            }}
                          >
                            <AutoAwesomeIcon fontSize="small" />
                          </ListItemIcon>
                          <ListItemText
                            primary={name}
                            secondary={folder || 'root'}
                            sx={{ minWidth: 0 }}
                            primaryTypographyProps={{
                              fontWeight: isSelected ? 500 : 400,
                              fontSize: '14px',
                              noWrap: true,
                            }}
                            secondaryTypographyProps={{
                              fontSize: '11px',
                              noWrap: true,
                              color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                            }}
                          />
                        </Box>
                        <Chip
                          size="small"
                          label="Semantic"
                          variant="outlined"
                          sx={{
                            height: 20,
                            fontSize: '10px',
                            fontWeight: 600,
                            flexShrink: 0,
                            color: 'var(--color-outline)',
                            borderColor: 'var(--color-outline)',
                          }}
                        />
                      </ListItem>
                    );
                  })}
                </>
              )}

              {suggestedIntentAction && (
                <ListItem
                  data-testid="intent-suggestion-row"
                  disablePadding
                  onClick={() => void executeIntentCommand(suggestedIntentAction)}
                  sx={{
                    mt: 0.75,
                    padding: '8px 16px',
                    borderRadius: '12px',
                    cursor: 'pointer',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 1,
                    border: '1px dashed rgba(181, 153, 255, 0.35)',
                    backgroundColor: 'rgba(103, 80, 164, 0.06)',
                    color: 'var(--color-on-surface)',
                    '&:hover': {
                      backgroundColor: 'rgba(103, 80, 164, 0.12)',
                    },
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', minWidth: 0, flex: 1 }}>
                    <ListItemIcon sx={{ minWidth: 40, color: 'var(--color-primary)' }}>
                      {renderIntentIcon(suggestedIntentAction.kind)}
                    </ListItemIcon>
                    <ListItemText
                      primary={suggestedIntentAction.label}
                      secondary={suggestedIntentAction.description}
                      primaryTypographyProps={{ fontWeight: 500, fontSize: '13.5px', noWrap: true }}
                      secondaryTypographyProps={{ fontSize: '11px', noWrap: true, color: 'var(--color-outline)' }}
                    />
                  </Box>
                  <Chip
                    size="small"
                    label="Action"
                    variant="outlined"
                    sx={{
                      height: 20,
                      fontSize: '10.5px',
                      fontWeight: 600,
                      flexShrink: 0,
                      color: 'var(--color-primary)',
                      borderColor: 'rgba(181, 153, 255, 0.45)',
                    }}
                  />
                </ListItem>
              )}
            </List>
          )}
        </Box>

        {/* Inline Live TOTP Preview Banner */}
        {(previewLoadingPath && !totpPreview) && (
          <Box
            sx={{
              mx: 2,
              mb: 1,
              px: 2,
              py: 1,
              borderRadius: '12px',
              border: '1px solid rgba(103, 80, 164, 0.35)',
              backgroundColor: 'rgba(103, 80, 164, 0.08)',
              display: 'flex',
              alignItems: 'center',
              gap: 1.5,
            }}
          >
            <CircularProgress size={18} />
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              Loading TOTP...
            </Typography>
          </Box>
        )}

        {totpPreview && (
          <Box
            role="status"
            aria-label="Live TOTP preview"
            sx={{
              mx: 2,
              mb: 1,
              px: 2,
              py: 1,
              borderRadius: '12px',
              border: '1px solid',
              borderColor: totpPreview.expired
                ? 'rgba(245, 158, 11, 0.45)'
                : 'rgba(103, 80, 164, 0.4)',
              backgroundColor: totpPreview.expired
                ? 'rgba(245, 158, 11, 0.1)'
                : 'rgba(103, 80, 164, 0.1)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1.5,
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, minWidth: 0 }}>
              <Box sx={{ position: 'relative', display: 'inline-flex', flexShrink: 0 }}>
                <CircularProgress
                  variant="determinate"
                  value={previewProgress}
                  size={34}
                  thickness={4}
                  color={totpPreview.expired ? 'warning' : previewExpiring ? 'error' : 'primary'}
                />
                <Box
                  sx={{
                    top: 0,
                    left: 0,
                    bottom: 0,
                    right: 0,
                    position: 'absolute',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                  }}
                >
                  <Typography variant="caption" sx={{ fontSize: '10.5px', fontWeight: 600 }}>
                    {totpPreview.expired ? '0' : previewRemaining}
                  </Typography>
                </Box>
              </Box>

              <Box sx={{ minWidth: 0 }}>
                <Typography
                  variant="caption"
                  noWrap
                  sx={{ color: 'var(--color-outline)', display: 'block', lineHeight: 1.2 }}
                >
                  {previewName} · Live TOTP
                </Typography>
                <Typography
                  variant="subtitle1"
                  sx={{
                    fontFamily: 'var(--font-mono, monospace)',
                    fontWeight: 700,
                    letterSpacing: '0.08em',
                    lineHeight: 1.25,
                    color: totpPreview.expired ? '#f59e0b' : 'var(--color-on-surface)',
                  }}
                >
                  {totpPreview.expired ? 'Code expired' : totpPreview.formattedCode}
                </Typography>
              </Box>
            </Box>

            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexShrink: 0 }}>
              {totpPreview.expired ? (
                <Button
                  size="small"
                  variant="outlined"
                  startIcon={<RefreshIcon fontSize="small" />}
                  onClick={() => void togglePreviewTotp(totpPreview.path, true)}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  Refresh
                </Button>
              ) : (
                <Button
                  size="small"
                  variant="contained"
                  startIcon={<CopyIcon fontSize="small" />}
                  onClick={() => void copyPreviewCodeAndClose()}
                  sx={{ textTransform: 'none', borderRadius: '8px', boxShadow: 'none' }}
                >
                  Copy
                </Button>
              )}
              <IconButton
                size="small"
                aria-label="Close TOTP preview"
                onClick={clearPreviewState}
              >
                <CloseIcon fontSize="small" />
              </IconButton>
            </Box>
          </Box>
        )}

        {!activeCommand && commandError && (
          <Typography
            variant="caption"
            role="alert"
            sx={{ px: 2.5, pb: 1, color: '#ff6b6b', fontWeight: 500 }}
          >
            {commandError}
          </Typography>
        )}

        {/* Contextual Actions Popover (Tab) */}
        {actionsMenuOpen && (() => {
          const activePath = getPathAtIndex(selectedIndex);
          if (!activePath) return null;
          const actions = buildQuickActions(activePath);
          return (
            <Paper
              elevation={4}
              data-testid="quick-access-actions-menu"
              aria-label="Actions for selected secret"
              sx={{
                position: 'absolute',
                right: 16,
                bottom: 54,
                width: 280,
                borderRadius: '14px',
                border: '1px solid var(--specular-edge-strong)',
                backgroundColor: 'var(--color-surface)',
                boxShadow: 'var(--elevation-3)',
                p: 0.75,
                zIndex: 20,
              }}
            >
              <Typography
                variant="caption"
                noWrap
                sx={{
                  px: 1.25,
                  py: 0.5,
                  display: 'block',
                  color: 'var(--color-outline)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '10.5px',
                  borderBottom: '1px solid var(--specular-edge)',
                  mb: 0.5,
                }}
              >
                {activePath}
              </Typography>
              <List disablePadding>
                {actions.map((act, idx) => (
                  <ListItem
                    key={act.id}
                    data-testid={`quick-action-${act.id}`}
                    onClick={act.run}
                    onMouseEnter={() => setActionsMenuIndex(idx)}
                    sx={{
                      px: 1.25,
                      py: 0.6,
                      borderRadius: '8px',
                      cursor: 'pointer',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1,
                      backgroundColor:
                        idx === actionsMenuIndex ? 'var(--color-primary-container)' : 'transparent',
                      color:
                        idx === actionsMenuIndex
                          ? 'var(--color-on-primary-container)'
                          : 'var(--color-on-surface)',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 0 }}>
                      <Box sx={{ display: 'flex', color: 'var(--color-primary)' }}>{act.icon}</Box>
                      <Typography variant="body2" noWrap sx={{ fontSize: '12.5px', fontWeight: 500 }}>
                        {act.label}
                      </Typography>
                    </Box>
                    <Typography
                      variant="caption"
                      sx={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '10.5px',
                        color: 'var(--color-outline)',
                        flexShrink: 0,
                      }}
                    >
                      {act.shortcut}
                    </Typography>
                  </ListItem>
                ))}
              </List>
            </Paper>
          );
        })()}

        {/* Footer shortcuts — calm single line */}
        <Box
          data-testid="quick-access-footer"
          sx={{
            padding: '10px 20px',
            backgroundColor: 'var(--color-surface-variant)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 1.5,
            borderTop: '1px solid var(--color-surface-variant)',
            whiteSpace: 'nowrap',
            overflow: 'hidden',
          }}
        >
          <Box
            sx={{
              color: 'var(--color-on-surface-variant)',
              display: 'flex',
              alignItems: 'center',
              gap: 1.25,
              fontSize: '12px',
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
            }}
          >
            {totpMode.active ? (
              <>
                <span><strong>↵</strong> Copy 2FA</span>
                <span>•</span>
                <span><strong>{formatShortcutForDisplay(scPreviewTotp)}</strong> Preview</span>
                <span>•</span>
                <span><strong>Esc</strong> Close</span>
              </>
            ) : (
              <>
                <span><strong>↵</strong> Copy</span>
                <span>•</span>
                <Button
                  size="small"
                  variant="text"
                  data-testid="quick-access-tab-actions-btn"
                  disabled={!getPathAtIndex(selectedIndex) || isSlashPaletteOpen || ingestOpen}
                  startIcon={<MoreHorizIcon sx={{ fontSize: 15 }} />}
                  onClick={() => {
                    setActionsMenuOpen((prev) => !prev);
                    setActionsMenuIndex(0);
                  }}
                  sx={{
                    minWidth: 'auto',
                    px: 0.75,
                    py: 0,
                    height: 22,
                    fontSize: '12px',
                    textTransform: 'none',
                    color: 'var(--color-on-surface-variant)',
                    whiteSpace: 'nowrap',
                  }}
                >
                  <strong>Tab</strong>&nbsp;Actions
                </Button>
                <span>•</span>
                <Button
                  size="small"
                  variant="text"
                  data-testid="quick-access-commands-btn"
                  onClick={() => {
                    setQuery('/');
                    setActionsMenuOpen(false);
                    setTimeout(() => inputRef.current?.focus(), 10);
                  }}
                  sx={{
                    minWidth: 'auto',
                    px: 0.75,
                    py: 0,
                    height: 22,
                    fontSize: '12px',
                    textTransform: 'none',
                    color: 'var(--color-on-surface-variant)',
                    whiteSpace: 'nowrap',
                  }}
                >
                  <strong>/</strong>&nbsp;Commands
                </Button>
                <span>•</span>
                <span><strong>Esc</strong> Close</span>
              </>
            )}
          </Box>
          <Typography
            variant="caption"
            sx={{ color: 'var(--color-outline)', fontWeight: 500, flexShrink: 0 }}
          >
            Void (Q)
          </Typography>
        </Box>
      </Paper>
    </Box>
  );
}
