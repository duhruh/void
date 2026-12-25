import React, {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  IconButton,
  Tooltip,
  Typography,
} from '@mui/material';
import AttachFileIcon from '@mui/icons-material/AttachFileOutlined';
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesomeOutlined';
import CleaningServicesIcon from '@mui/icons-material/CleaningServicesOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import DeleteSweepIcon from '@mui/icons-material/DeleteSweepOutlined';
import DescriptionIcon from '@mui/icons-material/DescriptionOutlined';
import FolderSpecialIcon from '@mui/icons-material/FolderSpecialOutlined';
import HealthAndSafetyIcon from '@mui/icons-material/HealthAndSafetyOutlined';
import HistoryIcon from '@mui/icons-material/HistoryOutlined';
import KeyboardArrowDownIcon from '@mui/icons-material/KeyboardArrowDownOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import LockIcon from '@mui/icons-material/LockOutlined';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import PictureAsPdfIcon from '@mui/icons-material/PictureAsPdfOutlined';
import SendIcon from '@mui/icons-material/SendOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import SwapHorizIcon from '@mui/icons-material/SwapHorizOutlined';
import { VoidSingularity } from './motion';
import type { VoidMotionSpeed, VoidMotionTone, VoidSingularityVariant } from './motion/types';
import IngestDraftCard, { isUnstructuredPasteInput } from './IngestDraftCard';
import type { DocQaSelectableEntry } from './DocQaDrawer';
import type { IngestedEntryDraft } from '../../main/core/ai/types';
import type { IngestParseSource } from '../../main/core/ai/ingestionService';
import {
  parseIntentCommand,
  type ParsedIntentCommand,
} from '../../main/core/ai/intentCommandParser';
import type { FileTokenInfo } from '../../main/fileTokenStore';
import { renderSafeMarkdown, isSafeHttpsUrl } from '../utils/markdownSanitizer';

export const VAULT_ENTRY_DRAG_MIME = 'application/x-void-secret-path';
export const MAX_SINGULARITY_TEXT_FILE_BYTES = 128 * 1024;
export const SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY = 'void:singularity-footer-minimized';

const TEXT_FILE_EXTENSIONS = new Set([
  '.env',
  '.pem',
  '.key',
  '.json',
  '.txt',
  '.asc',
  '.cfg',
  '.conf',
  '.ini',
  '.yaml',
  '.yml',
  '.md',
]);

const ENV_FILE_RE = /(?:^|[/\\])\.env(?:\.[a-zA-Z0-9_-]+)?$/i;

export type DashboardTabId =
  | 'briefing'
  | 'vault'
  | 'drop'
  | 'integrations'
  | 'audit'
  | 'settings'
  | 'developer';

export interface StagedVaultEntryItem {
  kind: 'vault-entry';
  primaryPath: string;
  paths: string[];
  entryId: string;
  isPdf: boolean;
  isNote: boolean;
}

export interface StagedLocalFileItem {
  kind: 'local-file';
  file: File;
  name: string;
  size: number;
  mimeType: string;
  filePath?: string;
  fileToken?: FileTokenInfo;
  isTextLike: boolean;
  isEnvFile: boolean;
}

export type StagedDropItem = StagedVaultEntryItem | StagedLocalFileItem;

export interface DashboardSingularityFooterHandle {
  focus: (options?: { expand?: boolean; openFilePicker?: boolean }) => void;
}

export interface VoidDropStartRequest {
  vaultPath?: string;
  text?: string;
  name?: string;
  file?: File;
  fileToken?: FileTokenInfo;
  redactIntent?: boolean;
  quickPreset?: boolean;
}

export interface BinaryVaultImportRequest {
  file: File;
  filePath?: string;
  fileToken?: FileTokenInfo;
}

export interface DashboardSingularityFooterProps {
  activeTab: DashboardTabId;
  secrets: string[];
  secretIdByPath: Record<string, string>;
  selectedSecretPath: string | null;
  defaultVaultId?: string;
  activeVaultKind?: string;
  isDarkMode: boolean;
  docQaAvailableEntries: DocQaSelectableEntry[];
  onSelectSecret: (path: string) => void;
  onSecretSaved: (savedPath?: string) => void | Promise<void>;
  onStartVoidDrop: (req: VoidDropStartRequest) => void | Promise<void>;
  onImportBinaryToVault: (req: BinaryVaultImportRequest) => void | Promise<void>;
  onOpenDocQaDrawer: (options?: { entryId?: string; vaultId?: string }) => void;
  onOpenRepoOnboarding: (initialDirPath?: string) => void;
  onOpenAuditLog: () => void;
  onOpenVaultCleanup: () => void;
  onOpenSecurityWorkflows: () => void;
  onOpenBrokerLease: (handle?: string) => void;
}

type SheetMode = 'closed' | 'staged' | 'ingest' | 'doc-qa' | 'commands' | 'search' | 'saved';

interface SlashQuickCommand {
  command: string;
  title: string;
  description: string;
  fill: string;
  kind: ParsedIntentCommand['kind'];
}

const SLASH_QUICK_COMMANDS: SlashQuickCommand[] = [
  {
    command: '/drop',
    title: 'New Void Drop',
    description: 'Prefill an ephemeral E2EE link or QR (never auto-sends)',
    fill: '/drop ',
    kind: 'share',
  },
  {
    command: '/scan',
    title: 'Scan a Repo',
    description: 'Launch Repo Onboarding Wizard for plaintext .env files',
    fill: '/scan ',
    kind: 'scan',
  },
  {
    command: '/ask',
    title: 'Ask Document Q&A',
    description: 'Query a selected PDF or note strictly in volatile RAM',
    fill: '/ask ',
    kind: 'ask',
  },
  {
    command: '/lease',
    title: 'Manage Broker Lease',
    description: 'Open agent credential lease confirmation UI',
    fill: '/lease ',
    kind: 'lease',
  },
  {
    command: '/audit',
    title: 'Open Audit Log',
    description: 'Inspect tamper-evident local access activity',
    fill: '/audit today',
    kind: 'audit',
  },
  {
    command: '/cleanup',
    title: 'Vault Cleanup',
    description: 'Review taxonomy and duplicate cleanup proposals',
    fill: '/cleanup',
    kind: 'cleanup',
  },
  {
    command: '/workflows',
    title: 'Security Workflows',
    description: 'Rotation coach, PQ advisor, panic mode, and migrations',
    fill: '/workflows',
    kind: 'workflows',
  },
];

function isTextLikeFile(name: string, mimeType: string): boolean {
  const lower = name.toLowerCase();
  if (ENV_FILE_RE.test(lower)) return true;
  if (mimeType.startsWith('text/')) return true;
  for (const ext of TEXT_FILE_EXTENSIONS) {
    if (lower.endsWith(ext)) return true;
  }
  return false;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${Math.max(0, bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function hasSupportedDragPayload(dt: DataTransfer | null | undefined): boolean {
  if (!dt) return false;
  const types = Array.from(dt.types || []).map((t) => t.toLowerCase());
  return types.includes(VAULT_ENTRY_DRAG_MIME) || types.includes('files');
}

function looksLikeQuestion(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (trimmed.endsWith('?')) return true;
  return /^(?:what|when|where|who|why|how|which|does|do|is|are|can|could|summarize|explain|find)\b/i.test(
    trimmed
  );
}

function readInitialMinimized(): boolean {
  try {
    return localStorage.getItem(SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

const renderCommandIcon = (kind: ParsedIntentCommand['kind']) => {
  switch (kind) {
    case 'share':
      return <SwapHorizIcon fontSize="small" />;
    case 'scan':
      return <FolderSpecialIcon fontSize="small" />;
    case 'ask':
      return <AutoAwesomeIcon fontSize="small" />;
    case 'lease':
      return <KeyIcon fontSize="small" />;
    case 'audit':
      return <HistoryIcon fontSize="small" />;
    case 'cleanup':
      return <CleaningServicesIcon fontSize="small" />;
    case 'workflows':
      return <HealthAndSafetyIcon fontSize="small" />;
    case 'redact-drop':
      return <ShieldIcon fontSize="small" />;
  }
};

const DashboardSingularityFooter = forwardRef<
  DashboardSingularityFooterHandle,
  DashboardSingularityFooterProps
>(function DashboardSingularityFooter(
  {
    activeTab,
    secrets,
    secretIdByPath,
    selectedSecretPath,
    defaultVaultId,
    isDarkMode,
    docQaAvailableEntries,
    onSelectSecret,
    onSecretSaved,
    onStartVoidDrop,
    onImportBinaryToVault,
    onOpenDocQaDrawer,
    onOpenRepoOnboarding,
    onOpenAuditLog,
    onOpenVaultCleanup,
    onOpenSecurityWorkflows,
    onOpenBrokerLease,
  },
  ref
) {
  const [minimized, setMinimized] = useState<boolean>(readInitialMinimized);
  const [inputValue, setInputValue] = useState('');
  const [isFocused, setIsFocused] = useState(false);
  const [sheetMode, setSheetMode] = useState<SheetMode>('closed');
  const [stagedItem, setStagedItem] = useState<StagedDropItem | null>(null);
  const [inlineError, setInlineError] = useState('');
  const [savedNotice, setSavedNotice] = useState('');
  const [lockActive, setLockActive] = useState(false);

  // Drag / Event-Horizon state
  const [isWindowDragging, setIsWindowDragging] = useState(false);
  const [isDropHovered, setIsDropHovered] = useState(false);
  const [isConsuming, setIsConsuming] = useState(false);
  const windowDragDepthRef = useRef(0);
  const consumeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lockTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Inline Draft-then-Approve ingestion state
  const [ingestParsing, setIngestParsing] = useState(false);
  const [ingestSaving, setIngestSaving] = useState(false);
  const [ingestDraft, setIngestDraft] = useState<IngestedEntryDraft | null>(null);
  const [ingestSource, setIngestSource] = useState<IngestParseSource>('heuristic');
  const [ingestSessionId, setIngestSessionId] = useState<string | null>(null);
  const [ingestError, setIngestError] = useState('');
  const ingestSessionIdRef = useRef<string | null>(null);

  // Inline RAM-only Doc Q&A state
  const [qaPhase, setQaPhase] = useState<'idle' | 'pick' | 'loading' | 'streaming' | 'ready' | 'error'>('idle');
  const [qaEntry, setQaEntry] = useState<DocQaSelectableEntry | null>(null);
  const [qaQuestion, setQaQuestion] = useState('');
  const [qaAnswer, setQaAnswer] = useState('');
  const [qaError, setQaError] = useState('');
  const qaSessionIdRef = useRef<string | null>(null);
  const qaStreamIdRef = useRef<string | null>(null);
  const qaSeqRef = useRef(0);

  // Semantic search results cache for quick jump
  const [semanticPaths, setSemanticPaths] = useState<string[]>([]);

  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const persistMinimized = useCallback((next: boolean) => {
    setMinimized(next);
    try {
      localStorage.setItem(SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY, String(next));
    } catch {
      // Ignore storage errors
    }
  }, []);

  const triggerLockPulse = useCallback(() => {
    setLockActive(true);
    if (lockTimerRef.current) clearTimeout(lockTimerRef.current);
    lockTimerRef.current = setTimeout(() => setLockActive(false), 1200);
  }, []);

  const cancelActiveIngest = useCallback(() => {
    const activeId = ingestSessionIdRef.current;
    ingestSessionIdRef.current = null;
    if (activeId && window.ai?.ingestCancel) {
      void window.ai.ingestCancel(activeId).catch(() => undefined);
    }
    setIngestParsing(false);
    setIngestSaving(false);
    setIngestDraft(null);
    setIngestSessionId(null);
    setIngestError('');
  }, []);

  const closeActiveQa = useCallback(() => {
    qaSeqRef.current += 1;
    const streamId = qaStreamIdRef.current;
    qaStreamIdRef.current = null;
    if (streamId && window.ai?.docQaCancelStream) {
      void window.ai.docQaCancelStream(streamId).catch(() => undefined);
    }
    const sessionId = qaSessionIdRef.current;
    qaSessionIdRef.current = null;
    if (sessionId && window.ai?.docQaCloseSession) {
      void window.ai.docQaCloseSession(sessionId).catch(() => undefined);
    }
    setQaPhase('idle');
    setQaEntry(null);
    setQaQuestion('');
    setQaAnswer('');
    setQaError('');
  }, []);

  const resetAll = useCallback(() => {
    cancelActiveIngest();
    closeActiveQa();
    setInputValue('');
    setStagedItem(null);
    setInlineError('');
    setSavedNotice('');
    setSemanticPaths([]);
    setSheetMode('closed');
  }, [cancelActiveIngest, closeActiveQa]);

  // Cleanup active RAM sessions & timers on unmount
  useEffect(() => {
    return () => {
      if (consumeTimerRef.current) clearTimeout(consumeTimerRef.current);
      if (lockTimerRef.current) clearTimeout(lockTimerRef.current);
      const activeIngest = ingestSessionIdRef.current;
      ingestSessionIdRef.current = null;
      if (activeIngest && window.ai?.ingestCancel) {
        void window.ai.ingestCancel(activeIngest).catch(() => undefined);
      }
      const streamId = qaStreamIdRef.current;
      qaStreamIdRef.current = null;
      if (streamId && window.ai?.docQaCancelStream) {
        void window.ai.docQaCancelStream(streamId).catch(() => undefined);
      }
      const qaSession = qaSessionIdRef.current;
      qaSessionIdRef.current = null;
      if (qaSession && window.ai?.docQaCloseSession) {
        void window.ai.docQaCloseSession(qaSession).catch(() => undefined);
      }
    };
  }, []);

  // Purge volatile state immediately on screen lock / suspend
  useEffect(() => {
    if (!window.windowControl?.onPurgeVolatileState) return;
    const unsubscribe = window.windowControl.onPurgeVolatileState(() => {
      resetAll();
    });
    return () => {
      if (typeof unsubscribe === 'function') unsubscribe();
    };
  }, [resetAll]);

  // Subscribe to AI stream events for inline Doc Q&A
  useEffect(() => {
    if (!window.ai?.onStreamEvent) return;
    const unsubscribe = window.ai.onStreamEvent((event) => {
      const activeStreamId = qaStreamIdRef.current;
      if (!activeStreamId || event.streamId !== activeStreamId) return;

      if (event.type === 'chunk' && typeof event.chunk === 'string') {
        setQaAnswer((prev) => prev + event.chunk);
        return;
      }
      if (event.type === 'done') {
        qaStreamIdRef.current = null;
        setQaPhase('ready');
        return;
      }
      if (event.type === 'error') {
        qaStreamIdRef.current = null;
        if (event.code !== 'ABORTED') {
          setQaError(event.error || 'Local AI inference failed.');
          setQaPhase('error');
        } else {
          setQaPhase('ready');
        }
      }
    });
    return () => {
      if (typeof unsubscribe === 'function') unsubscribe();
    };
  }, []);

  // Window-level drag tracking to wake the minimized Black Hole orb
  useEffect(() => {
    const onDragEnter = (e: DragEvent) => {
      if (!hasSupportedDragPayload(e.dataTransfer)) return;
      windowDragDepthRef.current += 1;
      setIsWindowDragging(true);
    };
    const onDragLeave = () => {
      windowDragDepthRef.current = Math.max(0, windowDragDepthRef.current - 1);
      if (windowDragDepthRef.current === 0) {
        setIsWindowDragging(false);
        setIsDropHovered(false);
      }
    };
    const onDragOver = (e: DragEvent) => {
      if (hasSupportedDragPayload(e.dataTransfer)) {
        setIsWindowDragging(true);
      }
    };
    const resetDrag = () => {
      windowDragDepthRef.current = 0;
      setIsWindowDragging(false);
      setIsDropHovered(false);
    };

    window.addEventListener('dragenter', onDragEnter);
    window.addEventListener('dragleave', onDragLeave);
    window.addEventListener('dragover', onDragOver);
    window.addEventListener('drop', resetDrag);
    window.addEventListener('dragend', resetDrag);
    return () => {
      window.removeEventListener('dragenter', onDragEnter);
      window.removeEventListener('dragleave', onDragLeave);
      window.removeEventListener('dragover', onDragOver);
      window.removeEventListener('drop', resetDrag);
      window.removeEventListener('dragend', resetDrag);
    };
  }, []);

  // Auto-grow textarea smoothly (max ~3 lines)
  useEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(el.scrollHeight, 78)}px`;
  }, [inputValue, minimized]);

  // Expose imperative focus API for Ctrl+K and Briefing card
  useImperativeHandle(
    ref,
    () => ({
      focus: (options) => {
        if (options?.expand !== false) {
          persistMinimized(false);
        }
        setTimeout(() => {
          inputRef.current?.focus();
          if (options?.openFilePicker) {
            fileInputRef.current?.click();
          }
        }, 20);
      },
    }),
    [persistMinimized]
  );

  // Parsed intent command for current input
  const parsedIntent = useMemo<ParsedIntentCommand | null>(() => {
    const trimmed = inputValue.trim();
    if (!trimmed) return null;
    return parseIntentCommand(trimmed);
  }, [inputValue]);

  // Debounced semantic search boost when typing plain vault queries
  useEffect(() => {
    const trimmed = inputValue.trim();
    if (
      !trimmed ||
      trimmed.startsWith('/') ||
      sheetMode === 'ingest' ||
      sheetMode === 'doc-qa' ||
      stagedItem
    ) {
      setSemanticPaths([]);
      return;
    }
    if (!window.ai?.semanticSearch) {
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      void window.ai
        ?.semanticSearch?.(trimmed, 5, defaultVaultId)
        .then((results) => {
          if (cancelled || !Array.isArray(results)) return;
          setSemanticPaths(results.map((r) => r.path).filter(Boolean));
        })
        .catch(() => {
          if (!cancelled) setSemanticPaths([]);
        });
    }, 180);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [inputValue, sheetMode, stagedItem, defaultVaultId]);

  const matchingSecrets = useMemo(() => {
    const trimmed = inputValue.trim().toLowerCase();
    if (!trimmed || trimmed.startsWith('/')) return [];
    const seen = new Set<string>();
    const results: string[] = [];
    for (const p of semanticPaths) {
      if (!seen.has(p) && secrets.includes(p)) {
        seen.add(p);
        results.push(p);
      }
      if (results.length >= 5) return results;
    }
    for (const s of secrets) {
      if (!seen.has(s) && s.toLowerCase().includes(trimmed)) {
        seen.add(s);
        results.push(s);
      }
      if (results.length >= 5) return results;
    }
    return results;
  }, [inputValue, secrets, semanticPaths]);

  const matchingSlashCommands = useMemo(() => {
    const trimmed = inputValue.trim().toLowerCase();
    if (!trimmed.startsWith('/')) return SLASH_QUICK_COMMANDS;
    const token = trimmed.split(/\s+/)[0];
    if (token === '/') return SLASH_QUICK_COMMANDS;
    return SLASH_QUICK_COMMANDS.filter(
      (c) =>
        c.command.startsWith(token) ||
        c.title.toLowerCase().includes(token.slice(1))
    );
  }, [inputValue]);

  const selectedDocEntry = useMemo<DocQaSelectableEntry | null>(() => {
    if (stagedItem?.kind === 'vault-entry') {
      const fromList = docQaAvailableEntries.find(
        (e) => e.id === stagedItem.entryId || e.path === stagedItem.primaryPath
      );
      return (
        fromList || {
          id: stagedItem.entryId,
          path: stagedItem.primaryPath,
          kind: stagedItem.isPdf ? 'pdf' : 'markdown',
        }
      );
    }
    if (selectedSecretPath) {
      const found = docQaAvailableEntries.find((e) => e.path === selectedSecretPath);
      if (found) return found;
    }
    return null;
  }, [stagedItem, selectedSecretPath, docQaAvailableEntries]);

  const candidateDocEntries = useMemo(() => {
    const trimmed = qaQuestion.trim().toLowerCase();
    const sorted = [...docQaAvailableEntries].sort((a, b) => {
      if (a.kind === 'pdf' && b.kind !== 'pdf') return -1;
      if (b.kind === 'pdf' && a.kind !== 'pdf') return 1;
      return a.path.localeCompare(b.path);
    });
    if (!trimmed) return sorted.slice(0, 6);
    const filtered = sorted.filter((e) =>
      e.path.toLowerCase().includes(trimmed)
    );
    return (filtered.length > 0 ? filtered : sorted).slice(0, 6);
  }, [docQaAvailableEntries, qaQuestion]);

  const placeholder = useMemo(() => {
    if (stagedItem) {
      if (stagedItem.kind === 'vault-entry') {
        return `What should Void do with ${stagedItem.primaryPath.split('/').pop()}?`;
      }
      return `What should Void do with ${stagedItem.name}?`;
    }
    if (activeTab === 'drop') {
      return 'Paste or drop something to share via Void Drop, or type /scan…';
    }
    if (activeTab === 'vault' && selectedSecretPath) {
      const shortName = selectedSecretPath.split('/').pop() || selectedSecretPath;
      return `Paste a .env, drop a file, ask about ${shortName}, or type /scan…`;
    }
    return 'Paste a .env, drop a file, ask a question, or type /scan…';
  }, [activeTab, selectedSecretPath, stagedItem]);

  // Run local Draft-then-Approve ingestion
  const runIngestParse = useCallback(
    async (rawText: string) => {
      const trimmed = rawText.trim();
      if (!trimmed) {
        setInlineError('Paste a secret, .env block, key, or recovery codes first.');
        return;
      }
      if (!window.ai?.ingestParse) {
        setInlineError('Local ingestion parser is unavailable in this environment.');
        return;
      }

      closeActiveQa();
      cancelActiveIngest();
      setInlineError('');
      setSavedNotice('');
      setSheetMode('ingest');
      setIngestParsing(true);

      try {
        const result = await window.ai.ingestParse(trimmed, secrets, defaultVaultId);
        ingestSessionIdRef.current = result.sessionId;
        setIngestSessionId(result.sessionId);
        setIngestDraft(result.draft);
        setIngestSource(result.source);
      } catch (err: any) {
        setIngestError(err?.message || 'Failed to parse pasted content locally.');
      } finally {
        setIngestParsing(false);
      }
    },
    [cancelActiveIngest, closeActiveQa, defaultVaultId, secrets]
  );

  const handleIngestApprove = useCallback(
    async (editedDraft: IngestedEntryDraft) => {
      if (!ingestSessionId || !window.ai?.ingestApprove) {
        setIngestError('No active ingestion session found. Please analyze again.');
        return;
      }
      setIngestError('');
      setIngestSaving(true);
      try {
        const result = await window.ai.ingestApprove(ingestSessionId, editedDraft, defaultVaultId);
        ingestSessionIdRef.current = null;
        setIngestSessionId(null);
        setIngestDraft(null);
        setIngestSaving(false);
        setStagedItem(null);
        setInputValue('');
        setSavedNotice(`Saved ${result.path} locally · RAM context zeroed.`);
        setSheetMode('saved');
        triggerLockPulse();
        await onSecretSaved(result.path);
      } catch (err: any) {
        setIngestError(err?.message || 'Failed to save entry to vault.');
        setIngestSaving(false);
      }
    },
    [defaultVaultId, ingestSessionId, onSecretSaved, triggerLockPulse]
  );

  // Start opt-in RAM Document Q&A scoped strictly to a single chosen entry
  const runDocQa = useCallback(
    async (questionText: string, explicitEntry?: DocQaSelectableEntry | null) => {
      const cleaned = questionText.trim().replace(/^\/ask\s*/i, '').trim();
      const targetEntry = explicitEntry ?? selectedDocEntry;
      cancelActiveIngest();
      setInlineError('');
      setSavedNotice('');
      setQaError('');
      setQaAnswer('');
      setQaQuestion(cleaned);
      setSheetMode('doc-qa');

      if (!targetEntry) {
        setQaEntry(null);
        setQaPhase('pick');
        return;
      }

      if (!window.ai?.docQaOpenSession || !window.ai?.docQaAskStream) {
        setQaEntry(targetEntry);
        setQaError('Document Q&A IPC is unavailable in this environment.');
        setQaPhase('error');
        return;
      }

      const seq = qaSeqRef.current + 1;
      qaSeqRef.current = seq;
      const prevStream = qaStreamIdRef.current;
      qaStreamIdRef.current = null;
      if (prevStream && window.ai.docQaCancelStream) {
        void window.ai.docQaCancelStream(prevStream).catch(() => undefined);
      }
      const prevSession = qaSessionIdRef.current;
      qaSessionIdRef.current = null;
      if (prevSession && window.ai.docQaCloseSession) {
        void window.ai.docQaCloseSession(prevSession).catch(() => undefined);
      }

      setQaEntry(targetEntry);
      setQaPhase('loading');
      const vaultId = defaultVaultId || 'gopass';
      const promptToAsk = cleaned || `Summarize ${targetEntry.path}`;

      try {
        const snapshot = await window.ai.docQaOpenSession(vaultId, [targetEntry.id]);
        if (seq !== qaSeqRef.current) {
          if (snapshot.sessionId && window.ai.docQaCloseSession) {
            void window.ai.docQaCloseSession(snapshot.sessionId).catch(() => undefined);
          }
          return;
        }
        qaSessionIdRef.current = snapshot.sessionId;
        setQaPhase('streaming');
        const { streamId } = await window.ai.docQaAskStream(snapshot.sessionId, promptToAsk);
        if (seq !== qaSeqRef.current) {
          if (window.ai.docQaCancelStream) {
            void window.ai.docQaCancelStream(streamId).catch(() => undefined);
          }
          return;
        }
        qaStreamIdRef.current = streamId;
      } catch (err: any) {
        if (seq !== qaSeqRef.current) return;
        setQaError(err?.message || 'Failed to start RAM-only Document Q&A.');
        setQaPhase('error');
      }
    },
    [cancelActiveIngest, defaultVaultId, selectedDocEntry]
  );

  // Execute a parsed intent command via explicit Dashboard confirmation view
  const executeIntentCommand = useCallback(
    async (cmd: ParsedIntentCommand) => {
      setInlineError('');
      switch (cmd.kind) {
        case 'share':
          await onStartVoidDrop({
            vaultPath: cmd.entry || undefined,
            name: cmd.entry || 'Void Drop',
            quickPreset: true,
          });
          resetAll();
          return;
        case 'redact-drop':
          await onStartVoidDrop({
            name: 'Redacted Drop',
            redactIntent: true,
          });
          resetAll();
          return;
        case 'scan':
          onOpenRepoOnboarding(cmd.dirPath);
          resetAll();
          return;
        case 'audit':
          onOpenAuditLog();
          resetAll();
          return;
        case 'cleanup':
          onOpenVaultCleanup();
          resetAll();
          return;
        case 'workflows':
          onOpenSecurityWorkflows();
          resetAll();
          return;
        case 'lease':
          onOpenBrokerLease(cmd.handle || undefined);
          resetAll();
          return;
        case 'ask':
          await runDocQa(cmd.query);
          return;
      }
    },
    [
      onOpenAuditLog,
      onOpenBrokerLease,
      onOpenRepoOnboarding,
      onOpenSecurityWorkflows,
      onOpenVaultCleanup,
      onStartVoidDrop,
      resetAll,
      runDocQa,
    ]
  );

  // Handle staging a Vault entry or local file dropped onto the orb or bar
  const stageDroppedPayload = useCallback(
    (item: StagedDropItem) => {
      cancelActiveIngest();
      closeActiveQa();
      setInlineError('');
      setSavedNotice('');
      setStagedItem(item);
      setSheetMode('staged');

      if (minimized) {
        setIsConsuming(true);
        if (consumeTimerRef.current) clearTimeout(consumeTimerRef.current);
        consumeTimerRef.current = setTimeout(() => {
          setIsConsuming(false);
          persistMinimized(false);
          setTimeout(() => inputRef.current?.focus(), 20);
        }, 180);
      } else {
        setTimeout(() => inputRef.current?.focus(), 20);
      }
    },
    [cancelActiveIngest, closeActiveQa, minimized, persistMinimized]
  );

  const handleDropEvent = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      windowDragDepthRef.current = 0;
      setIsWindowDragging(false);
      setIsDropHovered(false);

      // 1. Check for internal Vault entry drag first (never carries plaintext secrets)
      const rawVaultDrag = e.dataTransfer?.getData(VAULT_ENTRY_DRAG_MIME);
      if (rawVaultDrag) {
        let paths: string[] = [];
        try {
          const parsed = JSON.parse(rawVaultDrag);
          if (Array.isArray(parsed)) {
            paths = parsed.filter((p): p is string => typeof p === 'string' && p.length > 0);
          }
        } catch {
          // Ignore malformed drag data
        }
        if (paths.length > 0) {
          const primaryPath = paths[0];
          const entryId = secretIdByPath[primaryPath] || primaryPath;
          const lower = primaryPath.toLowerCase();
          stageDroppedPayload({
            kind: 'vault-entry',
            primaryPath,
            paths,
            entryId,
            isPdf: lower.endsWith('.pdf'),
            isNote: lower.endsWith('.md') || lower.endsWith('.txt'),
          });
          return;
        }
      }

      // 2. OS file drop
      const files = e.dataTransfer?.files;
      if (files && files.length > 0) {
        const file = files[0];
        const filePath = window.windowControl?.getPathForFile?.(file) || (file as any).path;
        const mimeType = file.type || 'application/octet-stream';
        stageDroppedPayload({
          kind: 'local-file',
          file,
          name: file.name,
          size: file.size,
          mimeType,
          filePath: typeof filePath === 'string' ? filePath : undefined,
          isTextLike: isTextLikeFile(file.name, mimeType),
          isEnvFile: ENV_FILE_RE.test(file.name),
        });
      }
    },
    [secretIdByPath, stageDroppedPayload]
  );

  const handleDragOverZone = useCallback((e: React.DragEvent) => {
    if (!hasSupportedDragPayload(e.dataTransfer)) return;
    e.preventDefault();
    e.stopPropagation();
    e.dataTransfer.dropEffect = 'copy';
    setIsDropHovered(true);
  }, []);

  const handleDragLeaveZone = useCallback(() => {
    setIsDropHovered(false);
  }, []);

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const filePath = window.windowControl?.getPathForFile?.(file) || (file as any).path;
    const mimeType = file.type || 'application/octet-stream';
    stageDroppedPayload({
      kind: 'local-file',
      file,
      name: file.name,
      size: file.size,
      mimeType,
      filePath: typeof filePath === 'string' ? filePath : undefined,
      isTextLike: isTextLikeFile(file.name, mimeType),
      isEnvFile: ENV_FILE_RE.test(file.name),
    });
  };

  // Actions for a staged local file
  const handleAddStagedFileToVault = useCallback(
    async (item: StagedLocalFileItem) => {
      setInlineError('');
      if (item.isTextLike) {
        if (item.size > MAX_SINGULARITY_TEXT_FILE_BYTES) {
          setInlineError(
            `Text file is too large (${formatBytes(item.size)}). Max for inline parsing is ${formatBytes(
              MAX_SINGULARITY_TEXT_FILE_BYTES
            )}. Use Encrypt into Vault instead.`
          );
          return;
        }
        try {
          const text = await item.file.text();
          await runIngestParse(text);
        } catch (err: any) {
          setInlineError(err?.message || 'Failed to read dropped file.');
        }
        return;
      }
      await onImportBinaryToVault({
        file: item.file,
        filePath: item.filePath,
        fileToken: item.fileToken,
      });
      resetAll();
    },
    [onImportBinaryToVault, resetAll, runIngestParse]
  );

  const handleEncryptStagedFile = useCallback(
    async (item: StagedLocalFileItem) => {
      setInlineError('');
      await onImportBinaryToVault({
        file: item.file,
        filePath: item.filePath,
        fileToken: item.fileToken,
      });
      resetAll();
    },
    [onImportBinaryToVault, resetAll]
  );

  const handleDropStagedFile = useCallback(
    async (item: StagedLocalFileItem, redactIntent = false) => {
      setInlineError('');
      if (redactIntent && item.isTextLike && item.size <= MAX_SINGULARITY_TEXT_FILE_BYTES) {
        try {
          const text = await item.file.text();
          await onStartVoidDrop({
            text,
            name: item.name,
            redactIntent: true,
            quickPreset: true,
          });
          resetAll();
          return;
        } catch (err: any) {
          setInlineError(err?.message || 'Failed to read file for pre-flight redaction.');
          return;
        }
      }
      await onStartVoidDrop({
        file: item.file,
        fileToken: item.fileToken,
        name: item.name,
        redactIntent,
        quickPreset: true,
      });
      resetAll();
    },
    [onStartVoidDrop, resetAll]
  );

  // Paste interception: preserve newlines for unstructured secrets/env/PEM blocks
  const handlePaste = (e: React.ClipboardEvent<HTMLTextAreaElement>) => {
    const pasted = e.clipboardData?.getData('text/plain') || '';
    if (!pasted) return;
    if (pasted.includes('\n') || isUnstructuredPasteInput(pasted)) {
      e.preventDefault();
      setInputValue(pasted);
      void runIngestParse(pasted);
    }
  };

  // Input change handler
  const handleInputChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const next = e.target.value;
    setInputValue(next);
    setInlineError('');
    setSavedNotice('');

    if (sheetMode === 'ingest' || sheetMode === 'doc-qa') {
      return;
    }

    if (stagedItem) {
      setSheetMode('staged');
      return;
    }

    const trimmed = next.trim();
    if (!trimmed) {
      setSheetMode('closed');
      return;
    }
    if (trimmed.startsWith('/')) {
      setSheetMode('commands');
      return;
    }
    setSheetMode('search');
  };

  // Smart submission on Enter or Submit click
  const handleSubmit = useCallback(async () => {
    const trimmed = inputValue.trim();

    if (stagedItem) {
      const lower = trimmed.toLowerCase();
      if (stagedItem.kind === 'vault-entry') {
        if (lower.includes('redact')) {
          await onStartVoidDrop({ vaultPath: stagedItem.primaryPath, redactIntent: true });
          resetAll();
          return;
        }
        if (lower.includes('drop') || lower.includes('share')) {
          await onStartVoidDrop({ vaultPath: stagedItem.primaryPath, quickPreset: true });
          resetAll();
          return;
        }
        if (lower.includes('lease') || lower.includes('broker')) {
          onOpenBrokerLease(stagedItem.primaryPath);
          resetAll();
          return;
        }
        if (trimmed) {
          await runDocQa(trimmed);
          return;
        }
        setSheetMode('staged');
        return;
      }

      // local-file staged
      if (lower.includes('redact')) {
        await handleDropStagedFile(stagedItem, true);
        return;
      }
      if (lower.includes('drop') || lower.includes('share')) {
        await handleDropStagedFile(stagedItem, false);
        return;
      }
      if (lower.includes('encrypt')) {
        await handleEncryptStagedFile(stagedItem);
        return;
      }
      if (lower.includes('scan') || lower.includes('repo')) {
        onOpenRepoOnboarding(stagedItem.filePath ? stagedItem.filePath.replace(/[/\\][^/\\]+$/, '') : undefined);
        resetAll();
        return;
      }
      await handleAddStagedFileToVault(stagedItem);
      return;
    }

    if (!trimmed) return;

    if (parsedIntent && parsedIntent.mode === 'command') {
      await executeIntentCommand(parsedIntent);
      return;
    }

    if (trimmed.includes('\n') || isUnstructuredPasteInput(trimmed)) {
      await runIngestParse(trimmed);
      return;
    }

    if (looksLikeQuestion(trimmed)) {
      await runDocQa(trimmed);
      return;
    }

    if (matchingSecrets.length > 0) {
      onSelectSecret(matchingSecrets[0]);
      resetAll();
      return;
    }

    await runDocQa(trimmed);
  }, [
    executeIntentCommand,
    handleAddStagedFileToVault,
    handleDropStagedFile,
    handleEncryptStagedFile,
    inputValue,
    matchingSecrets,
    onOpenBrokerLease,
    onOpenRepoOnboarding,
    onSelectSecret,
    onStartVoidDrop,
    parsedIntent,
    resetAll,
    runDocQa,
    runIngestParse,
    stagedItem,
  ]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      if (sheetMode !== 'closed' || stagedItem || inputValue) {
        resetAll();
      } else {
        inputRef.current?.blur();
      }
      return;
    }
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void handleSubmit();
    }
  };

  // Determine live VoidSingularity animation state
  const orbState = useMemo<{
    variant: VoidSingularityVariant;
    speed: VoidMotionSpeed;
    tone: VoidMotionTone;
    progress?: number;
  }>(() => {
    if (inlineError || ingestError || qaPhase === 'error') {
      return { variant: 'singularity-pulse', speed: 'crisp', tone: 'alert' };
    }
    if (isDropHovered || isConsuming) {
      return { variant: 'gravitational-pull', speed: 'hyper', tone: 'spectral' };
    }
    if (isWindowDragging) {
      return { variant: 'gravitational-pull', speed: 'crisp', tone: 'spectral' };
    }
    if (lockActive) {
      return { variant: 'horizon-progress', speed: 'crisp', tone: 'spectral', progress: 1 };
    }
    if (ingestParsing || ingestSaving || qaPhase === 'loading' || qaPhase === 'streaming') {
      return { variant: 'standing-wave', speed: 'crisp', tone: 'spectral' };
    }
    if (isFocused || inputValue.trim().length > 0 || stagedItem || sheetMode !== 'closed') {
      return { variant: 'aurora-tide', speed: 'crisp', tone: 'spectral' };
    }
    return { variant: 'aurora-tide', speed: 'calm', tone: 'spectral' };
  }, [
    inlineError,
    ingestError,
    ingestParsing,
    ingestSaving,
    inputValue,
    isConsuming,
    isDropHovered,
    isFocused,
    isWindowDragging,
    lockActive,
    qaPhase,
    sheetMode,
    stagedItem,
  ]);

  const hasAlert = Boolean(inlineError || ingestError || qaPhase === 'error');
  const isPullVisual = isDropHovered || isWindowDragging || isConsuming;
  const isActiveVisual = isFocused || inputValue.trim().length > 0 || Boolean(stagedItem) || sheetMode !== 'closed';
  const showStarterStrip =
    !minimized && isFocused && !inputValue.trim() && !stagedItem && sheetMode === 'closed';

  const renderedQaHtml = useMemo(() => {
    if (!qaAnswer) return '';
    return renderSafeMarkdown(qaAnswer, { httpsOnly: true });
  }, [qaAnswer]);

  const handleMarkdownClick = (e: React.MouseEvent<HTMLDivElement>) => {
    const target = (e.target as HTMLElement)?.closest('a');
    if (!target) return;
    const href = target.getAttribute('href') || '';
    if (!isSafeHttpsUrl(href)) {
      e.preventDefault();
      return;
    }
    e.preventDefault();
    window.windowControl?.openExternal?.(href);
  };

  // Hidden shared file input (works in both minimized and expanded modes)
  const hiddenFileInput = (
    <input
      ref={fileInputRef}
      type="file"
      accept=".env,.pem,.key,.json,.txt,.asc,.cfg,.conf,.ini,.yaml,.yml,.pdf,.png,.jpg,.jpeg,.webp"
      onChange={handleFileInputChange}
      style={{ display: 'none' }}
      data-testid="singularity-footer-file-input"
    />
  );

  // Minimized State: Floating Bottom-Center Void Black Hole Orb
  if (minimized) {
    const orbScale = isDropHovered ? 1.38 : isConsuming ? 0.92 : isWindowDragging ? 1.16 : 1;
    const orbRingColor = isDropHovered
      ? 'rgba(56, 189, 248, 0.72)'
      : isWindowDragging
      ? 'rgba(181, 153, 255, 0.62)'
      : 'var(--specular-edge-strong)';
    const orbShadow = isDropHovered
      ? '0 0 36px rgba(56, 189, 248, 0.42), 0 10px 28px rgba(0, 0, 0, 0.5)'
      : isWindowDragging
      ? '0 0 28px rgba(124, 58, 237, 0.36), 0 8px 24px rgba(0, 0, 0, 0.45)'
      : '0 8px 24px rgba(0, 0, 0, 0.35)';

    return (
      <>
        {hiddenFileInput}
        <Tooltip
          title={
            isDropHovered
              ? 'Release to stage in Void'
              : isWindowDragging
              ? 'Drop here to stage in Void'
              : 'Open Void Singularity Bar (Ctrl+K) — or drag a file or secret here'
          }
          placement="top"
        >
          <Box
            component="button"
            type="button"
            data-testid="singularity-orb-minimized"
            data-orb-variant={orbState.variant}
            data-orb-speed={orbState.speed}
            data-drop-hovered={isDropHovered ? 'true' : 'false'}
            data-window-dragging={isWindowDragging ? 'true' : 'false'}
            aria-label="Open Void Singularity Bar"
            onClick={() => {
              persistMinimized(false);
              setTimeout(() => inputRef.current?.focus(), 20);
            }}
            onDragEnter={handleDragOverZone}
            onDragOver={handleDragOverZone}
            onDragLeave={handleDragLeaveZone}
            onDrop={handleDropEvent}
            sx={{
              position: 'absolute',
              bottom: 16,
              left: '50%',
              transform: `translateX(-50%) scale(${orbScale})`,
              width: 46,
              height: 46,
              borderRadius: '50%',
              border: `1px solid ${orbRingColor}`,
              background: isDarkMode ? 'rgba(13, 12, 20, 0.88)' : 'rgba(250, 249, 253, 0.9)',
              backdropFilter: 'blur(20px)',
              WebkitBackdropFilter: 'blur(20px)',
              boxShadow: orbShadow,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              cursor: 'pointer',
              zIndex: 40,
              padding: 0,
              outline: 'none',
              transition:
                'transform 220ms cubic-bezier(0.2, 0.8, 0.2, 1), border-color 220ms ease, box-shadow 220ms ease',
              '&:hover': {
                transform: `translateX(-50%) scale(${isDropHovered ? 1.38 : 1.08})`,
                borderColor: isDropHovered ? 'rgba(56, 189, 248, 0.72)' : 'var(--spectral-border)',
              },
            }}
          >
            <VoidSingularity
              variant={orbState.variant}
              size={isDropHovered ? 34 : 30}
              speed={orbState.speed}
              tone={orbState.tone}
              progress={orbState.progress}
              isDarkMode={isDarkMode}
            />
          </Box>
        </Tooltip>
      </>
    );
  }

  // Expanded State: Real Docked Flex Footer Row + Upward-Expanding Contextual Sheet
  const barBorderColor = hasAlert
    ? 'var(--alert-border)'
    : isPullVisual
    ? 'rgba(56, 189, 248, 0.56)'
    : isActiveVisual
    ? 'var(--spectral-border)'
    : 'var(--specular-edge)';

  const barShadow = hasAlert
    ? '0 8px 32px rgba(245, 158, 11, 0.16), inset 0 1px 0 rgba(251, 113, 133, 0.24)'
    : isPullVisual
    ? '0 8px 36px rgba(14, 165, 233, 0.20), inset 0 1px 0 rgba(125, 211, 252, 0.24)'
    : isActiveVisual
    ? '0 8px 28px rgba(124, 58, 237, 0.16), inset 0 1px 0 var(--specular-edge-strong)'
    : '0 4px 16px rgba(0, 0, 0, 0.14), inset 0 1px 0 var(--specular-edge)';

  return (
    <Box
      data-testid="singularity-footer-dock"
      data-orb-variant={orbState.variant}
      data-orb-speed={orbState.speed}
      onDragEnter={handleDragOverZone}
      onDragOver={handleDragOverZone}
      onDragLeave={handleDragLeaveZone}
      onDrop={handleDropEvent}
      sx={{
        position: 'relative',
        flexShrink: 0,
        px: 2,
        pt: 0.75,
        pb: 1.25,
        borderTop: '1px solid var(--specular-edge)',
        backgroundColor: isDarkMode ? 'rgba(11, 10, 16, 0.88)' : 'rgba(250, 249, 253, 0.9)',
        backdropFilter: 'blur(18px)',
        WebkitBackdropFilter: 'blur(18px)',
        zIndex: 20,
      }}
    >
      {hiddenFileInput}

      {/* Centered Footer Column */}
      <Box sx={{ maxWidth: 780, mx: 'auto', position: 'relative' }}>
        {/* Upward-Expanding Contextual Glass Sheet */}
        {sheetMode !== 'closed' && (
          <Box
            data-testid="singularity-upward-sheet"
            data-sheet-mode={sheetMode}
            sx={{
              position: 'absolute',
              left: 0,
              right: 0,
              bottom: 'calc(100% + 8px)',
              maxHeight: '46vh',
              overflowY: 'auto',
              borderRadius: '16px',
              p: 2,
              backgroundColor: isDarkMode ? 'rgba(17, 16, 26, 0.95)' : 'rgba(255, 255, 255, 0.96)',
              border: `1px solid ${hasAlert ? 'var(--alert-border)' : 'var(--spectral-border)'}`,
              backdropFilter: 'blur(24px)',
              WebkitBackdropFilter: 'blur(24px)',
              boxShadow: isDarkMode
                ? '0 -12px 44px rgba(0, 0, 0, 0.55), inset 0 1px 0 rgba(255, 255, 255, 0.08)'
                : '0 -12px 36px rgba(30, 27, 46, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.9)',
              zIndex: 35,
            }}
          >
            {/* Mode 1: Staged Dropped Item Intent Picker */}
            {sheetMode === 'staged' && stagedItem && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }} data-testid="staged-item-sheet">
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 0 }}>
                    {stagedItem.kind === 'vault-entry' ? (
                      stagedItem.isPdf ? (
                        <PictureAsPdfIcon fontSize="small" color="primary" />
                      ) : (
                        <KeyIcon fontSize="small" color="primary" />
                      )
                    ) : (
                      <AttachFileIcon fontSize="small" color="primary" />
                    )}
                    <Typography variant="subtitle2" sx={{ fontWeight: 600 }} noWrap>
                      {stagedItem.kind === 'vault-entry'
                        ? stagedItem.primaryPath
                        : `${stagedItem.name} (${formatBytes(stagedItem.size)})`}
                    </Typography>
                    <Chip
                      size="small"
                      label={stagedItem.kind === 'vault-entry' ? 'From Vault' : 'Local File'}
                      variant="outlined"
                    />
                  </Box>
                  <IconButton
                    size="small"
                    aria-label="Clear staged item"
                    onClick={resetAll}
                  >
                    <CloseIcon fontSize="small" />
                  </IconButton>
                </Box>

                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Choose what Void should do — nothing runs until you confirm.
                </Typography>

                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                  {stagedItem.kind === 'vault-entry' ? (
                    <>
                      <Button
                        size="small"
                        variant="contained"
                        startIcon={<AutoAwesomeIcon fontSize="small" />}
                        data-testid="staged-action-ask"
                        onClick={() =>
                          void runDocQa(
                            inputValue.trim() || `Summarize ${stagedItem.primaryPath}`
                          )
                        }
                        sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: 600 }}
                      >
                        Ask about this
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<SwapHorizIcon fontSize="small" />}
                        data-testid="staged-action-void-drop"
                        onClick={() => {
                          void onStartVoidDrop({
                            vaultPath: stagedItem.primaryPath,
                            quickPreset: true,
                          });
                          resetAll();
                        }}
                        sx={{ textTransform: 'none', borderRadius: '10px' }}
                      >
                        Void Drop
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<ShieldIcon fontSize="small" />}
                        data-testid="staged-action-redact-drop"
                        onClick={() => {
                          void onStartVoidDrop({
                            vaultPath: stagedItem.primaryPath,
                            redactIntent: true,
                          });
                          resetAll();
                        }}
                        sx={{ textTransform: 'none', borderRadius: '10px' }}
                      >
                        Redact &amp; Drop
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<OpenInNewIcon fontSize="small" />}
                        data-testid="staged-action-open-vault"
                        onClick={() => {
                          onSelectSecret(stagedItem.primaryPath);
                          resetAll();
                        }}
                        sx={{ textTransform: 'none', borderRadius: '10px' }}
                      >
                        Open in Vault
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<KeyIcon fontSize="small" />}
                        data-testid="staged-action-broker-lease"
                        onClick={() => {
                          onOpenBrokerLease(stagedItem.primaryPath);
                          resetAll();
                        }}
                        sx={{ textTransform: 'none', borderRadius: '10px' }}
                      >
                        Broker / Lease
                      </Button>
                    </>
                  ) : (
                    <>
                      {stagedItem.isTextLike && (
                        <Button
                          size="small"
                          variant="contained"
                          startIcon={<AutoAwesomeIcon fontSize="small" />}
                          data-testid="staged-action-add-vault"
                          onClick={() => void handleAddStagedFileToVault(stagedItem)}
                          sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: 600 }}
                        >
                          Add to Vault
                        </Button>
                      )}
                      <Button
                        size="small"
                        variant={stagedItem.isTextLike ? 'outlined' : 'contained'}
                        startIcon={<LockIcon fontSize="small" />}
                        data-testid="staged-action-encrypt-vault"
                        onClick={() => void handleEncryptStagedFile(stagedItem)}
                        sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: stagedItem.isTextLike ? 500 : 600 }}
                      >
                        Encrypt into Vault
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<SwapHorizIcon fontSize="small" />}
                        data-testid="staged-action-void-drop"
                        onClick={() => void handleDropStagedFile(stagedItem, false)}
                        sx={{ textTransform: 'none', borderRadius: '10px' }}
                      >
                        Void Drop
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<ShieldIcon fontSize="small" />}
                        data-testid="staged-action-redact-drop"
                        onClick={() => void handleDropStagedFile(stagedItem, true)}
                        sx={{ textTransform: 'none', borderRadius: '10px' }}
                      >
                        Redact &amp; Drop
                      </Button>
                      {stagedItem.isEnvFile && (
                        <Button
                          size="small"
                          variant="outlined"
                          startIcon={<FolderSpecialIcon fontSize="small" />}
                          data-testid="staged-action-scan-repo"
                          onClick={() => {
                            const parentDir = stagedItem.filePath
                              ? stagedItem.filePath.replace(/[/\\][^/\\]+$/, '')
                              : undefined;
                            onOpenRepoOnboarding(parentDir);
                            resetAll();
                          }}
                          sx={{ textTransform: 'none', borderRadius: '10px' }}
                        >
                          Scan Repo
                        </Button>
                      )}
                    </>
                  )}
                </Box>

                {inlineError && (
                  <Alert severity="error" sx={{ py: 0.5 }}>
                    {inlineError}
                  </Alert>
                )}
              </Box>
            )}

            {/* Mode 2: Inline Draft-then-Approve Ingestion */}
            {sheetMode === 'ingest' && (
              <IngestDraftCard
                draft={ingestDraft}
                source={ingestSource}
                isParsing={ingestParsing}
                isSaving={ingestSaving}
                isDarkMode={isDarkMode}
                error={ingestError}
                onApprove={handleIngestApprove}
                onCancel={resetAll}
              />
            )}

            {/* Mode 3: Saved Confirmation */}
            {sheetMode === 'saved' && (
              <Box
                data-testid="singularity-saved-banner"
                sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1.5 }}
              >
                <Typography variant="body2" sx={{ color: 'var(--color-success)', fontWeight: 600 }}>
                  {savedNotice || 'Saved locally · RAM context zeroed.'}
                </Typography>
                <Button
                  size="small"
                  onClick={resetAll}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  Done
                </Button>
              </Box>
            )}

            {/* Mode 4: Inline Opt-In RAM Document Q&A */}
            {sheetMode === 'doc-qa' && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }} data-testid="singularity-doc-qa-sheet">
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 0 }}>
                    <Chip
                      size="small"
                      label="RAM-only Doc Q&A"
                      color="primary"
                      variant="outlined"
                    />
                    {qaEntry && (
                      <Typography
                        variant="caption"
                        sx={{ fontFamily: 'var(--font-mono)', color: 'var(--color-on-surface-variant)' }}
                        noWrap
                      >
                        {qaEntry.path}
                      </Typography>
                    )}
                  </Box>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
                    <Tooltip title="Purge RAM session">
                      <IconButton size="small" onClick={resetAll} aria-label="Purge RAM">
                        <DeleteSweepIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    <IconButton size="small" onClick={resetAll} aria-label="Close Q&A">
                      <CloseIcon fontSize="small" />
                    </IconButton>
                  </Box>
                </Box>

                {qaPhase === 'pick' ? (
                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                    <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                      Select a note or PDF to query strictly in volatile RAM — Void never ambiently reads unselected entries.
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
                      {candidateDocEntries.map((entry) => (
                        <Chip
                          key={entry.id}
                          size="small"
                          icon={
                            entry.kind === 'pdf' ? (
                              <PictureAsPdfIcon fontSize="small" />
                            ) : (
                              <DescriptionIcon fontSize="small" />
                            )
                          }
                          label={entry.path}
                          onClick={() => void runDocQa(qaQuestion, entry)}
                          sx={{ cursor: 'pointer', fontFamily: 'var(--font-mono)', fontSize: '11.5px' }}
                        />
                      ))}
                      {candidateDocEntries.length === 0 && (
                        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                          No notes or PDFs available in the active vault.
                        </Typography>
                      )}
                    </Box>
                  </Box>
                ) : (
                  <>
                    {qaQuestion && (
                      <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', fontStyle: 'italic' }}>
                        “{qaQuestion}”
                      </Typography>
                    )}

                    {qaPhase === 'loading' && (
                      <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                        Decrypting document strictly in volatile RAM…
                      </Typography>
                    )}

                    {qaError && (
                      <Alert severity="error" sx={{ py: 0.5 }}>
                        {qaError}
                      </Alert>
                    )}

                    {qaAnswer && (
                      <Box
                        onClick={handleMarkdownClick}
                        data-testid="singularity-doc-qa-answer"
                        sx={{
                          fontSize: '13.5px',
                          lineHeight: 1.55,
                          color: 'var(--color-on-surface)',
                          '& p': { m: 0, mb: 0.75 },
                          '& p:last-child': { mb: 0 },
                          '& code': {
                            fontFamily: 'var(--font-mono)',
                            fontSize: '12px',
                            px: 0.5,
                            borderRadius: '4px',
                            backgroundColor: 'rgba(124, 58, 237, 0.14)',
                          },
                          '& a': { color: 'var(--color-primary)' },
                        }}
                        dangerouslySetInnerHTML={{ __html: renderedQaHtml }}
                      />
                    )}

                    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', pt: 0.5, borderTop: '1px solid var(--specular-edge)' }}>
                      <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                        Tier-1 local only · zero cloud calls
                      </Typography>
                      <Box sx={{ display: 'flex', gap: 1 }}>
                        <Button
                          size="small"
                          variant="text"
                          onClick={resetAll}
                          sx={{ textTransform: 'none', fontSize: '12px' }}
                        >
                          Purge RAM
                        </Button>
                        <Button
                          size="small"
                          variant="outlined"
                          onClick={() => {
                            const entryId = qaEntry?.id;
                            resetAll();
                            onOpenDocQaDrawer({ entryId, vaultId: defaultVaultId });
                          }}
                          sx={{ textTransform: 'none', fontSize: '12px', borderRadius: '8px' }}
                        >
                          Open Q&amp;A Drawer
                        </Button>
                      </Box>
                    </Box>
                  </>
                )}
              </Box>
            )}

            {/* Mode 5: Slash Commands Palette */}
            {sheetMode === 'commands' && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }} data-testid="singularity-commands-sheet">
                {parsedIntent && parsedIntent.mode === 'command' && (
                  <Box
                    data-testid="singularity-parsed-intent-row"
                    onClick={() => void executeIntentCommand(parsedIntent)}
                    sx={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1.5,
                      p: 1.25,
                      mb: 0.5,
                      borderRadius: '12px',
                      border: '1px solid var(--spectral-border)',
                      backgroundColor: 'var(--color-primary-container)',
                      cursor: 'pointer',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, minWidth: 0 }}>
                      {renderCommandIcon(parsedIntent.kind)}
                      <Box sx={{ minWidth: 0 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }} noWrap>
                          {parsedIntent.label}
                        </Typography>
                        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }} noWrap>
                          {parsedIntent.description}
                        </Typography>
                      </Box>
                    </Box>
                    <Chip size="small" label="Enter" />
                  </Box>
                )}

                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', px: 0.5 }}>
                  Commands
                </Typography>
                <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 0.75 }}>
                  {matchingSlashCommands.map((cmd) => (
                    <Box
                      key={cmd.command}
                      data-testid={`singularity-cmd-${cmd.kind}`}
                      onClick={() => {
                        if (cmd.fill.endsWith(' ')) {
                          setInputValue(cmd.fill);
                          inputRef.current?.focus();
                        } else {
                          const parsed = parseIntentCommand(cmd.fill);
                          if (parsed) void executeIntentCommand(parsed);
                        }
                      }}
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 1,
                        p: 1,
                        borderRadius: '10px',
                        cursor: 'pointer',
                        border: '1px solid transparent',
                        '&:hover': {
                          backgroundColor: 'var(--glass-hover-bg)',
                          borderColor: 'var(--specular-edge)',
                        },
                      }}
                    >
                      <Box sx={{ color: 'var(--color-primary)', display: 'flex' }}>
                        {renderCommandIcon(cmd.kind)}
                      </Box>
                      <Box sx={{ minWidth: 0 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600, fontSize: '12.5px' }}>
                          <Box component="span" sx={{ fontFamily: 'var(--font-mono)', mr: 0.75, color: 'var(--color-primary)' }}>
                            {cmd.command}
                          </Box>
                          {cmd.title}
                        </Typography>
                        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', display: 'block' }} noWrap>
                          {cmd.description}
                        </Typography>
                      </Box>
                    </Box>
                  ))}
                </Box>
              </Box>
            )}

            {/* Mode 6: Quick Vault Secret Jump + Secondary Intent Suggestion */}
            {sheetMode === 'search' && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }} data-testid="singularity-search-sheet">
                {parsedIntent && (
                  <Box
                    data-testid="singularity-intent-suggestion-row"
                    onClick={() => void executeIntentCommand(parsedIntent)}
                    sx={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1,
                      p: 1,
                      borderRadius: '10px',
                      border: '1px solid var(--spectral-border)',
                      backgroundColor: 'rgba(124, 58, 237, 0.1)',
                      cursor: 'pointer',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 0 }}>
                      {renderCommandIcon(parsedIntent.kind)}
                      <Box sx={{ minWidth: 0 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600, fontSize: '12.5px' }} noWrap>
                          {parsedIntent.label}
                        </Typography>
                        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }} noWrap>
                          {parsedIntent.description}
                        </Typography>
                      </Box>
                    </Box>
                    <Chip size="small" label="Run" />
                  </Box>
                )}

                {matchingSecrets.length > 0 && (
                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                    {matchingSecrets.map((secretPath) => (
                      <Box
                        key={secretPath}
                        sx={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 1,
                          px: 1,
                          py: 0.65,
                          borderRadius: '10px',
                          '&:hover': { backgroundColor: 'var(--glass-hover-bg)' },
                        }}
                      >
                        <Typography
                          variant="body2"
                          sx={{ fontFamily: 'var(--font-mono)', fontSize: '12.5px', cursor: 'pointer', minWidth: 0 }}
                          noWrap
                          onClick={() => {
                            onSelectSecret(secretPath);
                            resetAll();
                          }}
                        >
                          {secretPath}
                        </Typography>
                        <Box sx={{ display: 'flex', gap: 0.5, flexShrink: 0 }}>
                          <Button
                            size="small"
                            variant="text"
                            onClick={() => {
                              onSelectSecret(secretPath);
                              resetAll();
                            }}
                            sx={{ textTransform: 'none', minWidth: 'auto', px: 1, fontSize: '11.5px' }}
                          >
                            Open
                          </Button>
                          <Button
                            size="small"
                            variant="text"
                            onClick={() => {
                              void onStartVoidDrop({ vaultPath: secretPath, quickPreset: true });
                              resetAll();
                            }}
                            sx={{ textTransform: 'none', minWidth: 'auto', px: 1, fontSize: '11.5px' }}
                          >
                            Drop
                          </Button>
                        </Box>
                      </Box>
                    ))}
                  </Box>
                )}

                <Box
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    pt: 0.5,
                    borderTop: matchingSecrets.length > 0 || parsedIntent ? '1px solid var(--specular-edge)' : 'none',
                  }}
                >
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    {matchingSecrets.length > 0
                      ? 'Press Enter to open top match, or ask Void:'
                      : 'No exact path match — ask Void in volatile RAM:'}
                  </Typography>
                  <Button
                    size="small"
                    startIcon={<AutoAwesomeIcon sx={{ fontSize: 14 }} />}
                    onClick={() => void runDocQa(inputValue.trim())}
                    sx={{ textTransform: 'none', fontSize: '12px' }}
                  >
                    Ask Q&amp;A
                  </Button>
                </Box>
              </Box>
            )}
          </Box>
        )}

        {/* Glass Pill Bar */}
        <Box
          data-testid="singularity-footer-bar"
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 1.25,
            px: 1.5,
            py: 0.75,
            borderRadius: '16px',
            backgroundColor: isDarkMode ? 'rgba(20, 18, 30, 0.86)' : 'rgba(255, 255, 255, 0.92)',
            border: `1px solid ${barBorderColor}`,
            boxShadow: barShadow,
            transition: 'border-color 220ms ease, box-shadow 220ms ease',
          }}
        >
          {/* Live Contextual VoidSingularity Orb */}
          <Box
            data-testid="singularity-footer-orb"
            sx={{ width: 28, height: 28, flexShrink: 0, display: 'flex', alignItems: 'center', justifyContent: 'center' }}
          >
            <VoidSingularity
              variant={orbState.variant}
              size={26}
              speed={orbState.speed}
              tone={orbState.tone}
              progress={orbState.progress}
              isDarkMode={isDarkMode}
            />
          </Box>

          {/* Inline Staged Attachment Chip */}
          {stagedItem && (
            <Chip
              size="small"
              data-testid="singularity-staged-chip"
              icon={
                stagedItem.kind === 'vault-entry' ? (
                  stagedItem.isPdf ? (
                    <PictureAsPdfIcon fontSize="small" />
                  ) : (
                    <KeyIcon fontSize="small" />
                  )
                ) : (
                  <AttachFileIcon fontSize="small" />
                )
              }
              label={
                stagedItem.kind === 'vault-entry'
                  ? stagedItem.primaryPath.split('/').pop() || stagedItem.primaryPath
                  : stagedItem.name
              }
              onDelete={resetAll}
              sx={{
                flexShrink: 0,
                maxWidth: 180,
                fontFamily: 'var(--font-mono)',
                fontSize: '11.5px',
                backgroundColor: 'var(--color-primary-container)',
                color: 'var(--color-on-primary-container)',
              }}
            />
          )}

          {/* Auto-growing Multiline-Safe Input */}
          <Box
            component="textarea"
            ref={inputRef}
            rows={1}
            value={inputValue}
            onChange={handleInputChange}
            onPaste={handlePaste}
            onKeyDown={handleKeyDown}
            onFocus={() => setIsFocused(true)}
            onBlur={() => setIsFocused(false)}
            placeholder={placeholder}
            data-testid="singularity-footer-input"
            aria-label="Void Singularity input"
            sx={{
              flex: 1,
              minWidth: 0,
              resize: 'none',
              border: 'none',
              outline: 'none',
              background: 'transparent',
              color: 'var(--color-on-surface)',
              fontFamily: 'inherit',
              fontSize: '13.5px',
              lineHeight: 1.45,
              maxHeight: '78px',
              overflowY: 'auto',
              p: 0,
              '&::placeholder': {
                color: 'var(--color-on-surface-variant)',
                opacity: 0.72,
              },
            }}
          />

          {/* Right Action Controls */}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5, flexShrink: 0 }}>
            <Tooltip title="Attach or import a file (.env, .pem, .json, .pdf, image)">
              <IconButton
                size="small"
                data-testid="singularity-footer-attach-btn"
                aria-label="Attach file"
                onClick={() => fileInputRef.current?.click()}
                sx={{ color: 'var(--color-on-surface-variant)', p: 0.6 }}
              >
                <AttachFileIcon sx={{ fontSize: 17 }} />
              </IconButton>
            </Tooltip>

            {(inputValue.trim().length > 0 || stagedItem) ? (
              <Tooltip title="Submit (Enter)">
                <IconButton
                  size="small"
                  data-testid="singularity-footer-submit-btn"
                  aria-label="Submit"
                  onClick={() => void handleSubmit()}
                  sx={{
                    color: 'var(--color-on-primary)',
                    backgroundColor: 'var(--color-primary)',
                    p: 0.6,
                    '&:hover': { backgroundColor: 'var(--color-primary)', filter: 'brightness(1.1)' },
                  }}
                >
                  <SendIcon sx={{ fontSize: 15 }} />
                </IconButton>
              </Tooltip>
            ) : (
              <Box
                component="span"
                sx={{
                  display: { xs: 'none', sm: 'inline-block' },
                  fontFamily: 'var(--font-mono)',
                  fontSize: '10.5px',
                  color: 'var(--color-on-surface-variant)',
                  opacity: 0.75,
                  px: 0.75,
                  py: 0.25,
                  borderRadius: '6px',
                  border: '1px solid var(--specular-edge)',
                }}
              >
                Ctrl+K
              </Box>
            )}

            <Tooltip title="Minimize to Black Hole Orb">
              <IconButton
                size="small"
                data-testid="singularity-footer-minimize-btn"
                aria-label="Minimize to Black Hole Orb"
                onClick={() => {
                  persistMinimized(true);
                  setSheetMode('closed');
                }}
                sx={{ color: 'var(--color-on-surface-variant)', p: 0.5 }}
              >
                <KeyboardArrowDownIcon sx={{ fontSize: 18 }} />
              </IconButton>
            </Tooltip>
          </Box>
        </Box>

        {/* Quiet Starter Strip (shown only when focused, empty, and sheet is closed) */}
        {showStarterStrip && (
          <Box
            data-testid="singularity-starter-strip"
            sx={{
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              flexWrap: 'wrap',
              gap: 1.5,
              pt: 0.75,
              fontSize: '11.5px',
              color: 'var(--color-on-surface-variant)',
            }}
          >
            <Button
              size="small"
              variant="text"
              onMouseDown={(e) => {
                e.preventDefault();
                fileInputRef.current?.click();
              }}
              sx={{ textTransform: 'none', fontSize: '11.5px', p: 0, minWidth: 'auto', color: 'var(--color-on-surface-variant)' }}
            >
              Import file
            </Button>
            <Typography component="span" sx={{ opacity: 0.4 }}>·</Typography>
            <Button
              size="small"
              variant="text"
              onMouseDown={(e) => {
                e.preventDefault();
                onOpenRepoOnboarding();
              }}
              sx={{ textTransform: 'none', fontSize: '11.5px', p: 0, minWidth: 'auto', color: 'var(--color-on-surface-variant)' }}
            >
              Scan a repo
            </Button>
            <Typography component="span" sx={{ opacity: 0.4 }}>·</Typography>
            <Button
              size="small"
              variant="text"
              onMouseDown={(e) => {
                e.preventDefault();
                void onStartVoidDrop({ name: 'Void Drop', quickPreset: true });
              }}
              sx={{ textTransform: 'none', fontSize: '11.5px', p: 0, minWidth: 'auto', color: 'var(--color-on-surface-variant)' }}
            >
              New Void Drop
            </Button>
            <Typography component="span" sx={{ opacity: 0.4 }}>·</Typography>
            <Button
              size="small"
              variant="text"
              onMouseDown={(e) => {
                e.preventDefault();
                void runDocQa('');
              }}
              sx={{ textTransform: 'none', fontSize: '11.5px', p: 0, minWidth: 'auto', color: 'var(--color-on-surface-variant)' }}
            >
              Ask a document
            </Button>
          </Box>
        )}

        {/* Lightweight inline error when sheet is closed */}
        {inlineError && sheetMode === 'closed' && (
          <Typography
            variant="caption"
            sx={{ display: 'block', textAlign: 'center', mt: 0.5, color: 'var(--alert-coral)' }}
          >
            {inlineError}
          </Typography>
        )}
      </Box>
    </Box>
  );
});

export default DashboardSingularityFooter;
