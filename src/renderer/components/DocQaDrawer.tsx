import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  Drawer,
  IconButton,
  InputAdornment,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Popover,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import AddIcon from '@mui/icons-material/AddOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import DeleteSweepIcon from '@mui/icons-material/DeleteSweepOutlined';
import DescriptionIcon from '@mui/icons-material/DescriptionOutlined';
import PictureAsPdfIcon from '@mui/icons-material/PictureAsPdfOutlined';
import SearchIcon from '@mui/icons-material/SearchOutlined';
import SendIcon from '@mui/icons-material/SendOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import StopCircleIcon from '@mui/icons-material/StopCircleOutlined';
import type {
  DocQaDocumentSummary,
} from '../../main/core/ai/docQaService';
import { isSafeHttpsUrl, renderSafeMarkdown } from '../utils/markdownSanitizer';
import { VoidSingularity } from './motion';

export const DOC_QA_MAX_SELECTED = 5;

export interface DocQaSelectableEntry {
  id: string;
  path: string;
  kind?: 'markdown' | 'pdf';
}

export interface DocQaDrawerMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  streaming?: boolean;
}

export interface DocQaDrawerProps {
  open: boolean;
  vaultId: string;
  initialEntryId: string | null;
  availableEntries: DocQaSelectableEntry[];
  isDarkMode?: boolean;
  onClose: () => void;
}

type DrawerPhase = 'idle' | 'decrypting' | 'ready' | 'streaming' | 'purged';

function getEntryShortLabel(entryPath: string): string {
  const parts = entryPath.split('/');
  return parts[parts.length - 1] || entryPath;
}

function isPdfPath(entryPath: string, kind?: 'markdown' | 'pdf'): boolean {
  if (kind === 'pdf') return true;
  if (kind === 'markdown') return false;
  return entryPath.toLowerCase().endsWith('.pdf');
}

function createMessageId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

/**
 * Opt-in, RAM-only Document & Note Q&A slide-over drawer (RFC 0002 Milestone 9 / #91).
 *
 * Security invariants:
 * - Scoped strictly to 1–5 explicitly user-selected Markdown notes or PDF attachments.
 * - Never ambiently reads unselected vault entries.
 * - Tier-1 local-only inference enforced in main process (cloud providers strictly blocked).
 * - Renders all AI responses via `renderSafeMarkdown(content, { httpsOnly: true })`
 *   with `https:`-only click handling (never auto-opening URLs).
 * - Immediately purges session RAM and local React state on close, unmount,
 *   selection change, Clear/Purge RAM click, or `security:purge-volatile-state`.
 */
export default function DocQaDrawer({
  open,
  vaultId,
  initialEntryId,
  availableEntries,
  isDarkMode = true,
  onClose,
}: DocQaDrawerProps) {
  const [phase, setPhase] = useState<DrawerPhase>('idle');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [documents, setDocuments] = useState<DocQaDocumentSummary[]>([]);
  const [messages, setMessages] = useState<DocQaDrawerMessage[]>([]);
  const [question, setQuestion] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const [pickerAnchor, setPickerAnchor] = useState<null | HTMLElement>(null);
  const [pickerFilter, setPickerFilter] = useState('');

  const sessionIdRef = useRef<string | null>(null);
  const activeStreamIdRef = useRef<string | null>(null);
  const activeAssistantMsgIdRef = useRef<string | null>(null);
  const operationSeqRef = useRef(0);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  const closeActiveSession = useCallback(() => {
    const streamId = activeStreamIdRef.current;
    activeStreamIdRef.current = null;
    activeAssistantMsgIdRef.current = null;
    if (streamId && window.ai?.docQaCancelStream) {
      void window.ai.docQaCancelStream(streamId).catch(() => undefined);
    }

    const sessionId = sessionIdRef.current;
    sessionIdRef.current = null;
    if (sessionId && window.ai?.docQaCloseSession) {
      void window.ai.docQaCloseSession(sessionId).catch(() => undefined);
    }
  }, []);

  const purgeLocalState = useCallback(
    (nextPhase: DrawerPhase = 'purged', notice?: string) => {
      operationSeqRef.current += 1;
      closeActiveSession();
      setSelectedIds([]);
      setDocuments([]);
      setMessages([]);
      setQuestion('');
      setError(null);
      setPickerAnchor(null);
      setPickerFilter('');
      setPhase(nextPhase);
      setStatusNotice(notice ?? null);
    },
    [closeActiveSession]
  );

  const openOrReplaceSession = useCallback(
    async (targetVaultId: string, entryIds: string[]) => {
      const seq = ++operationSeqRef.current;
      const existingSessionId = sessionIdRef.current;

      // Cancel any active stream immediately on selection change.
      if (activeStreamIdRef.current && window.ai?.docQaCancelStream) {
        const streamId = activeStreamIdRef.current;
        activeStreamIdRef.current = null;
        activeAssistantMsgIdRef.current = null;
        void window.ai.docQaCancelStream(streamId).catch(() => undefined);
      }

      setMessages([]);
      setError(null);
      setStatusNotice(null);

      if (entryIds.length === 0) {
        closeActiveSession();
        setDocuments([]);
        setSelectedIds([]);
        setPhase('idle');
        return;
      }

      setSelectedIds(entryIds);
      setPhase('decrypting');

      try {
        if (!window.ai?.docQaOpenSession) {
          throw new Error('Document Q&A IPC is unavailable in this build.');
        }

        const snapshot =
          existingSessionId && window.ai.docQaSetEntries
            ? await window.ai.docQaSetEntries(existingSessionId, entryIds)
            : await window.ai.docQaOpenSession(targetVaultId, entryIds);

        if (seq !== operationSeqRef.current) {
          // Stale async response — close newly created session immediately so RAM isn't leaked.
          if (snapshot.sessionId && snapshot.sessionId !== sessionIdRef.current && window.ai?.docQaCloseSession) {
            void window.ai.docQaCloseSession(snapshot.sessionId).catch(() => undefined);
          }
          return;
        }

        sessionIdRef.current = snapshot.sessionId;
        setDocuments(snapshot.documents);
        setPhase('ready');
      } catch (err) {
        if (seq !== operationSeqRef.current) return;
        setDocuments([]);
        setPhase('idle');
        setError(err instanceof Error ? err.message : 'Failed to decrypt selected entries in RAM.');
      }
    },
    [closeActiveSession]
  );

  // Open/scope session when drawer opens with an initial entry; purge when closed.
  useEffect(() => {
    if (!open) {
      purgeLocalState('idle');
      return;
    }

    if (initialEntryId && vaultId) {
      void openOrReplaceSession(vaultId, [initialEntryId]);
    } else {
      purgeLocalState('idle');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, vaultId, initialEntryId]);

  // Always purge RAM session on unmount.
  useEffect(() => {
    return () => {
      operationSeqRef.current += 1;
      closeActiveSession();
    };
  }, [closeActiveSession]);

  // Purge local React state and main-process session on vault lock / suspend.
  useEffect(() => {
    if (!window.windowControl?.onPurgeVolatileState) return;
    const unsubscribe = window.windowControl.onPurgeVolatileState(() => {
      purgeLocalState('purged', 'RAM context purged on vault lock.');
    });
    return () => {
      if (typeof unsubscribe === 'function') unsubscribe();
    };
  }, [purgeLocalState]);

  // Subscribe to AI stream events for the active Q&A streamId.
  useEffect(() => {
    if (!window.ai?.onStreamEvent) return;
    const unsubscribe = window.ai.onStreamEvent((event) => {
      const currentStreamId = activeStreamIdRef.current;
      if (!currentStreamId || event.streamId !== currentStreamId) return;

      const msgId = activeAssistantMsgIdRef.current;

      if (event.type === 'chunk' && typeof event.chunk === 'string') {
        if (!msgId) return;
        setMessages((prev) =>
          prev.map((m) => (m.id === msgId ? { ...m, content: m.content + event.chunk } : m))
        );
        return;
      }

      if (event.type === 'done') {
        activeStreamIdRef.current = null;
        activeAssistantMsgIdRef.current = null;
        if (msgId) {
          setMessages((prev) =>
            prev.map((m) => (m.id === msgId ? { ...m, streaming: false } : m))
          );
        }
        setPhase('ready');
        return;
      }

      if (event.type === 'error') {
        activeStreamIdRef.current = null;
        activeAssistantMsgIdRef.current = null;
        if (msgId) {
          setMessages((prev) =>
            prev.map((m) => (m.id === msgId ? { ...m, streaming: false } : m))
          );
        }
        setPhase('ready');
        if (event.code !== 'ABORTED') {
          setError(event.error || 'Local AI inference failed.');
        }
      }
    });

    return () => {
      if (typeof unsubscribe === 'function') unsubscribe();
    };
  }, []);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView?.({ behavior: 'smooth' });
  }, [messages.length, phase]);

  const entryLookup = useMemo(() => {
    const map = new Map<string, DocQaSelectableEntry>();
    for (const entry of availableEntries) {
      map.set(entry.id, entry);
    }
    return map;
  }, [availableEntries]);

  const docLookup = useMemo(() => {
    const map = new Map<string, DocQaDocumentSummary>();
    for (const doc of documents) {
      map.set(doc.entryId, doc);
    }
    return map;
  }, [documents]);

  const addableEntries = useMemo(() => {
    const selectedSet = new Set(selectedIds);
    const needle = pickerFilter.trim().toLowerCase();
    return availableEntries.filter((entry) => {
      if (selectedSet.has(entry.id)) return false;
      if (!needle) return true;
      return entry.path.toLowerCase().includes(needle);
    });
  }, [availableEntries, selectedIds, pickerFilter]);

  const handleRemoveEntry = (entryId: string) => {
    const nextIds = selectedIds.filter((id) => id !== entryId);
    if (nextIds.length === 0) {
      purgeLocalState('purged', 'Selection cleared — RAM context purged.');
      return;
    }
    void openOrReplaceSession(vaultId, nextIds);
  };

  const handleAddEntry = (entryId: string) => {
    setPickerAnchor(null);
    setPickerFilter('');
    if (selectedIds.includes(entryId)) return;
    if (selectedIds.length >= DOC_QA_MAX_SELECTED) {
      setError(`You can attach up to ${DOC_QA_MAX_SELECTED} notes or PDFs at a time.`);
      return;
    }
    const nextIds = [...selectedIds, entryId];
    void openOrReplaceSession(vaultId, nextIds);
  };

  const handleClearPurge = () => {
    purgeLocalState('purged', 'Decrypted context, buffers, and chat history purged from RAM.');
  };

  const handleCancelStream = async () => {
    const streamId = activeStreamIdRef.current;
    const msgId = activeAssistantMsgIdRef.current;
    activeStreamIdRef.current = null;
    activeAssistantMsgIdRef.current = null;
    if (msgId) {
      setMessages((prev) =>
        prev.map((m) => (m.id === msgId ? { ...m, streaming: false } : m))
      );
    }
    setPhase('ready');
    if (streamId && window.ai?.docQaCancelStream) {
      await window.ai.docQaCancelStream(streamId).catch(() => undefined);
    }
  };

  const handleSubmitQuestion = async () => {
    const trimmed = question.trim();
    if (!trimmed || phase !== 'ready') return;
    const sessionId = sessionIdRef.current;
    if (!sessionId) {
      setError('No active RAM session. Select 1–5 notes or PDFs first.');
      return;
    }
    if (!window.ai?.docQaAskStream) {
      setError('Document Q&A streaming IPC is unavailable.');
      return;
    }

    const userMsg: DocQaDrawerMessage = {
      id: createMessageId(),
      role: 'user',
      content: trimmed,
    };
    const assistantMsgId = createMessageId();
    const assistantMsg: DocQaDrawerMessage = {
      id: assistantMsgId,
      role: 'assistant',
      content: '',
      streaming: true,
    };

    setQuestion('');
    setError(null);
    setStatusNotice(null);
    setMessages((prev) => [...prev, userMsg, assistantMsg]);
    setPhase('streaming');
    activeAssistantMsgIdRef.current = assistantMsgId;

    try {
      const { streamId } = await window.ai.docQaAskStream(sessionId, trimmed);
      // Guard if drawer was purged while awaiting stream start.
      if (activeAssistantMsgIdRef.current !== assistantMsgId) {
        if (window.ai.docQaCancelStream) {
          void window.ai.docQaCancelStream(streamId).catch(() => undefined);
        }
        return;
      }
      activeStreamIdRef.current = streamId;
    } catch (err) {
      activeStreamIdRef.current = null;
      activeAssistantMsgIdRef.current = null;
      setMessages((prev) => prev.filter((m) => m.id !== assistantMsgId));
      setPhase('ready');
      setError(err instanceof Error ? err.message : 'Failed to start local Document Q&A stream.');
    }
  };

  const handleMarkdownLinkClick = (event: React.MouseEvent<HTMLElement>) => {
    const target = event.target as HTMLElement | null;
    const anchor = target?.closest?.('a') as HTMLAnchorElement | null;
    if (!anchor) return;
    event.preventDefault();
    const href = anchor.getAttribute('href');
    if (!href || !isSafeHttpsUrl(href)) {
      return;
    }
    if (window.windowControl?.openExternal) {
      window.windowControl.openExternal(href).catch(() => undefined);
    }
  };

  const handleClose = () => {
    purgeLocalState('idle');
    onClose();
  };

  const canAsk = phase === 'ready' && documents.length > 0 && question.trim().length > 0;
  const isAtMaxEntries = selectedIds.length >= DOC_QA_MAX_SELECTED;

  return (
    <Drawer
      anchor="right"
      open={open}
      onClose={handleClose}
      data-testid="doc-qa-drawer"
      PaperProps={{
        sx: {
          width: { xs: '100%', sm: 460 },
          maxWidth: '100vw',
          backgroundColor: 'var(--color-surface)',
          borderLeft: '1px solid var(--color-surface-variant)',
          display: 'flex',
          flexDirection: 'column',
        },
      }}
    >
      {/* Header */}
      <Box
        sx={{
          px: 2,
          py: 1.5,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: '1px solid var(--color-surface-variant)',
          gap: 1,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 0 }}>
          <ShieldIcon sx={{ fontSize: 18, color: 'var(--color-primary)' }} />
          <Box sx={{ minWidth: 0 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 700, lineHeight: 1.2 }}>
              Document Q&amp;A
            </Typography>
            <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
              RAM-only · Local Tier-1 (cloud blocked)
            </Typography>
          </Box>
        </Box>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
          <Tooltip title="Immediately purge decrypted context and chat history from RAM">
            <Button
              size="small"
              color="warning"
              variant="outlined"
              startIcon={<DeleteSweepIcon fontSize="small" />}
              onClick={handleClearPurge}
              data-testid="doc-qa-purge-btn"
              sx={{ textTransform: 'none', whiteSpace: 'nowrap' }}
            >
              Purge RAM
            </Button>
          </Tooltip>
          <IconButton
            size="small"
            aria-label="Close Document Q&A drawer"
            onClick={handleClose}
            data-testid="doc-qa-close-btn"
          >
            <CloseIcon fontSize="small" />
          </IconButton>
        </Box>
      </Box>

      {/* Scoped Entry Chips + Explicit Picker */}
      <Box
        sx={{
          px: 2,
          py: 1.5,
          borderBottom: '1px solid var(--color-surface-variant)',
          display: 'flex',
          flexDirection: 'column',
          gap: 1,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
            Selected Context ({selectedIds.length} / {DOC_QA_MAX_SELECTED})
          </Typography>
          <Button
            size="small"
            variant="text"
            startIcon={<AddIcon fontSize="small" />}
            disabled={isAtMaxEntries || phase === 'decrypting'}
            onClick={(e) => setPickerAnchor(e.currentTarget)}
            data-testid="doc-qa-add-entry-btn"
            sx={{ textTransform: 'none', minWidth: 'max-content' }}
          >
            + Add note/PDF
          </Button>
        </Box>

        <Box
          sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}
          data-testid="doc-qa-selected-chips"
        >
          {selectedIds.length === 0 ? (
            <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontStyle: 'italic' }}>
              No entries selected. Choose 1–5 Markdown notes or PDFs to query strictly in RAM.
            </Typography>
          ) : (
            selectedIds.map((id) => {
              const doc = docLookup.get(id);
              const opt = entryLookup.get(id);
              const label = doc?.label || (opt ? getEntryShortLabel(opt.path) : getEntryShortLabel(id));
              const isPdf = doc ? doc.kind === 'pdf' : isPdfPath(opt?.path || id, opt?.kind);
              return (
                <Chip
                  key={id}
                  size="small"
                  icon={
                    isPdf ? (
                      <PictureAsPdfIcon sx={{ fontSize: 14 }} />
                    ) : (
                      <DescriptionIcon sx={{ fontSize: 14 }} />
                    )
                  }
                  label={label}
                  onDelete={() => handleRemoveEntry(id)}
                  variant="outlined"
                  data-testid={`doc-qa-chip-${id}`}
                />
              );
            })
          )}
        </Box>
      </Box>

      {/* Explicit Entry Picker Popover */}
      <Popover
        open={Boolean(pickerAnchor)}
        anchorEl={pickerAnchor}
        onClose={() => {
          setPickerAnchor(null);
          setPickerFilter('');
        }}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
        transformOrigin={{ vertical: 'top', horizontal: 'right' }}
        PaperProps={{
          sx: {
            width: 320,
            maxHeight: 340,
            display: 'flex',
            flexDirection: 'column',
            p: 1,
          },
        }}
        data-testid="doc-qa-entry-picker"
      >
        <TextField
          size="small"
          fullWidth
          autoFocus
          placeholder="Filter notes or PDFs..."
          value={pickerFilter}
          onChange={(e) => setPickerFilter(e.target.value)}
          InputProps={{
            startAdornment: (
              <InputAdornment position="start">
                <SearchIcon fontSize="small" />
              </InputAdornment>
            ),
          }}
          sx={{ mb: 1 }}
        />
        <List dense sx={{ overflowY: 'auto', flex: 1 }}>
          {addableEntries.length === 0 ? (
            <Typography
              variant="caption"
              sx={{ display: 'block', px: 1.5, py: 2, color: 'var(--color-outline)', textAlign: 'center' }}
            >
              No matching notes or PDFs available.
            </Typography>
          ) : (
            addableEntries.map((entry) => {
              const pdf = isPdfPath(entry.path, entry.kind);
              return (
                <ListItemButton
                  key={entry.id}
                  onClick={() => handleAddEntry(entry.id)}
                  data-testid={`doc-qa-picker-item-${entry.id}`}
                  sx={{ borderRadius: '6px' }}
                >
                  <ListItemIcon sx={{ minWidth: 28 }}>
                    {pdf ? (
                      <PictureAsPdfIcon fontSize="small" color="error" />
                    ) : (
                      <DescriptionIcon fontSize="small" color="primary" />
                    )}
                  </ListItemIcon>
                  <ListItemText
                    primary={getEntryShortLabel(entry.path)}
                    secondary={entry.path}
                    primaryTypographyProps={{ variant: 'body2', noWrap: true }}
                    secondaryTypographyProps={{ variant: 'caption', noWrap: true }}
                  />
                </ListItemButton>
              );
            })
          )}
        </List>
      </Popover>

      {/* Body / Conversation */}
      <Box
        sx={{
          flex: 1,
          overflowY: 'auto',
          px: 2,
          py: 1.5,
          display: 'flex',
          flexDirection: 'column',
          gap: 1.5,
        }}
      >
        {statusNotice && (
          <Alert
            severity="info"
            onClose={() => setStatusNotice(null)}
            data-testid="doc-qa-status-notice"
          >
            {statusNotice}
          </Alert>
        )}

        {error && (
          <Alert
            severity="error"
            onClose={() => setError(null)}
            data-testid="doc-qa-error"
          >
            {error}
          </Alert>
        )}

        {phase === 'decrypting' && (
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              gap: 1.5,
              py: 2,
              px: 1.5,
              borderRadius: '10px',
              border: '1px solid var(--color-surface-variant)',
            }}
            data-testid="doc-qa-decrypting"
          >
            <VoidSingularity
              variant="gravitational-pull"
              size={28}
              speed="crisp"
              isDarkMode={isDarkMode}
              label="Decrypting selected documents in volatile RAM"
            />
            <Typography variant="body2" sx={{ color: 'var(--color-outline)' }}>
              Decrypting &amp; extracting in volatile RAM…
            </Typography>
          </Box>
        )}

        {messages.length === 0 && phase === 'ready' && (
          <Box
            sx={{
              py: 4,
              px: 2,
              textAlign: 'center',
              color: 'var(--color-outline)',
            }}
          >
            <Typography variant="body2" sx={{ fontWeight: 600, mb: 0.5 }}>
              Ready to answer locally
            </Typography>
            <Typography variant="caption">
              Only the {documents.length} selected {documents.length === 1 ? 'entry is' : 'entries are'} decrypted in RAM.
              Zero files are written to disk, and cloud providers are strictly blocked.
            </Typography>
          </Box>
        )}

        {messages.map((msg) => (
          <Box
            key={msg.id}
            sx={{
              alignSelf: msg.role === 'user' ? 'flex-end' : 'flex-start',
              maxWidth: '92%',
              borderRadius: '12px',
              px: 1.5,
              py: 1,
              backgroundColor:
                msg.role === 'user'
                  ? 'rgba(103, 80, 164, 0.16)'
                  : 'rgba(255, 255, 255, 0.04)',
              border: '1px solid var(--color-surface-variant)',
            }}
            data-testid={`doc-qa-msg-${msg.role}`}
          >
            {msg.role === 'user' ? (
              <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap' }}>
                {msg.content}
              </Typography>
            ) : (
              <Box
                className="markdown-body doc-qa-markdown"
                onClick={handleMarkdownLinkClick}
                sx={{ fontSize: '13px', lineHeight: 1.55 }}
                dangerouslySetInnerHTML={{
                  __html: renderSafeMarkdown(msg.content || '', { httpsOnly: true }),
                }}
              />
            )}
          </Box>
        ))}

        {phase === 'streaming' && (
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1.5,
              py: 1,
              px: 1.5,
              borderRadius: '10px',
              border: '1px solid var(--color-surface-variant)',
            }}
            data-testid="doc-qa-streaming"
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <VoidSingularity
                variant="aurora-tide"
                size={24}
                speed="crisp"
                isDarkMode={isDarkMode}
                label="Streaming local answer"
              />
              <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                Streaming local answer…
              </Typography>
            </Box>
            <Button
              size="small"
              color="error"
              variant="outlined"
              startIcon={<StopCircleIcon fontSize="small" />}
              onClick={handleCancelStream}
              data-testid="doc-qa-stop-btn"
              sx={{ textTransform: 'none' }}
            >
              Stop
            </Button>
          </Box>
        )}

        <div ref={messagesEndRef} />
      </Box>

      <Divider />

      {/* Composer */}
      <Box sx={{ p: 1.5, display: 'flex', gap: 1, alignItems: 'flex-end' }}>
        <TextField
          fullWidth
          multiline
          maxRows={4}
          size="small"
          placeholder={
            documents.length === 0
              ? 'Select a note or PDF above first…'
              : 'Ask about the selected document(s)…'
          }
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              void handleSubmitQuestion();
            }
          }}
          disabled={phase !== 'ready' || documents.length === 0}
          data-testid="doc-qa-input"
        />
        {phase === 'streaming' ? (
          <IconButton
            color="error"
            aria-label="Stop streaming"
            onClick={handleCancelStream}
          >
            <StopCircleIcon />
          </IconButton>
        ) : (
          <IconButton
            color="primary"
            aria-label="Ask local AI"
            disabled={!canAsk}
            onClick={() => void handleSubmitQuestion()}
            data-testid="doc-qa-send-btn"
          >
            <SendIcon />
          </IconButton>
        )}
      </Box>
    </Drawer>
  );
}
