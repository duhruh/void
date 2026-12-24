import { useEffect, useState } from 'react';
import {
  Box,
  Button,
  Chip,
  IconButton,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material';
import AddIcon from '@mui/icons-material/AddOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutlineOutlined';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import MemoryOutlinedIcon from '@mui/icons-material/MemoryOutlined';
import CheckIcon from '@mui/icons-material/CheckOutlined';
import type { IngestedEntryDraft } from '../../main/core/ai/types';
import type { IngestParseSource } from '../../main/core/ai/ingestionService';
import { VoidSingularity } from './motion';

const ENTRY_TYPES: Array<{ value: IngestedEntryDraft['type']; label: string }> = [
  { value: 'login', label: 'Login' },
  { value: 'api_credential', label: 'API Credential' },
  { value: 'key', label: 'Key' },
  { value: 'note', label: 'Note' },
];

const WARNING_LABELS: Record<string, string> = {
  duplicate_domain_detected: 'duplicate_domain_detected',
  contains_recovery_codes: 'contains_recovery_codes',
  contains_private_key: 'contains_private_key',
  contains_totp_seed: 'contains_totp_seed',
};

const OTPAUTH_URI_RE = /\botpauth:\/\/(?:totp|hotp)\/[^\s"'<>)\]]+/i;
const PEM_KEY_RE =
  /-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK|OPENSSH PRIVATE KEY)-----/i;
const AGE_SECRET_KEY_RE = /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/i;
const ENV_LINE_RE = /^(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=\s*(.+)$/;
const API_TOKEN_VALUE_RE =
  /\b(?:sk-[a-zA-Z0-9_-]{16,}|gh[pousr]_[a-zA-Z0-9]{16,}|github_pat_[a-zA-Z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{16,}|AIza[0-9A-Za-z_-]{20,}|glpat-[a-zA-Z0-9_-]{16,})\b/;
const RECOVERY_KEYWORDS_RE =
  /\b(?:recovery\s+codes?|backup\s+codes?|emergency\s+codes?|one[- ]time\s+codes?|scratch\s+codes?|2fa\s+backup|mfa\s+backup)\b/i;
const RECOVERY_CODE_LINE_RE =
  /^\s*(?:[-*•]|\d+[.)])?\s*[A-Za-z0-9]{4,6}[- ][A-Za-z0-9]{4,6}(?:[- ][A-Za-z0-9]{4,6}){0,2}\s*$/;
const WIFI_KEYWORDS_RE = /\b(?:ssid|wi[- ]?fi|wpa[23]?|router|network\s+name|wireless\s+key)\b/i;
const HTTP_URL_RE = /\bhttps?:\/\/[^\s"'<>)\]]+/i;
const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\b/;

/**
 * Browser-safe heuristic matching main-process `isUnstructuredPaste` so QuickAccess
 * keeps single-line secret searches instantaneous while routing unstructured pastes
 * to the local-only ingestion flow.
 */
export function isUnstructuredPasteInput(text: string): boolean {
  if (typeof text !== 'string') return false;
  const normalized = text.replace(/\r\n?/g, '\n').trim();
  if (!normalized) return false;

  const lines = normalized
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

  if (lines.length === 1) {
    const line = lines[0];
    if (line.startsWith('/')) return false;
    if (OTPAUTH_URI_RE.test(line)) return true;
    if (PEM_KEY_RE.test(line) || AGE_SECRET_KEY_RE.test(line)) return true;
    if (API_TOKEN_VALUE_RE.test(line)) return true;
    if (line.startsWith('{') && line.endsWith('}')) {
      try {
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const keys = Object.keys(parsed).map((k) => k.toLowerCase());
          if (
            keys.some((k) =>
              [
                'private_key',
                'client_email',
                'client_secret',
                'api_key',
                'apikey',
                'access_token',
                'refresh_token',
                'password',
                'secret',
                'token',
                'type',
              ].includes(k)
            )
          ) {
            return true;
          }
        }
      } catch {
        // Not JSON
      }
    }
    const envMatch = line.match(ENV_LINE_RE);
    if (envMatch && envMatch[2].trim().replace(/^["']|["']$/g, '').length >= 4) {
      return true;
    }
    if (line.length >= 180 && (line.includes('=') || line.includes(':') || line.includes('@'))) {
      return true;
    }
    return false;
  }

  if (lines.length >= 3) return true;
  if (normalized.length >= 48) return true;
  if (OTPAUTH_URI_RE.test(normalized)) return true;
  if (PEM_KEY_RE.test(normalized) || AGE_SECRET_KEY_RE.test(normalized)) return true;
  if (RECOVERY_KEYWORDS_RE.test(normalized)) return true;
  if (lines.filter((l) => RECOVERY_CODE_LINE_RE.test(l)).length >= 4) return true;
  if (WIFI_KEYWORDS_RE.test(normalized)) return true;
  if (lines.some((l) => ENV_LINE_RE.test(l))) return true;
  if (normalized.includes('{') && normalized.includes('}')) return true;
  if (lines.some((l) => /[:=]\s*\S+/.test(l))) return true;
  if (EMAIL_RE.test(normalized) || HTTP_URL_RE.test(normalized)) return true;

  return false;
}

export interface IngestDraftCardProps {
  draft: IngestedEntryDraft | null;
  source?: IngestParseSource;
  isParsing?: boolean;
  isSaving?: boolean;
  isDarkMode?: boolean;
  error?: string;
  onApprove: (editedDraft: IngestedEntryDraft) => void | Promise<void>;
  onCancel: () => void | Promise<void>;
}

interface MetadataRow {
  id: number;
  key: string;
  value: string;
}

function toMetadataRows(metadata: Record<string, string>): MetadataRow[] {
  return Object.entries(metadata || {}).map(([key, value], index) => ({
    id: index + 1,
    key,
    value,
  }));
}

function fromMetadataRows(rows: MetadataRow[]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const row of rows) {
    const cleanKey = row.key.trim();
    if (!cleanKey) continue;
    result[cleanKey] = row.value;
  }
  return result;
}

function isTotpKey(key: string): boolean {
  const lower = key.trim().toLowerCase();
  return lower === 'totp' || lower === 'totpuri' || lower === 'otp';
}

function isExpirationKey(key: string): boolean {
  return /(?:expir|valid_until|renewal)/i.test(key.trim());
}

export default function IngestDraftCard({
  draft,
  source = 'heuristic',
  isParsing = false,
  isSaving = false,
  isDarkMode = true,
  error = '',
  onApprove,
  onCancel,
}: IngestDraftCardProps) {
  const [path, setPath] = useState(draft?.path ?? '');
  const [type, setType] = useState<IngestedEntryDraft['type']>(draft?.type ?? 'note');
  const [tags, setTags] = useState<string[]>(draft?.tags ? [...draft.tags] : []);
  const [tagInput, setTagInput] = useState('');
  const [metaRows, setMetaRows] = useState<MetadataRow[]>(() =>
    draft ? toMetadataRows(draft.metadata) : []
  );
  const [nextRowId, setNextRowId] = useState(() =>
    draft ? Object.keys(draft.metadata || {}).length + 1 : 1
  );
  const [body, setBody] = useState(draft?.body ?? '');

  useEffect(() => {
    if (!draft) return;
    setPath(draft.path);
    setType(draft.type);
    setTags([...draft.tags]);
    setTagInput('');
    const rows = toMetadataRows(draft.metadata);
    setMetaRows(rows);
    setNextRowId(rows.length + 1);
    setBody(draft.body);
  }, [draft]);

  if (isParsing) {
    return (
      <Box
        role="status"
        aria-label="Parsing pasted content locally"
        sx={{
          p: 3,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          gap: 1.5,
          borderRadius: '16px',
          border: '1px solid var(--glass-border)',
          backgroundColor: 'rgba(103, 80, 164, 0.06)',
        }}
      >
        <VoidSingularity
          variant="gravitational-pull"
          size={44}
          isDarkMode={isDarkMode}
          label="Parsing locally in volatile RAM"
        />
        <Typography variant="body2" sx={{ fontWeight: 600, color: 'var(--color-on-surface)' }}>
          Parsing locally in volatile RAM...
        </Typography>
        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
          Strictly on-device (Tier-1 local only · zero cloud egress)
        </Typography>
        <Button
          size="small"
          variant="outlined"
          onClick={() => void onCancel()}
          sx={{ mt: 0.5, textTransform: 'none', borderRadius: '8px' }}
        >
          Cancel
        </Button>
      </Box>
    );
  }

  if (!draft) {
    return error ? (
      <Box
        role="alert"
        sx={{
          p: 2,
          borderRadius: '14px',
          border: '1px solid rgba(186, 26, 26, 0.4)',
          backgroundColor: 'rgba(186, 26, 26, 0.1)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 1.5,
        }}
      >
        <Typography variant="caption" sx={{ color: '#ff6b6b', fontWeight: 500 }}>
          {error}
        </Typography>
        <Button
          size="small"
          variant="outlined"
          onClick={() => void onCancel()}
          sx={{ textTransform: 'none', borderRadius: '8px', flexShrink: 0 }}
        >
          Cancel
        </Button>
      </Box>
    ) : null;
  }

  const confidencePercent = Math.round(Math.max(0, Math.min(1, draft.confidence)) * 100);
  const sourceLabel = source === 'local-llm' ? 'Local LLM' : 'Local Heuristic';
  const canApprove = Boolean(path.trim()) && !isSaving;

  const handleAddTag = () => {
    const clean = tagInput
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-');
    if (!clean) return;
    if (!tags.includes(clean)) {
      setTags((prev) => [...prev, clean]);
    }
    setTagInput('');
  };

  const handleRemoveTag = (target: string) => {
    setTags((prev) => prev.filter((t) => t !== target));
  };

  const handleMetaChange = (rowId: number, field: 'key' | 'value', nextValue: string) => {
    setMetaRows((prev) =>
      prev.map((row) => (row.id === rowId ? { ...row, [field]: nextValue } : row))
    );
  };

  const handleAddMetaRow = () => {
    const id = nextRowId;
    setNextRowId(id + 1);
    setMetaRows((prev) => [...prev, { id, key: '', value: '' }]);
  };

  const handleRemoveMetaRow = (rowId: number) => {
    setMetaRows((prev) => prev.filter((row) => row.id !== rowId));
  };

  const handleApproveClick = () => {
    if (!canApprove) return;
    const editedDraft: IngestedEntryDraft = {
      path: path.trim(),
      type,
      tags: [...tags],
      metadata: fromMetadataRows(metaRows),
      body,
      confidence: draft.confidence,
      warnings: [...draft.warnings],
    };
    void onApprove(editedDraft);
  };

  return (
    <Box
      role="region"
      aria-label="Ingest entry draft preview"
      sx={{
        display: 'flex',
        flexDirection: 'column',
        gap: 1.5,
        p: 2,
        borderRadius: '16px',
        border: '1px solid var(--glass-border)',
        backgroundColor: 'rgba(103, 80, 164, 0.05)',
      }}
    >
      {/* Header: title, source badge, confidence badge */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 1,
          flexWrap: 'wrap',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
          <ShieldOutlinedIcon sx={{ fontSize: 18, color: 'var(--color-primary)' }} />
          <Typography variant="subtitle2" sx={{ fontWeight: 700, fontSize: '0.88rem' }}>
            Review Ingested Draft
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
          <Chip
            size="small"
            icon={
              source === 'local-llm' ? (
                <AutoAwesomeOutlinedIcon sx={{ fontSize: '14px !important' }} />
              ) : (
                <MemoryOutlinedIcon sx={{ fontSize: '14px !important' }} />
              )
            }
            label={sourceLabel}
            color={source === 'local-llm' ? 'primary' : 'default'}
            variant="outlined"
            sx={{ height: 22, fontSize: '0.72rem', fontWeight: 600 }}
          />
          <Chip
            size="small"
            label={`${confidencePercent}% confidence`}
            variant="outlined"
            color={
              confidencePercent >= 80
                ? 'success'
                : confidencePercent >= 60
                ? 'warning'
                : 'default'
            }
            sx={{ height: 22, fontSize: '0.72rem', fontWeight: 600 }}
          />
          <IconButton
            size="small"
            aria-label="Close draft"
            onClick={() => void onCancel()}
            sx={{ p: 0.25 }}
          >
            <CloseIcon sx={{ fontSize: 16 }} />
          </IconButton>
        </Box>
      </Box>

      {/* Warning Chips */}
      {draft.warnings.length > 0 && (
        <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
          {draft.warnings.map((warning) => (
            <Chip
              key={warning}
              size="small"
              icon={<WarningAmberIcon sx={{ fontSize: '14px !important' }} />}
              label={WARNING_LABELS[warning] ?? warning}
              sx={{
                height: 22,
                fontSize: '0.7rem',
                fontWeight: 600,
                backgroundColor: 'rgba(245, 158, 11, 0.16)',
                color: '#f59e0b',
                border: '1px solid rgba(245, 158, 11, 0.4)',
                '& .MuiChip-icon': { color: '#f59e0b' },
              }}
            />
          ))}
        </Box>
      )}

      {/* Path & Type */}
      <Box sx={{ display: 'flex', gap: 1.25, flexWrap: 'wrap' }}>
        <TextField
          size="small"
          label="Suggested path"
          value={path}
          onChange={(e) => setPath(e.target.value)}
          sx={{ flex: 2, minWidth: 180 }}
          InputLabelProps={{ shrink: true }}
        />
        <TextField
          select
          size="small"
          label="Entry type"
          value={type}
          onChange={(e) => setType(e.target.value as IngestedEntryDraft['type'])}
          sx={{ flex: 1, minWidth: 130 }}
          InputLabelProps={{ shrink: true }}
        >
          {ENTRY_TYPES.map((option) => (
            <MenuItem key={option.value} value={option.value}>
              {option.label}
            </MenuItem>
          ))}
        </TextField>
      </Box>

      {/* Tags (editable chips) */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
        <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-on-surface-variant)' }}>
          Tags
        </Typography>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
          {tags.map((tag) => (
            <Chip
              key={tag}
              size="small"
              label={tag}
              onDelete={() => handleRemoveTag(tag)}
              sx={{ height: 24, fontSize: '0.72rem' }}
            />
          ))}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            <TextField
              size="small"
              placeholder="Add tag..."
              value={tagInput}
              onChange={(e) => setTagInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  handleAddTag();
                }
              }}
              inputProps={{ 'aria-label': 'New tag' }}
              sx={{
                width: 118,
                '& .MuiInputBase-input': { py: '4px', px: '8px', fontSize: '0.76rem' },
              }}
            />
            <IconButton
              size="small"
              aria-label="Add tag"
              onClick={handleAddTag}
              sx={{ p: 0.4 }}
            >
              <AddIcon sx={{ fontSize: 16 }} />
            </IconButton>
          </Box>
        </Box>
      </Box>

      {/* Metadata key-values (including TOTP URI & expiration date when present) */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <Typography
            variant="caption"
            sx={{ fontWeight: 600, color: 'var(--color-on-surface-variant)' }}
          >
            Metadata
          </Typography>
          <Button
            size="small"
            startIcon={<AddIcon sx={{ fontSize: '14px !important' }} />}
            onClick={handleAddMetaRow}
            sx={{
              textTransform: 'none',
              fontSize: '0.72rem',
              py: 0,
              px: 0.75,
              minHeight: 24,
            }}
          >
            Add field
          </Button>
        </Box>

        {metaRows.length === 0 ? (
          <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontStyle: 'italic' }}>
            No extracted metadata fields.
          </Typography>
        ) : (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
            {metaRows.map((row) => {
              const totpField = isTotpKey(row.key);
              const expField = isExpirationKey(row.key);
              return (
                <Box key={row.id} sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                  <TextField
                    size="small"
                    placeholder="key"
                    value={row.key}
                    onChange={(e) => handleMetaChange(row.id, 'key', e.target.value)}
                    inputProps={{ 'aria-label': `Metadata key ${row.key || row.id}` }}
                    sx={{
                      width: 132,
                      flexShrink: 0,
                      '& .MuiInputBase-input': {
                        py: '5px',
                        px: '8px',
                        fontSize: '0.76rem',
                        fontFamily: 'var(--font-mono)',
                      },
                    }}
                  />
                  <TextField
                    size="small"
                    placeholder="value"
                    value={row.value}
                    onChange={(e) => handleMetaChange(row.id, 'value', e.target.value)}
                    inputProps={{
                      'aria-label': `Metadata value ${row.key || row.id}`,
                    }}
                    sx={{
                      flex: 1,
                      '& .MuiInputBase-input': {
                        py: '5px',
                        px: '8px',
                        fontSize: '0.76rem',
                        fontFamily: totpField || expField ? 'var(--font-mono)' : undefined,
                      },
                    }}
                  />
                  {totpField && (
                    <Chip
                      size="small"
                      label="TOTP"
                      color="primary"
                      variant="outlined"
                      sx={{ height: 20, fontSize: '0.65rem', flexShrink: 0 }}
                    />
                  )}
                  {expField && (
                    <Chip
                      size="small"
                      label="EXP"
                      color="warning"
                      variant="outlined"
                      sx={{ height: 20, fontSize: '0.65rem', flexShrink: 0 }}
                    />
                  )}
                  <IconButton
                    size="small"
                    aria-label={`Remove metadata ${row.key || row.id}`}
                    onClick={() => handleRemoveMetaRow(row.id)}
                    sx={{ p: 0.35 }}
                  >
                    <DeleteOutlineIcon sx={{ fontSize: 16 }} />
                  </IconButton>
                </Box>
              );
            })}
          </Box>
        )}
      </Box>

      {/* Body */}
      <TextField
        size="small"
        label="Body"
        multiline
        minRows={3}
        maxRows={7}
        value={body}
        onChange={(e) => setBody(e.target.value)}
        InputLabelProps={{ shrink: true }}
        inputProps={{
          style: { fontFamily: 'var(--font-mono)', fontSize: '0.76rem' },
        }}
      />

      {error && (
        <Typography variant="caption" role="alert" sx={{ color: '#ff6b6b', fontWeight: 500 }}>
          {error}
        </Typography>
      )}

      {/* Footer Actions */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 1,
          pt: 0.5,
        }}
      >
        <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontSize: '0.7rem' }}>
          Raw paste buffer zeroizes on Approve or Cancel
        </Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button
            size="small"
            variant="outlined"
            onClick={() => void onCancel()}
            disabled={isSaving}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
          >
            Cancel
          </Button>
          <Button
            size="small"
            variant="contained"
            startIcon={<CheckIcon sx={{ fontSize: '15px !important' }} />}
            onClick={handleApproveClick}
            disabled={!canApprove}
            sx={{ textTransform: 'none', borderRadius: '8px', boxShadow: 'none' }}
          >
            {isSaving ? 'Saving...' : 'Approve & Save'}
          </Button>
        </Box>
      </Box>
    </Box>
  );
}
