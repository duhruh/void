import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Collapse,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  IconButton,
  InputAdornment,
  Paper,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import SearchIcon from '@mui/icons-material/SearchOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import DownloadIcon from '@mui/icons-material/FileDownloadOutlined';
import RotateIcon from '@mui/icons-material/LoopOutlined';
import VerifiedIcon from '@mui/icons-material/VerifiedUserOutlined';
import WarningIcon from '@mui/icons-material/GppBadOutlined';
import FingerprintIcon from '@mui/icons-material/FingerprintOutlined';
import ClearIcon from '@mui/icons-material/ClearOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import KeyboardArrowDownIcon from '@mui/icons-material/KeyboardArrowDownOutlined';
import KeyboardArrowRightIcon from '@mui/icons-material/KeyboardArrowRightOutlined';
import type {
  AuditChainVerificationResult,
  AuditDecision,
  AuditEventType,
  AuditLogEntry,
  AuditQueryFilter,
  AuditStats,
} from '../../main/gatekeeper/auditLog';

const EVENT_TYPE_OPTIONS: Array<{ value: '' | AuditEventType; label: string }> = [
  { value: '', label: 'All Events' },
  { value: 'vault_read', label: 'Vault Read' },
  { value: 'vault_write', label: 'Vault Write' },
  { value: 'clipboard_copy', label: 'Clipboard Copy' },
  { value: 'gatekeeper_prompt', label: 'Gatekeeper Prompt' },
  { value: 'broker_request', label: 'Broker Request' },
  { value: 'broker_lease', label: 'Broker Lease' },
  { value: 'policy_deny', label: 'Policy Deny' },
  { value: 'void_drop_create', label: 'Void Drop Create' },
  { value: 'void_drop_consume', label: 'Void Drop Consume' },
  { value: 'void_drop_expire', label: 'Void Drop Expire' },
  { value: 'firewall_intercept', label: 'Firewall Intercept' },
];

const DECISION_OPTIONS: Array<{ value: '' | AuditDecision; label: string }> = [
  { value: '', label: 'All Decisions' },
  { value: 'approved', label: 'Approved' },
  { value: 'approved_once', label: 'Approved Once' },
  { value: 'denied', label: 'Denied' },
  { value: 'timeout', label: 'Timeout' },
  { value: 'error', label: 'Error' },
  { value: 'redacted', label: 'Redacted' },
  { value: 'swapped', label: 'Swapped Handle' },
  { value: 'allowed_once', label: 'Allowed Once' },
  { value: 'allowlisted', label: 'Allowlisted' },
];

const EVENT_TYPE_LABELS: Record<AuditEventType, string> = {
  vault_read: 'Vault Read',
  vault_write: 'Vault Write',
  clipboard_copy: 'Clipboard Copy',
  gatekeeper_prompt: 'Gatekeeper Prompt',
  broker_request: 'Broker Request',
  broker_lease: 'Broker Lease',
  policy_deny: 'Policy Deny',
  void_drop_create: 'Void Drop Create',
  void_drop_consume: 'Void Drop Consume',
  void_drop_expire: 'Void Drop Expire',
  firewall_intercept: 'Firewall Intercept',
};

const DECISION_LABELS: Record<AuditDecision, string> = {
  approved: 'Approved',
  approved_once: 'Approved Once',
  denied: 'Denied',
  timeout: 'Timeout',
  error: 'Error',
  redacted: 'Redacted',
  swapped: 'Swapped Handle',
  allowed_once: 'Allowed Once',
  allowlisted: 'Allowlisted',
};

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTimestamp(iso: string | null): string {
  if (!iso) return 'Never';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString();
}

function getEventChipColor(
  eventType: AuditEventType
): 'default' | 'primary' | 'secondary' | 'info' | 'warning' | 'error' | 'success' {
  switch (eventType) {
    case 'policy_deny':
      return 'error';
    case 'vault_write':
      return 'warning';
    case 'clipboard_copy':
      return 'secondary';
    case 'gatekeeper_prompt':
      return 'info';
    case 'broker_request':
    case 'broker_lease':
      return 'primary';
    case 'void_drop_create':
      return 'info';
    case 'void_drop_consume':
      return 'success';
    case 'void_drop_expire':
    case 'firewall_intercept':
      return 'warning';
    case 'vault_read':
    default:
      return 'default';
  }
}

function getDecisionChipColor(
  decision: AuditDecision
): 'default' | 'success' | 'warning' | 'error' | 'info' {
  switch (decision) {
    case 'approved':
    case 'redacted':
      return 'success';
    case 'approved_once':
    case 'swapped':
      return 'info';
    case 'timeout':
    case 'allowed_once':
    case 'allowlisted':
      return 'warning';
    case 'denied':
    case 'error':
      return 'error';
    default:
      return 'default';
  }
}

export interface GroupedAuditRow {
  id: string;
  primary: AuditLogEntry;
  children: AuditLogEntry[];
  label: string;
  touchVerified: boolean;
  touchTooltip: string;
}

function buildTouchTooltip(entries: AuditLogEntry[]): string {
  const touched = entries.find((e) => e.touchVerified);
  if (!touched) return 'No hardware touch required for this action';
  const source = touched.metadata?.touchSource;
  const policy = touched.metadata?.touchPolicy;
  if (source === 'yubikey-openpgp') {
    return policy
      ? `Hardware YubiKey touch (OpenPGP dec: ${policy})`
      : 'Hardware YubiKey touch (OpenPGP)';
  }
  return 'Verified via Gatekeeper hardware touch';
}

/**
 * Groups closely related atomic audit entries (newest-first) so a single user action
 * such as Quick Access copy (`pinentry://getpin` + `vault_read` + `clipboard_copy`)
 * renders as one readable expandable row while keeping the underlying hash chain untouched.
 */
export function groupAuditEntries(entries: AuditLogEntry[]): GroupedAuditRow[] {
  const used = new Set<string>();
  const rows: GroupedAuditRow[] = [];

  // Index correlationIds first
  const byCorrelation = new Map<string, AuditLogEntry[]>();
  for (const entry of entries) {
    const cid = typeof entry.metadata?.correlationId === 'string' ? entry.metadata.correlationId : '';
    if (!cid) continue;
    const list = byCorrelation.get(cid);
    if (list) list.push(entry);
    else byCorrelation.set(cid, [entry]);
  }

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (used.has(entry.eventId)) continue;

    const group: AuditLogEntry[] = [entry];
    used.add(entry.eventId);

    const cid = typeof entry.metadata?.correlationId === 'string' ? entry.metadata.correlationId : '';
    if (cid) {
      for (const peer of byCorrelation.get(cid) || []) {
        if (!used.has(peer.eventId)) {
          group.push(peer);
          used.add(peer.eventId);
        }
      }
    }

    const entryMs = Date.parse(entry.timestamp);
    // Attach matching vault_read immediately preceding a clipboard_copy (same target + caller within 5s)
    if (entry.eventType === 'clipboard_copy') {
      for (let j = i + 1; j < entries.length; j++) {
        const cand = entries[j];
        if (used.has(cand.eventId)) continue;
        const candMs = Date.parse(cand.timestamp);
        if (!Number.isNaN(entryMs) && !Number.isNaN(candMs) && entryMs - candMs > 5_000) break;
        if (
          cand.eventType === 'vault_read' &&
          cand.targetHandle === entry.targetHandle &&
          cand.caller.id === entry.caller.id
        ) {
          group.push(cand);
          used.add(cand.eventId);
          break;
        }
      }
    }

    // Attach immediately preceding pinentry://getpin prompt within 15s of a vault_read in this group
    const vaultRead = group.find((e) => e.eventType === 'vault_read');
    if (vaultRead) {
      const readMs = Date.parse(vaultRead.timestamp);
      const readIdx = entries.indexOf(vaultRead);
      for (let j = readIdx + 1; j < entries.length; j++) {
        const cand = entries[j];
        if (used.has(cand.eventId)) continue;
        const candMs = Date.parse(cand.timestamp);
        if (!Number.isNaN(readMs) && !Number.isNaN(candMs) && readMs - candMs > 15_000) break;
        if (
          cand.eventType === 'gatekeeper_prompt' &&
          cand.targetHandle === 'pinentry://getpin'
        ) {
          group.push(cand);
          used.add(cand.eventId);
          break;
        }
      }
    }

    const hasCopy = group.some((e) => e.eventType === 'clipboard_copy');
    const hasRead = group.some((e) => e.eventType === 'vault_read');
    const hasPin = group.some(
      (e) => e.eventType === 'gatekeeper_prompt' && e.targetHandle === 'pinentry://getpin'
    );

    let label = EVENT_TYPE_LABELS[entry.eventType] || entry.eventType;
    if (group.length > 1) {
      if (hasCopy && hasRead && entry.caller.id === 'quick-access') {
        label = 'Quick Access Copy';
      } else if (hasCopy && hasRead) {
        label = 'Vault Decrypt & Copy';
      } else if (hasRead && hasPin) {
        label = 'Vault Decrypt (PIN)';
      }
    }

    const touchVerified = group.some((e) => e.touchVerified);
    rows.push({
      id: entry.eventId,
      primary: entry,
      children: group,
      label,
      touchVerified,
      touchTooltip: buildTouchTooltip(group),
    });
  }

  return rows;
}

export default function AuditLogView() {
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [verification, setVerification] = useState<AuditChainVerificationResult | null>(null);
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [busyAction, setBusyAction] = useState<'export' | 'rotate' | null>(null);
  const [rotateConfirmOpen, setRotateConfirmOpen] = useState(false);
  const [feedback, setFeedback] = useState<{ severity: 'success' | 'error' | 'info'; message: string } | null>(null);

  // Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [eventTypeFilter, setEventTypeFilter] = useState<'' | AuditEventType>('');
  const [decisionFilter, setDecisionFilter] = useState<'' | AuditDecision>('');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [groupActions, setGroupActions] = useState(true);
  const [expandedRowIds, setExpandedRowIds] = useState<Set<string>>(() => new Set());

  const buildFilter = useCallback((): AuditQueryFilter => {
    const filter: AuditQueryFilter = {
      newestFirst: true,
      limit: 500,
    };
    const q = searchQuery.trim();
    if (q) {
      if (q.includes('://')) {
        filter.targetHandle = q;
      } else {
        filter.caller = q;
      }
    }
    if (eventTypeFilter) filter.eventType = eventTypeFilter;
    if (decisionFilter) filter.decision = decisionFilter;
    if (fromDate) filter.fromTimestamp = fromDate;
    if (toDate) filter.toTimestamp = toDate;
    return filter;
  }, [searchQuery, eventTypeFilter, decisionFilter, fromDate, toDate]);

  const loadData = useCallback(async () => {
    if (!window.audit) {
      return;
    }
    setLoading(true);
    try {
      const q = searchQuery.trim();
      const baseFilter = buildFilter();
      const [queriedEntries, verifyResult, statsResult] = await Promise.all([
        q && !q.includes('://')
          ? Promise.all([
              window.audit.query({ ...baseFilter, caller: q, targetHandle: undefined }),
              window.audit.query({ ...baseFilter, caller: undefined, targetHandle: q }),
            ]).then(([byCaller, byTarget]) => {
              const seen = new Set<string>();
              const merged: AuditLogEntry[] = [];
              for (const entry of [...byCaller, ...byTarget]) {
                if (!seen.has(entry.eventId)) {
                  seen.add(entry.eventId);
                  merged.push(entry);
                }
              }
              merged.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
              return merged;
            })
          : window.audit.query(baseFilter),
        window.audit.verify(),
        window.audit.getStats(),
      ]);
      setEntries(queriedEntries);
      setVerification(verifyResult);
      setStats(statsResult);
    } catch (err: any) {
      setFeedback({
        severity: 'error',
        message: `Failed to load activity log: ${err?.message || String(err)}`,
      });
    } finally {
      setLoading(false);
    }
  }, [buildFilter, searchQuery]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleReverify = async () => {
    if (!window.audit) return;
    setVerifying(true);
    try {
      const result = await window.audit.verify();
      setVerification(result);
      setFeedback(
        result.valid
          ? {
              severity: 'success',
              message: `Hash chain verified across ${result.totalEntries} entries.`,
            }
          : {
              severity: 'error',
              message: `Tampering detected at line ${result.firstInvalidLine ?? '?'}: ${result.reason || 'Hash mismatch'}`,
            }
      );
    } catch (err: any) {
      setFeedback({
        severity: 'error',
        message: `Verification failed: ${err?.message || String(err)}`,
      });
    } finally {
      setVerifying(false);
    }
  };

  const handleExport = async () => {
    if (!window.audit) return;
    setBusyAction('export');
    try {
      const res = await window.audit.export();
      if (res.canceled) {
        return;
      }
      if (!res.ok) {
        setFeedback({ severity: 'error', message: res.error || 'Failed to export audit log.' });
        return;
      }
      setFeedback({
        severity: 'success',
        message: `Exported ${res.entryCount ?? 0} entries to ${res.filePath || 'file'}.`,
      });
    } catch (err: any) {
      setFeedback({
        severity: 'error',
        message: `Export failed: ${err?.message || String(err)}`,
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmRotate = async () => {
    setRotateConfirmOpen(false);
    if (!window.audit) return;
    setBusyAction('rotate');
    try {
      const res = await window.audit.rotate();
      setFeedback({
        severity: 'success',
        message: `Rotated ${res.archivedEntries} entries to ${res.archiveFileName} and started a chained checkpoint log.`,
      });
      await loadData();
    } catch (err: any) {
      setFeedback({
        severity: 'error',
        message: `Log rotation failed: ${err?.message || String(err)}`,
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleClearFilters = () => {
    setSearchQuery('');
    setEventTypeFilter('');
    setDecisionFilter('');
    setFromDate('');
    setToDate('');
  };

  const hasActiveFilters = Boolean(
    searchQuery.trim() || eventTypeFilter || decisionFilter || fromDate || toDate
  );

  return (
    <Box
      data-testid="audit-log-view"
      sx={{
        flex: 1,
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
        p: 3,
        gap: 2,
        backgroundColor: 'var(--color-surface)',
        color: 'var(--color-on-surface)',
      }}
    >
      {/* Header & Integrity Status */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <ShieldIcon sx={{ color: 'var(--color-primary)', fontSize: 22 }} />
            <Typography variant="h5" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
              Activity Log
            </Typography>
          </Box>
          <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
            Tamper-evident hash-chained record of local secret access. Plaintext secrets are never stored.
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
          {verification && (
            <Tooltip
              title={
                verification.valid
                  ? `Latest hash: ${verification.lastHash}`
                  : verification.reason || 'Hash chain integrity check failed'
              }
            >
              <Chip
                data-testid="chain-integrity-badge"
                icon={verification.valid ? <VerifiedIcon /> : <WarningIcon />}
                label={
                  verification.valid
                    ? `Chain Verified (${verification.totalEntries} entries)`
                    : `Tampering Detected at line ${verification.firstInvalidLine ?? '?'}`
                }
                color={verification.valid ? 'success' : 'error'}
                variant={verification.valid ? 'outlined' : 'filled'}
                sx={{ fontWeight: 600 }}
              />
            </Tooltip>
          )}
          <Button
            size="small"
            variant="outlined"
            onClick={handleReverify}
            disabled={verifying || loading || !window.audit}
            startIcon={verifying ? <CircularProgress size={14} /> : <VerifiedIcon />}
            sx={{ textTransform: 'none' }}
          >
            Re-verify
          </Button>
        </Box>
      </Box>

      {/* Action Controls & Summary Strip */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 1.5,
          flexWrap: 'wrap',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
          <Chip
            size="small"
            variant="outlined"
            label={`Entries: ${stats?.totalEntries ?? entries.length}`}
          />
          <Chip
            size="small"
            variant="outlined"
            label={`Size: ${formatBytes(stats?.fileSizeBytes ?? 0)}`}
          />
          <Chip
            size="small"
            variant="outlined"
            label={`Last Event: ${formatTimestamp(stats?.lastEventTimestamp ?? null)}`}
          />
          {stats?.lastHash && (
            <Tooltip title={stats.lastHash}>
              <Chip
                size="small"
                variant="outlined"
                label={`Tip: ${stats.lastHash.slice(0, 12)}…`}
                sx={{ fontFamily: 'var(--font-mono)' }}
              />
            </Tooltip>
          )}
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Button
            size="small"
            variant="text"
            onClick={loadData}
            disabled={loading || !window.audit}
            startIcon={<RefreshIcon />}
            sx={{ textTransform: 'none' }}
          >
            Refresh
          </Button>
          <Button
            size="small"
            variant="outlined"
            onClick={handleExport}
            disabled={busyAction !== null || !window.audit}
            startIcon={busyAction === 'export' ? <CircularProgress size={14} /> : <DownloadIcon />}
            sx={{ textTransform: 'none' }}
          >
            Export JSONL
          </Button>
          <Button
            size="small"
            variant="outlined"
            color="warning"
            onClick={() => setRotateConfirmOpen(true)}
            disabled={busyAction !== null || !window.audit}
            startIcon={busyAction === 'rotate' ? <CircularProgress size={14} /> : <RotateIcon />}
            sx={{ textTransform: 'none' }}
          >
            Rotate Log
          </Button>
        </Box>
      </Box>

      {feedback && (
        <Alert
          severity={feedback.severity}
          onClose={() => setFeedback(null)}
          sx={{ py: 0.5 }}
        >
          {feedback.message}
        </Alert>
      )}

      {verification && !verification.valid && (
        <Alert severity="error" data-testid="tamper-warning-banner">
          Integrity check failed at line {verification.firstInvalidLine ?? '?'}:{' '}
          {verification.reason || 'Hash chain mismatch detected.'}
        </Alert>
      )}

      {/* Filters */}
      <Paper
        elevation={0}
        sx={{
          p: 1.5,
          display: 'flex',
          alignItems: 'center',
          gap: 1.25,
          flexWrap: 'wrap',
          border: '1px solid var(--glass-border)',
          borderRadius: '12px',
          backgroundColor: 'var(--glass-bg)',
        }}
      >
        <TextField
          size="small"
          placeholder="Search caller or target handle..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          sx={{ minWidth: 230, flex: 1 }}
          InputProps={{
            startAdornment: (
              <InputAdornment position="start">
                <SearchIcon fontSize="small" />
              </InputAdornment>
            ),
            endAdornment: searchQuery ? (
              <InputAdornment position="end">
                <IconButton
                  size="small"
                  aria-label="Clear search"
                  onClick={() => setSearchQuery('')}
                >
                  <ClearIcon fontSize="small" />
                </IconButton>
              </InputAdornment>
            ) : undefined,
          }}
        />

        <TextField
          select
          size="small"
          label="Event Type"
          value={eventTypeFilter}
          onChange={(e) => setEventTypeFilter(e.target.value as '' | AuditEventType)}
          SelectProps={{ native: true }}
          InputLabelProps={{ shrink: true }}
          sx={{ minWidth: 160 }}
        >
          {EVENT_TYPE_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </TextField>

        <TextField
          select
          size="small"
          label="Decision"
          value={decisionFilter}
          onChange={(e) => setDecisionFilter(e.target.value as '' | AuditDecision)}
          SelectProps={{ native: true }}
          InputLabelProps={{ shrink: true }}
          sx={{ minWidth: 150 }}
        >
          {DECISION_OPTIONS.map((opt) => (
            <option key={opt.value || 'all'} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </TextField>

        <TextField
          size="small"
          type="date"
          label="From"
          value={fromDate}
          onChange={(e) => setFromDate(e.target.value)}
          InputLabelProps={{ shrink: true }}
          sx={{ width: 150 }}
        />

        <TextField
          size="small"
          type="date"
          label="To"
          value={toDate}
          onChange={(e) => setToDate(e.target.value)}
          InputLabelProps={{ shrink: true }}
          sx={{ width: 150 }}
        />

        <Button
          size="small"
          variant="text"
          onClick={handleClearFilters}
          disabled={!hasActiveFilters}
          sx={{ textTransform: 'none' }}
        >
          Clear Filters
        </Button>

        <FormControlLabel
          control={
            <Switch
              size="small"
              checked={groupActions && !eventTypeFilter}
              disabled={Boolean(eventTypeFilter)}
              onChange={(e) => setGroupActions(e.target.checked)}
              inputProps={{ 'aria-label': 'Group related actions' }}
            />
          }
          label="Group related actions"
          sx={{
            ml: 'auto',
            mr: 0,
            '& .MuiFormControlLabel-label': {
              fontSize: '12px',
              color: 'var(--color-on-surface-variant)',
              whiteSpace: 'nowrap',
            },
          }}
        />
      </Paper>

      {/* Entries Table */}
      <TableContainer
        component={Paper}
        elevation={0}
        sx={{
          flex: 1,
          border: '1px solid var(--glass-border)',
          borderRadius: '12px',
          backgroundColor: 'var(--color-surface)',
          overflow: 'auto',
        }}
      >
        <Table size="small" stickyHeader aria-label="Audit log entries">
          <TableHead>
            <TableRow>
              <TableCell sx={{ fontWeight: 600, backgroundColor: 'var(--color-surface)' }}>Timestamp</TableCell>
              <TableCell sx={{ fontWeight: 600, backgroundColor: 'var(--color-surface)' }}>Event</TableCell>
              <TableCell sx={{ fontWeight: 600, backgroundColor: 'var(--color-surface)' }}>Caller</TableCell>
              <TableCell sx={{ fontWeight: 600, backgroundColor: 'var(--color-surface)' }}>Target Handle</TableCell>
              <TableCell sx={{ fontWeight: 600, backgroundColor: 'var(--color-surface)' }}>Decision</TableCell>
              <TableCell align="center" sx={{ fontWeight: 600, backgroundColor: 'var(--color-surface)' }}>
                Touch
              </TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {loading && entries.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} align="center" sx={{ py: 6 }}>
                  <CircularProgress size={24} />
                </TableCell>
              </TableRow>
            ) : entries.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} align="center" sx={{ py: 6, color: 'var(--color-on-surface-variant)' }}>
                  {hasActiveFilters
                    ? 'No audit events match the active filters.'
                    : 'No audit events recorded yet.'}
                </TableCell>
              </TableRow>
            ) : (
              (groupActions && !eventTypeFilter
                ? groupAuditEntries(entries)
                : entries.map((entry) => ({
                    id: entry.eventId,
                    primary: entry,
                    children: [entry],
                    label: EVENT_TYPE_LABELS[entry.eventType] || entry.eventType,
                    touchVerified: entry.touchVerified,
                    touchTooltip: buildTouchTooltip([entry]),
                  }))
              ).map((row) => {
                const entry = row.primary;
                const isGroup = row.children.length > 1;
                const isExpanded = expandedRowIds.has(row.id);
                const toggleExpand = () => {
                  setExpandedRowIds((prev) => {
                    const next = new Set(prev);
                    if (next.has(row.id)) next.delete(row.id);
                    else next.add(row.id);
                    return next;
                  });
                };
                return (
                  <React.Fragment key={row.id}>
                    <TableRow
                      hover
                      data-testid={isGroup ? 'audit-grouped-row' : 'audit-row'}
                      sx={{ '&:last-child td': { borderBottom: 0 } }}
                    >
                      <TableCell sx={{ whiteSpace: 'nowrap', fontSize: '12px', color: 'var(--color-on-surface-variant)' }}>
                        {formatTimestamp(entry.timestamp)}
                      </TableCell>
                      <TableCell>
                        <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75 }}>
                          {isGroup && (
                            <IconButton
                              size="small"
                              aria-label={isExpanded ? 'Collapse grouped steps' : 'Expand grouped steps'}
                              data-testid="audit-group-expand-btn"
                              onClick={toggleExpand}
                              sx={{ p: 0.25 }}
                            >
                              {isExpanded ? (
                                <KeyboardArrowDownIcon fontSize="small" />
                              ) : (
                                <KeyboardArrowRightIcon fontSize="small" />
                              )}
                            </IconButton>
                          )}
                          <Chip
                            size="small"
                            label={row.label}
                            color={getEventChipColor(entry.eventType)}
                            variant="outlined"
                            sx={{ fontSize: '11px', fontWeight: 600 }}
                          />
                          {isGroup && (
                            <Chip
                              size="small"
                              label={`+${row.children.length} steps`}
                              variant="filled"
                              onClick={toggleExpand}
                              sx={{
                                height: 20,
                                fontSize: '10px',
                                cursor: 'pointer',
                                backgroundColor: 'var(--color-surface-variant)',
                              }}
                            />
                          )}
                        </Box>
                      </TableCell>
                      <TableCell>
                        <Tooltip
                          title={
                            entry.caller.executablePath
                              ? `${entry.caller.executablePath}${entry.caller.pid !== undefined ? ` (PID ${entry.caller.pid})` : ''}`
                              : entry.caller.pid !== undefined
                                ? `PID ${entry.caller.pid}`
                                : entry.caller.id
                          }
                        >
                          <Chip
                            size="small"
                            label={entry.caller.id}
                            variant={entry.caller.verified ? 'filled' : 'outlined'}
                            sx={{ fontSize: '11px', maxWidth: 180 }}
                          />
                        </Tooltip>
                      </TableCell>
                      <TableCell
                        sx={{
                          fontFamily: 'var(--font-mono)',
                          fontSize: '12px',
                          maxWidth: 320,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                          userSelect: 'text',
                        }}
                        title={entry.targetHandle}
                      >
                        {entry.targetHandle}
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          label={DECISION_LABELS[entry.decision] || entry.decision}
                          color={getDecisionChipColor(entry.decision)}
                          sx={{ fontSize: '11px', fontWeight: 600 }}
                        />
                      </TableCell>
                      <TableCell align="center">
                        {row.touchVerified ? (
                          <Tooltip title={row.touchTooltip}>
                            <Chip
                              size="small"
                              icon={
                                <FingerprintIcon
                                  data-testid="touch-verified-icon"
                                  sx={{ fontSize: '14px !important' }}
                                />
                              }
                              label="Touch ✓"
                              data-testid="touch-verified-chip"
                              sx={{
                                height: 22,
                                fontSize: '10.5px',
                                fontWeight: 700,
                                backgroundColor: 'rgba(34, 197, 94, 0.14)',
                                color: 'var(--color-success)',
                                border: '1px solid rgba(34, 197, 94, 0.35)',
                                '& .MuiChip-icon': { color: 'var(--color-success)' },
                              }}
                            />
                          </Tooltip>
                        ) : (
                          <Tooltip title={row.touchTooltip}>
                            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                              —
                            </Typography>
                          </Tooltip>
                        )}
                      </TableCell>
                    </TableRow>
                    {isGroup && isExpanded && (
                      <TableRow data-testid="audit-grouped-details">
                        <TableCell colSpan={6} sx={{ py: 0, px: 0, backgroundColor: 'rgba(103, 80, 164, 0.03)' }}>
                          <Collapse in={isExpanded} timeout="auto" unmountOnExit>
                            <Box sx={{ px: 4, py: 1, display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                              {row.children.map((child) => (
                                <Box
                                  key={child.eventId}
                                  sx={{
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: 1.5,
                                    fontSize: '11.5px',
                                    color: 'var(--color-on-surface-variant)',
                                  }}
                                >
                                  <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', minWidth: 155 }}>
                                    {formatTimestamp(child.timestamp)}
                                  </Typography>
                                  <Chip
                                    size="small"
                                    label={EVENT_TYPE_LABELS[child.eventType] || child.eventType}
                                    color={getEventChipColor(child.eventType)}
                                    variant="outlined"
                                    sx={{ height: 20, fontSize: '10px', fontWeight: 600 }}
                                  />
                                  <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                                    {child.caller.id}
                                  </Typography>
                                  <Typography variant="caption" noWrap sx={{ fontFamily: 'var(--font-mono)', flex: 1 }}>
                                    {child.targetHandle}
                                  </Typography>
                                  <Typography variant="caption" sx={{ fontWeight: 600 }}>
                                    {child.touchVerified ? 'Touch ✓' : '—'}
                                  </Typography>
                                </Box>
                              ))}
                            </Box>
                          </Collapse>
                        </TableCell>
                      </TableRow>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </TableBody>
        </Table>
      </TableContainer>

      {/* Rotate Log Confirmation Dialog */}
      <Dialog
        open={rotateConfirmOpen}
        onClose={() => setRotateConfirmOpen(false)}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle>Rotate Audit Log?</DialogTitle>
        <DialogContent>
          <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
            The current audit log will be archived to a timestamped JSONL file in your Void data
            directory, and a fresh log will begin with a cryptographic rotation checkpoint anchored
            to the archive&apos;s final hash.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRotateConfirmOpen(false)} sx={{ textTransform: 'none' }}>
            Cancel
          </Button>
          <Button
            onClick={handleConfirmRotate}
            color="warning"
            variant="contained"
            sx={{ textTransform: 'none' }}
          >
            Rotate Log
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
