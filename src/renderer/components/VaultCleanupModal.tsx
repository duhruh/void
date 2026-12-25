import { useCallback, useEffect, useMemo, useState } from 'react';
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
  TextField,
  Typography,
} from '@mui/material';
import CleaningServicesOutlinedIcon from '@mui/icons-material/CleaningServicesOutlined';
import UndoOutlinedIcon from '@mui/icons-material/UndoOutlined';
import RefreshOutlinedIcon from '@mui/icons-material/RefreshOutlined';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import CloudLocalityBadge from './CloudLocalityBadge';
import CloudCapabilityConfirmModal from './CloudCapabilityConfirmModal';
import type {
  RefactorReceipt,
  TaxonomyCategory,
  TaxonomyOperation,
  TaxonomyPlan,
} from '../../main/core/ai/taxonomyService';

export interface VaultCleanupModalProps {
  open: boolean;
  onClose: () => void;
  vaultId?: string;
  vaultAlias?: string;
  onApplied?: () => void | Promise<void>;
  onNotify?: (message: string) => void;
}

type CategoryFilter = 'all' | TaxonomyCategory;

const CATEGORY_META: Record<TaxonomyCategory, { label: string; color: 'warning' | 'info' | 'secondary' }> = {
  duplicate: { label: 'Duplicate', color: 'warning' },
  stale: { label: 'Stale', color: 'info' },
  sprawl: { label: 'Folder Sprawl', color: 'secondary' },
};

const TAXONOMY_CLOUD_FIELDS = [
  'Entry IDs and vault paths (non-secret identifiers)',
  'Tags and folder structure labels',
  'URL hostnames only (no userinfo, paths, or query tokens)',
  'Metadata key names only (zero values, passwords, or private keys)',
  'Created and updated timestamps',
];

function parseTagsInput(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(trimmed);
  }
  return out;
}

export default function VaultCleanupModal({
  open,
  onClose,
  vaultId,
  vaultAlias,
  onApplied,
  onNotify,
}: VaultCleanupModalProps) {
  const [plan, setPlan] = useState<TaxonomyPlan | null>(null);
  const [lastRefactor, setLastRefactor] = useState<RefactorReceipt | null>(null);
  const [loading, setLoading] = useState(false);
  const [applying, setApplying] = useState(false);
  const [rollingBack, setRollingBack] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<CategoryFilter>('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [draftPaths, setDraftPaths] = useState<Record<string, string>>({});
  const [draftTags, setDraftTags] = useState<Record<string, string>>({});
  const [cloudConfirmOpen, setCloudConfirmOpen] = useState(false);

  const hydratePlanDrafts = useCallback((nextPlan: TaxonomyPlan) => {
    const nextSelected = new Set<string>();
    const nextPaths: Record<string, string> = {};
    const nextTags: Record<string, string> = {};

    for (const op of nextPlan.operations) {
      nextSelected.add(op.id);
      if (op.targetPath !== undefined) {
        nextPaths[op.id] = op.targetPath;
      }
      if (op.proposedTags !== undefined) {
        nextTags[op.id] = op.proposedTags.join(', ');
      }
    }

    setSelectedIds(nextSelected);
    setDraftPaths(nextPaths);
    setDraftTags(nextTags);
  }, []);

  const loadAnalysis = useCallback(
    async (options?: { allowCloud?: boolean }) => {
      if (!window.ai?.taxonomyAnalyze) {
        setError('Vault cleanup API is unavailable in this build.');
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const [nextPlan, receipt] = await Promise.all([
          window.ai.taxonomyAnalyze(vaultId, options),
          window.ai.taxonomyGetLastRefactor
            ? window.ai.taxonomyGetLastRefactor(vaultId)
            : Promise.resolve(null),
        ]);
        setPlan(nextPlan);
        setLastRefactor(receipt);
        hydratePlanDrafts(nextPlan);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to analyze vault taxonomy.');
      } finally {
        setLoading(false);
      }
    },
    [vaultId, hydratePlanDrafts]
  );

  useEffect(() => {
    if (open) {
      setFilter('all');
      setCloudConfirmOpen(false);
      setPlan(null);
      setError(null);
      if (window.ai?.taxonomyGetLastRefactor) {
        void window.ai
          .taxonomyGetLastRefactor(vaultId)
          .then((receipt) => setLastRefactor(receipt))
          .catch(() => setLastRefactor(null));
      }
    }
  }, [open, vaultId]);

  const filteredOperations = useMemo(() => {
    if (!plan) return [];
    if (filter === 'all') return plan.operations;
    return plan.operations.filter((op) => op.category === filter);
  }, [plan, filter]);

  const selectedCount = useMemo(() => {
    if (!plan) return 0;
    return plan.operations.filter((op) => selectedIds.has(op.id)).length;
  }, [plan, selectedIds]);

  const toggleItem = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const handleToggleVisible = () => {
    if (filteredOperations.length === 0) return;
    const allVisibleSelected = filteredOperations.every((op) => selectedIds.has(op.id));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const op of filteredOperations) {
        if (allVisibleSelected) next.delete(op.id);
        else next.add(op.id);
      }
      return next;
    });
  };

  const handleApply = async () => {
    if (!plan || !window.ai?.taxonomyApply) return;
    const targetVaultId = vaultId || plan.vaultId;
    const chosenOps: TaxonomyOperation[] = plan.operations
      .filter((op) => selectedIds.has(op.id))
      .map((op) => {
        const updated: TaxonomyOperation = { ...op };
        if ((op.kind === 'move' || op.kind === 'archive') && draftPaths[op.id] !== undefined) {
          updated.targetPath = draftPaths[op.id].trim();
        }
        if (draftTags[op.id] !== undefined) {
          updated.proposedTags = parseTagsInput(draftTags[op.id]);
        }
        return updated;
      });

    if (chosenOps.length === 0) return;

    setApplying(true);
    setError(null);
    try {
      const receipt = await window.ai.taxonomyApply(targetVaultId, chosenOps);
      setLastRefactor(receipt);
      setSelectedIds(new Set());
      onNotify?.(
        `Applied ${receipt.operationCount} cleanup change${receipt.operationCount === 1 ? '' : 's'}${
          receipt.vcsKind ? ` (${receipt.vcsKind} commit)` : ''
        }.`
      );
      await onApplied?.();
      // Refresh dry-run preview after applying so remaining items reflect new vault state.
      if (window.ai.taxonomyAnalyze) {
        const nextPlan = await window.ai.taxonomyAnalyze(targetVaultId);
        setPlan(nextPlan);
        hydratePlanDrafts(nextPlan);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to apply taxonomy refactor.');
    } finally {
      setApplying(false);
    }
  };

  const handleRollback = async () => {
    if (!lastRefactor || !window.ai?.taxonomyRollback) return;
    const targetVaultId = lastRefactor.vaultId || vaultId || plan?.vaultId;
    if (!targetVaultId) return;

    setRollingBack(true);
    setError(null);
    try {
      const result = await window.ai.taxonomyRollback(targetVaultId, lastRefactor.refactorId);
      setLastRefactor(null);
      onNotify?.(
        `Rolled back ${result.revertedCount} cleanup change${result.revertedCount === 1 ? '' : 's'}.`
      );
      await onApplied?.();
      await loadAnalysis();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to roll back refactor.');
    } finally {
      setRollingBack(false);
    }
  };

  const busy = loading || applying || rollingBack;
  const visibleAllSelected =
    filteredOperations.length > 0 && filteredOperations.every((op) => selectedIds.has(op.id));

  return (
    <>
      <Dialog
        open={open}
        onClose={onClose}
        maxWidth="md"
        fullWidth
        aria-labelledby="vault-cleanup-dialog-title"
        data-testid="vault-cleanup-modal"
      >
        <DialogTitle
          id="vault-cleanup-dialog-title"
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 1.5,
            flexWrap: 'wrap',
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <CleaningServicesOutlinedIcon fontSize="small" color="primary" />
            <Typography variant="h6" component="span" sx={{ fontWeight: 700, fontSize: '1.05rem' }}>
              Vault Cleanup &amp; Taxonomy Refactoring
            </Typography>
            {vaultAlias && (
              <Chip size="small" label={vaultAlias} variant="outlined" sx={{ fontSize: '0.72rem' }} />
            )}
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <CloudLocalityBadge cloudActive={Boolean(plan?.cloudActive)} />
            <Button
              size="small"
              variant="text"
              startIcon={<RefreshOutlinedIcon fontSize="small" />}
              disabled={busy}
              onClick={() => void loadAnalysis()}
              sx={{ textTransform: 'none' }}
            >
              Rescan
            </Button>
          </Box>
        </DialogTitle>

        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {/* One-click Undo Refactor banner */}
          {lastRefactor && (
            <Alert
              severity="info"
              data-testid="undo-refactor-banner"
              icon={<UndoOutlinedIcon fontSize="small" />}
              action={
                <Button
                  color="inherit"
                  size="small"
                  variant="outlined"
                  disabled={busy}
                  onClick={() => void handleRollback()}
                  sx={{ textTransform: 'none', fontWeight: 600, whiteSpace: 'nowrap' }}
                >
                  {rollingBack ? 'Undoing...' : 'Undo Refactor'}
                </Button>
              }
            >
              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                Last refactor applied {lastRefactor.operationCount} change
                {lastRefactor.operationCount === 1 ? '' : 's'}
                {lastRefactor.vcsKind ? ` · ${lastRefactor.vcsKind}` : ''}
                {lastRefactor.commitId ? ` (${lastRefactor.commitId.slice(0, 8)})` : ''}
              </Typography>
              <Typography variant="caption">
                One-click rollback reverts vault entries and re-synchronizes ai-index.age.
              </Typography>
            </Alert>
          )}

          {/* Cloud confirmation banner when Cloud Tier-2 is selected but unconfirmed */}
          {plan?.aiErrorCode === 'CLOUD_CONFIRMATION_REQUIRED' && (
            <Alert
              severity="warning"
              data-testid="cloud-confirmation-required-banner"
              action={
                <Button
                  color="warning"
                  size="small"
                  variant="contained"
                  disabled={busy}
                  onClick={() => setCloudConfirmOpen(true)}
                  sx={{ textTransform: 'none', fontWeight: 600, whiteSpace: 'nowrap' }}
                >
                  Enable Cloud Suggestions
                </Button>
              }
            >
              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                Cloud Tier-2 confirmation required for taxonomy suggestions
              </Typography>
              <Typography variant="caption">
                Deterministic hygiene checks are shown below. Confirm once to layer sanitized
                metadata-only cloud suggestions.
              </Typography>
            </Alert>
          )}

          {error && (
            <Alert severity="error" onClose={() => setError(null)}>
              {error}
            </Alert>
          )}

          {/* Summary & metadata-only guarantee */}
          {plan && (
            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 1,
                flexWrap: 'wrap',
              }}
            >
              <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap' }}>
                <Chip
                  size="small"
                  label={`All (${plan.summary.total})`}
                  color={filter === 'all' ? 'primary' : 'default'}
                  variant={filter === 'all' ? 'filled' : 'outlined'}
                  onClick={() => setFilter('all')}
                  data-testid="filter-chip-all"
                />
                <Chip
                  size="small"
                  label={`Duplicates (${plan.summary.duplicate})`}
                  color={filter === 'duplicate' ? 'warning' : 'default'}
                  variant={filter === 'duplicate' ? 'filled' : 'outlined'}
                  onClick={() => setFilter('duplicate')}
                  data-testid="filter-chip-duplicate"
                />
                <Chip
                  size="small"
                  label={`Stale (${plan.summary.stale})`}
                  color={filter === 'stale' ? 'info' : 'default'}
                  variant={filter === 'stale' ? 'filled' : 'outlined'}
                  onClick={() => setFilter('stale')}
                  data-testid="filter-chip-stale"
                />
                <Chip
                  size="small"
                  label={`Folder Sprawl (${plan.summary.sprawl})`}
                  color={filter === 'sprawl' ? 'secondary' : 'default'}
                  variant={filter === 'sprawl' ? 'filled' : 'outlined'}
                  onClick={() => setFilter('sprawl')}
                  data-testid="filter-chip-sprawl"
                />
              </Box>
              <Typography variant="caption" sx={{ color: 'text.secondary' }}>
                {plan.aiStatus === 'used'
                  ? `Metadata-only scan · ${plan.summary.deterministic} deterministic, ${plan.summary.ai} AI`
                  : 'Deterministic metadata-only scan · zero secret values read'}
              </Typography>
            </Box>
          )}

          {loading ? (
            <Box
              sx={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: 1.5,
                py: 6,
              }}
            >
              <CircularProgress size={22} />
              <Typography variant="body2" color="text.secondary">
                Scanning entry names, folders, and dates (zero decryption)...
              </Typography>
            </Box>
          ) : !plan ? (
            <Box
              data-testid="vault-cleanup-intro"
              sx={{
                py: 4,
                px: 3,
                textAlign: 'center',
                borderRadius: '14px',
                border: '1px solid var(--specular-edge, rgba(128,128,128,0.28))',
                backgroundColor: 'rgba(124, 58, 237, 0.05)',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                gap: 1.5,
              }}
            >
              <CleaningServicesOutlinedIcon color="primary" sx={{ fontSize: 32 }} />
              <Typography variant="subtitle1" sx={{ fontWeight: 700 }}>
                Spot duplicates, stale secrets, and messy folders — safely
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ maxWidth: 520 }}>
                Vault Cleanup scans your entry names, folders, and dates to suggest cleanups.{' '}
                <strong>Zero secrets are decrypted or modified</strong> until you review and
                approve — and every applied change can be undone in 1 click.
              </Typography>
              <Button
                variant="contained"
                startIcon={<CleaningServicesOutlinedIcon fontSize="small" />}
                onClick={() => void loadAnalysis()}
                data-testid="vault-cleanup-start-scan-btn"
                sx={{ textTransform: 'none', borderRadius: '10px', fontWeight: 600, mt: 0.5 }}
              >
                Scan Vault (No Decryption)
              </Button>
            </Box>
          ) : plan && filteredOperations.length === 0 ? (
            <Box
              sx={{
                py: 5,
                px: 2,
                textAlign: 'center',
                borderRadius: '12px',
                border: '1px dashed var(--specular-edge, rgba(128,128,128,0.3))',
              }}
              data-testid="vault-cleanup-empty"
            >
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                {plan.operations.length === 0
                  ? 'Vault taxonomy looks clean!'
                  : 'No proposed changes match this filter.'}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                Scanned {plan.entryCount} entries using non-secret Tier-2 metadata only.
              </Typography>
            </Box>
          ) : (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              {filteredOperations.length > 0 && (
                <Box sx={{ display: 'flex', alignItems: 'center', px: 0.5 }}>
                  <Checkbox
                    size="small"
                    checked={visibleAllSelected}
                    onChange={handleToggleVisible}
                    inputProps={{ 'aria-label': 'Select all visible suggestions' }}
                  />
                  <Typography variant="caption" color="text.secondary">
                    {visibleAllSelected ? 'Deselect visible' : 'Select visible'} ({filteredOperations.length})
                  </Typography>
                </Box>
              )}

              {filteredOperations.map((op) => {
                const checked = selectedIds.has(op.id);
                const meta = CATEGORY_META[op.category];
                const showPathEditor = op.kind === 'move' || op.kind === 'archive';
                const showTagsEditor = op.proposedTags !== undefined;

                return (
                  <Box
                    key={op.id}
                    data-testid={`taxonomy-op-${op.id}`}
                    sx={{
                      p: 1.5,
                      borderRadius: '12px',
                      border: '1px solid var(--specular-edge, rgba(128,128,128,0.22))',
                      backgroundColor: checked
                        ? 'rgba(124, 58, 237, 0.06)'
                        : 'var(--color-surface-variant, rgba(128,128,128,0.03))',
                      display: 'flex',
                      gap: 1,
                      alignItems: 'flex-start',
                    }}
                  >
                    <Checkbox
                      size="small"
                      checked={checked}
                      disabled={busy}
                      onChange={() => toggleItem(op.id)}
                      inputProps={{ 'aria-label': `Select ${op.sourcePath}` }}
                      sx={{ mt: -0.5 }}
                    />
                    <Box sx={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 0.75, minWidth: 0 }}>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                        <Typography variant="body2" sx={{ fontWeight: 700, fontFamily: 'monospace' }}>
                          {op.sourcePath}
                        </Typography>
                        <Chip
                          size="small"
                          label={op.kind.toUpperCase()}
                          variant="outlined"
                          sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
                        />
                        <Chip
                          size="small"
                          label={meta.label}
                          color={meta.color}
                          variant="outlined"
                          sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
                        />
                        {op.source === 'ai' && (
                          <Chip
                            size="small"
                            icon={<AutoAwesomeOutlinedIcon sx={{ fontSize: 12 }} />}
                            label="AI"
                            color="primary"
                            variant="outlined"
                            sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
                          />
                        )}
                      </Box>

                      <Typography variant="caption" color="text.secondary">
                        {op.reason}
                      </Typography>

                      <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mt: 0.25 }}>
                        {showPathEditor && (
                          <TextField
                            size="small"
                            label="Target path"
                            value={draftPaths[op.id] ?? op.targetPath ?? ''}
                            disabled={busy || !checked}
                            onChange={(e) =>
                              setDraftPaths((prev) => ({ ...prev, [op.id]: e.target.value }))
                            }
                            sx={{ flex: '1 1 240px' }}
                            inputProps={{
                              'aria-label': `Target path for ${op.sourcePath}`,
                              style: { fontFamily: 'monospace', fontSize: '0.8rem' },
                            }}
                          />
                        )}
                        {showTagsEditor && (
                          <TextField
                            size="small"
                            label="Proposed tags (comma-separated)"
                            value={draftTags[op.id] ?? (op.proposedTags ?? []).join(', ')}
                            disabled={busy || !checked}
                            onChange={(e) =>
                              setDraftTags((prev) => ({ ...prev, [op.id]: e.target.value }))
                            }
                            sx={{ flex: '1 1 220px' }}
                            inputProps={{
                              'aria-label': `Proposed tags for ${op.sourcePath}`,
                              style: { fontSize: '0.8rem' },
                            }}
                          />
                        )}
                      </Box>
                    </Box>
                  </Box>
                );
              })}
            </Box>
          )}
        </DialogContent>

        <DialogActions sx={{ px: 3, pb: 2, justifyContent: 'space-between' }}>
          <Typography variant="caption" color="text.secondary">
            {selectedCount} selected · applied as a single undoable VCS commit
          </Typography>
          <Box sx={{ display: 'flex', gap: 1 }}>
            <Button
              onClick={onClose}
              disabled={busy}
              sx={{ textTransform: 'none', borderRadius: '8px' }}
            >
              Close
            </Button>
            <Button
              variant="contained"
              disabled={busy || selectedCount === 0}
              onClick={() => void handleApply()}
              sx={{ textTransform: 'none', borderRadius: '8px', fontWeight: 600 }}
            >
              {applying ? 'Applying...' : 'Apply Refactor'}
            </Button>
          </Box>
        </DialogActions>
      </Dialog>

      <CloudCapabilityConfirmModal
        open={cloudConfirmOpen}
        capability="classify_secret"
        workflowLabel="Vault Cleanup & Taxonomy Suggestions"
        fieldsSent={TAXONOMY_CLOUD_FIELDS}
        onCancel={() => setCloudConfirmOpen(false)}
        onConfirm={async () => {
          setCloudConfirmOpen(false);
          await loadAnalysis({ allowCloud: true });
        }}
      />
    </>
  );
}
