import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Typography,
} from '@mui/material';
import WarningAmberOutlinedIcon from '@mui/icons-material/WarningAmberOutlined';
import CloudUploadOutlinedIcon from '@mui/icons-material/CloudUploadOutlined';
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import type { AiCapability } from '../../main/core/ai/types';

export interface CloudCapabilityConfirmModalProps {
  open: boolean;
  capability: AiCapability;
  /** Non-secret metadata field labels that will leave the device after scrubbing. */
  fieldsSent?: string[];
  workflowLabel?: string;
  onCancel: () => void;
  onConfirm: (options: { remember: boolean }) => void | Promise<void>;
}

const DEFAULT_NON_SECRET_FIELDS = [
  'Entry paths (non-secret identifiers)',
  'Tags and folder labels',
  'Target hostnames and domains',
  'Metadata key names (secret values excluded)',
];

const CAPABILITY_LABELS: Record<AiCapability, string> = {
  embed: 'Semantic Embedding',
  classify_secret: 'Secret Classification',
  summarize_intent: 'Intent Summary',
  ingest_entry: 'Entry Ingestion',
  draft_policy: 'Broker Policy Drafting',
  doc_qa: 'Document Q&A',
  briefing_digest: 'Briefing Digest',
};

/**
 * Per-capability first-use confirmation modal for CloudMetadataOnlyProvider
 * (RFC 0002 / Decision #5). Lists exactly which non-secret fields will be sent,
 * confirms zero secret values leave the device, and lets the user approve once
 * or persist approval for this capability.
 */
export default function CloudCapabilityConfirmModal({
  open,
  capability,
  fieldsSent,
  workflowLabel,
  onCancel,
  onConfirm,
}: CloudCapabilityConfirmModalProps) {
  const [remember, setRemember] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setRemember(false);
      setSubmitting(false);
      setError(null);
    }
  }, [open, capability]);

  const displayedFields =
    fieldsSent && fieldsSent.length > 0 ? fieldsSent : DEFAULT_NON_SECRET_FIELDS;
  const label = workflowLabel || CAPABILITY_LABELS[capability] || capability;

  const handleConfirm = async () => {
    setSubmitting(true);
    setError(null);
    try {
      if (remember && window.ai?.confirmCloudCapability) {
        await window.ai.confirmCloudCapability(capability);
      }
      await onConfirm({ remember });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to confirm cloud capability.');
      setSubmitting(false);
      return;
    }
    setSubmitting(false);
  };

  return (
    <Dialog
      open={open}
      onClose={submitting ? undefined : onCancel}
      maxWidth="sm"
      fullWidth
      aria-labelledby="cloud-capability-confirm-title"
      data-testid="cloud-capability-confirm-modal"
    >
      <DialogTitle
        id="cloud-capability-confirm-title"
        sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <CloudUploadOutlinedIcon color="warning" fontSize="small" />
          <Typography variant="subtitle1" component="span" sx={{ fontWeight: 700 }}>
            Confirm Sanitized Cloud Metadata Request
          </Typography>
        </Box>
        <Chip
          size="small"
          color="warning"
          variant="outlined"
          icon={<WarningAmberOutlinedIcon sx={{ fontSize: 14 }} />}
          label="Cloud · Tier-2 Sanitized"
          data-testid="cloud-confirm-warning-badge"
          sx={{ fontWeight: 600 }}
        />
      </DialogTitle>

      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
        <Alert
          severity="warning"
          icon={<ShieldOutlinedIcon fontSize="small" />}
          sx={{ py: 0.75 }}
        >
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            Workflow: {label} ({capability})
          </Typography>
          <Typography variant="caption" sx={{ display: 'block' }}>
            Only scrubbed, non-secret Tier-2 metadata is sent over HTTPS. Zero secret values,
            passwords, private keys, TOTP seeds, or vault bodies are included.
          </Typography>
        </Alert>

        <Box
          sx={{
            p: 1.5,
            borderRadius: '12px',
            border: '1px solid var(--specular-edge, rgba(128,128,128,0.25))',
            backgroundColor: 'var(--color-surface-variant, rgba(128,128,128,0.06))',
          }}
        >
          <Typography variant="caption" sx={{ fontWeight: 700, display: 'block', mb: 0.5 }}>
            Non-secret fields sent in this request:
          </Typography>
          <List dense disablePadding data-testid="cloud-confirm-fields-list">
            {displayedFields.map((field) => (
              <ListItem key={field} disableGutters sx={{ py: 0.25 }}>
                <ListItemIcon sx={{ minWidth: 26 }}>
                  <CheckCircleOutlineIcon fontSize="small" color="success" />
                </ListItemIcon>
                <ListItemText
                  primary={field}
                  primaryTypographyProps={{ variant: 'body2' }}
                />
              </ListItem>
            ))}
          </List>
        </Box>

        <FormControlLabel
          control={
            <Checkbox
              size="small"
              checked={remember}
              onChange={(e) => setRemember(e.target.checked)}
              disabled={submitting}
              inputProps={{ 'aria-label': 'Remember for this workflow' }}
            />
          }
          label={
            <Typography variant="body2">
              Remember for this workflow (you can revoke anytime in Settings)
            </Typography>
          }
        />

        {error && (
          <Alert severity="error" sx={{ py: 0.5 }}>
            {error}
          </Alert>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button
          onClick={onCancel}
          disabled={submitting}
          sx={{ textTransform: 'none', borderRadius: '8px' }}
        >
          Cancel
        </Button>
        <Button
          variant="contained"
          color="warning"
          disabled={submitting}
          onClick={handleConfirm}
          sx={{ textTransform: 'none', borderRadius: '8px', fontWeight: 600 }}
        >
          {submitting ? 'Sending...' : 'Send Sanitized Metadata'}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
