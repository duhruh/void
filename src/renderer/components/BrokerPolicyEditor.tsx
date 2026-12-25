import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  Collapse,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Switch,
  TextField,
  Typography,
} from '@mui/material';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import ExpandMoreIcon from '@mui/icons-material/ExpandMoreOutlined';
import ExpandLessIcon from '@mui/icons-material/ExpandLessOutlined';
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutlineOutlined';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import type { BrokerInjectMode, CanonicalBrokerPolicy } from '../../main/broker/types';
import PolicyCopilotModal from './PolicyCopilotModal';

export interface BrokerPolicyEditorProps {
  handle: string;
  onNotify?: (message: string) => void;
}

const DEFAULT_POLICY_STATE: CanonicalBrokerPolicy = {
  brokerable: false,
  allow_raw_read: false,
  allowed_hosts: [],
  inject_mode: 'http_header',
  header_template: 'Authorization: Bearer {{secret}}',
  query_param: '',
  require_touch: true,
  max_lease_seconds: 600,
};

function sanitizePolicyDraft(policy: CanonicalBrokerPolicy): CanonicalBrokerPolicy {
  const cleaned: CanonicalBrokerPolicy = {
    brokerable: Boolean(policy.brokerable),
    allow_raw_read: Boolean(policy.allow_raw_read),
    allowed_hosts: policy.allowed_hosts.map((h) => h.trim()).filter(Boolean),
    inject_mode: policy.inject_mode,
    require_touch: Boolean(policy.require_touch),
    max_lease_seconds: Number.isFinite(policy.max_lease_seconds)
      ? Math.max(1, Math.min(3600, Math.floor(policy.max_lease_seconds)))
      : 600,
  };
  if (policy.inject_mode === 'http_header' && policy.header_template?.trim()) {
    cleaned.header_template = policy.header_template.trim();
  }
  if (policy.inject_mode === 'http_query' && policy.query_param?.trim()) {
    cleaned.query_param = policy.query_param.trim();
  }
  return cleaned;
}

export default function BrokerPolicyEditor({ handle, onNotify }: BrokerPolicyEditorProps) {
  const [expanded, setExpanded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [policy, setPolicy] = useState<CanonicalBrokerPolicy>(DEFAULT_POLICY_STATE);
  const [hostInput, setHostInput] = useState('');
  const [rawReadWarningAccepted, setRawReadWarningAccepted] = useState(false);
  const [copilotOpen, setCopilotOpen] = useState(false);

  const brokerApi = typeof window !== 'undefined' ? window.broker : undefined;

  useEffect(() => {
    let cancelled = false;
    setError(null);
    setSavedNotice(null);
    setHostInput('');
    setRawReadWarningAccepted(false);

    if (!brokerApi || !handle) {
      setPolicy(DEFAULT_POLICY_STATE);
      return;
    }

    setLoading(true);
    brokerApi
      .getPolicy(handle)
      .then((loaded) => {
        if (cancelled) return;
        setPolicy({
          ...DEFAULT_POLICY_STATE,
          ...loaded,
          allowed_hosts: Array.isArray(loaded.allowed_hosts) ? [...loaded.allowed_hosts] : [],
          header_template: loaded.header_template ?? '',
          query_param: loaded.query_param ?? '',
        });
        if (loaded.allow_raw_read) {
          setRawReadWarningAccepted(true);
        }
      })
      .catch((err) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : 'Failed to load broker policy.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [handle, brokerApi]);

  if (!brokerApi) {
    return null;
  }

  const handleAddHost = () => {
    const trimmed = hostInput.trim().toLowerCase();
    if (!trimmed) return;
    if (trimmed === '*') {
      setError('Bare wildcard "*" is blocked. Use an exact host or "*.domain.tld".');
      return;
    }
    if (policy.allowed_hosts.includes(trimmed)) {
      setHostInput('');
      return;
    }
    setError(null);
    setSavedNotice(null);
    setPolicy((prev) => ({
      ...prev,
      allowed_hosts: [...prev.allowed_hosts, trimmed],
    }));
    setHostInput('');
  };

  const handleRemoveHost = (host: string) => {
    setSavedNotice(null);
    setPolicy((prev) => ({
      ...prev,
      allowed_hosts: prev.allowed_hosts.filter((h) => h !== host),
    }));
  };

  const handleToggleRawRead = (checked: boolean) => {
    setSavedNotice(null);
    if (!checked) {
      setRawReadWarningAccepted(false);
      setPolicy((prev) => ({ ...prev, allow_raw_read: false }));
      return;
    }
    if (!rawReadWarningAccepted) {
      // First click reveals the warning gate; user must confirm explicitly.
      setRawReadWarningAccepted(false);
      setPolicy((prev) => ({ ...prev, allow_raw_read: true }));
      return;
    }
    setPolicy((prev) => ({ ...prev, allow_raw_read: true }));
  };

  const handleSave = async () => {
    if (policy.allow_raw_read && !rawReadWarningAccepted) {
      setError('Acknowledge the raw read security warning before enabling allow_raw_read.');
      return;
    }
    setSaving(true);
    setError(null);
    setSavedNotice(null);
    try {
      const payload = sanitizePolicyDraft(policy);
      const saved = await brokerApi.setPolicy(handle, payload);
      setPolicy({
        ...DEFAULT_POLICY_STATE,
        ...saved,
        allowed_hosts: [...saved.allowed_hosts],
        header_template: saved.header_template ?? '',
        query_param: saved.query_param ?? '',
      });
      setSavedNotice('Broker policy saved. Active leases for this secret were revoked.');
      onNotify?.('Broker policy saved');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save broker policy.');
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    setSaving(true);
    setError(null);
    setSavedNotice(null);
    try {
      await brokerApi.deletePolicy(handle);
      setPolicy(DEFAULT_POLICY_STATE);
      setRawReadWarningAccepted(false);
      setSavedNotice('Reset to default-deny. Active leases for this secret were revoked.');
      onNotify?.('Broker policy reset to default-deny');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset broker policy.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Paper
      variant="outlined"
      data-testid="broker-policy-editor"
      sx={{
        mt: 2,
        flexShrink: 0,
        borderRadius: '12px',
        borderColor: 'var(--color-surface-variant)',
        backgroundColor: 'rgba(103, 80, 164, 0.02)',
        overflow: 'hidden',
      }}
    >
      <Box
        onClick={() => setExpanded((prev) => !prev)}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setExpanded((prev) => !prev);
          }
        }}
        sx={{
          px: 2,
          py: 1.5,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          cursor: 'pointer',
          userSelect: 'none',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <ShieldIcon fontSize="small" sx={{ color: policy.brokerable ? 'var(--color-primary)' : 'var(--color-outline)' }} />
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            Agent Broker Policy
          </Typography>
          <Chip
            size="small"
            data-testid="broker-policy-status-chip"
            label={policy.brokerable ? 'Brokerable' : 'Default Deny'}
            color={policy.brokerable ? 'primary' : 'default'}
            variant={policy.brokerable ? 'filled' : 'outlined'}
            sx={{ height: 20, fontSize: '11px' }}
          />
        </Box>
        {expanded ? <ExpandLessIcon fontSize="small" /> : <ExpandMoreIcon fontSize="small" />}
      </Box>

      <Collapse in={expanded}>
        <Box sx={{ px: 2, pb: 2, display: 'flex', flexDirection: 'column', gap: 2, borderTop: '1px solid var(--color-surface-variant)', pt: 2 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
            <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', color: 'var(--color-outline)', wordBreak: 'break-all' }}>
              Handle: {handle}
            </Typography>
            <Button
              size="small"
              variant="outlined"
              startIcon={<AutoAwesomeOutlinedIcon fontSize="small" />}
              disabled={loading || saving}
              onClick={() => setCopilotOpen(true)}
              sx={{ textTransform: 'none', fontWeight: 600 }}
            >
              Draft with Policy Copilot
            </Button>
          </Box>

          {error && (
            <Alert severity="error" onClose={() => setError(null)} data-testid="broker-policy-error">
              {error}
            </Alert>
          )}
          {savedNotice && (
            <Alert severity="success" onClose={() => setSavedNotice(null)} data-testid="broker-policy-saved">
              {savedNotice}
            </Alert>
          )}

          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2 }}>
            <FormControlLabel
              control={
                <Switch
                  size="small"
                  checked={policy.brokerable}
                  disabled={loading || saving}
                  onChange={(e) => {
                    setSavedNotice(null);
                    setPolicy((prev) => ({ ...prev, brokerable: e.target.checked }));
                  }}
                  inputProps={{ 'aria-label': 'Allow agent brokering' }}
                />
              }
              label={<Typography variant="body2">Allow Agent Brokering</Typography>}
            />
            <FormControlLabel
              control={
                <Switch
                  size="small"
                  checked={policy.require_touch}
                  disabled={loading || saving}
                  onChange={(e) => {
                    setSavedNotice(null);
                    setPolicy((prev) => ({ ...prev, require_touch: e.target.checked }));
                  }}
                  inputProps={{ 'aria-label': 'Require touch verification' }}
                />
              }
              label={<Typography variant="body2">Require Touch / Consent</Typography>}
            />
          </Box>

          <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>
            <FormControl size="small" sx={{ minWidth: 200, flex: 1 }}>
              <InputLabel id="broker-inject-mode-label">Injection Mode</InputLabel>
              <Select
                labelId="broker-inject-mode-label"
                label="Injection Mode"
                value={policy.inject_mode}
                disabled={loading || saving}
                onChange={(e) => {
                  setSavedNotice(null);
                  setPolicy((prev) => ({
                    ...prev,
                    inject_mode: e.target.value as BrokerInjectMode,
                  }));
                }}
              >
                <MenuItem value="http_header">HTTP Header (recommended)</MenuItem>
                <MenuItem value="http_query">HTTP Query Parameter</MenuItem>
                <MenuItem value="env">Subprocess Environment</MenuItem>
                <MenuItem value="raw_break_glass">Raw Break-Glass</MenuItem>
              </Select>
            </FormControl>

            <TextField
              size="small"
              type="number"
              label="Max Lease (seconds)"
              value={policy.max_lease_seconds}
              disabled={loading || saving}
              inputProps={{ min: 1, max: 3600 }}
              onChange={(e) => {
                setSavedNotice(null);
                const parsed = Number(e.target.value);
                setPolicy((prev) => ({
                  ...prev,
                  max_lease_seconds: Number.isFinite(parsed) ? parsed : 600,
                }));
              }}
              sx={{ width: 180 }}
            />
          </Box>

          {policy.inject_mode === 'http_header' && (
            <TextField
              size="small"
              fullWidth
              label="Header Template"
              placeholder="Authorization: Bearer {{secret}}"
              value={policy.header_template ?? ''}
              disabled={loading || saving}
              onChange={(e) => {
                setSavedNotice(null);
                setPolicy((prev) => ({ ...prev, header_template: e.target.value }));
              }}
              helperText="Must include {{secret}} and contain no newlines."
            />
          )}

          {policy.inject_mode === 'http_query' && (
            <TextField
              size="small"
              fullWidth
              label="Query Parameter"
              placeholder="api_key"
              value={policy.query_param ?? ''}
              disabled={loading || saving}
              onChange={(e) => {
                setSavedNotice(null);
                setPolicy((prev) => ({ ...prev, query_param: e.target.value }));
              }}
              helperText="Identifier only (e.g. api_key or token)."
            />
          )}

          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
            <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
              Allowed Hosts (exact host or *.domain.tld)
            </Typography>
            <Box sx={{ display: 'flex', gap: 1 }}>
              <TextField
                size="small"
                fullWidth
                placeholder="api.openai.com"
                value={hostInput}
                disabled={loading || saving}
                onChange={(e) => setHostInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    handleAddHost();
                  }
                }}
              />
              <Button variant="outlined" size="small" onClick={handleAddHost} disabled={loading || saving}>
                Add
              </Button>
            </Box>
            {policy.allowed_hosts.length > 0 ? (
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
                {policy.allowed_hosts.map((host) => (
                  <Chip
                    key={host}
                    size="small"
                    label={host}
                    onDelete={loading || saving ? undefined : () => handleRemoveHost(host)}
                    sx={{ fontFamily: 'var(--font-mono)', fontSize: '11px' }}
                  />
                ))}
              </Box>
            ) : (
              <Typography variant="caption" color="text.secondary">
                No allowed hosts configured — outbound HTTP injection is denied.
              </Typography>
            )}
          </Box>

          <Box sx={{ border: '1px solid', borderColor: policy.allow_raw_read ? 'warning.main' : 'var(--color-surface-variant)', borderRadius: '8px', p: 1.5 }}>
            <FormControlLabel
              control={
                <Switch
                  size="small"
                  color="warning"
                  checked={policy.allow_raw_read}
                  disabled={loading || saving}
                  onChange={(e) => handleToggleRawRead(e.target.checked)}
                  inputProps={{ 'aria-label': 'Allow raw secret read' }}
                />
              }
              label={
                <Typography variant="body2" sx={{ fontWeight: policy.allow_raw_read ? 600 : 400 }}>
                  Allow Raw Secret Read (Break-Glass)
                </Typography>
              }
            />
            {policy.allow_raw_read && (
              <Alert severity="warning" sx={{ mt: 1 }} data-testid="raw-read-warning">
                <Typography variant="caption" display="block" sx={{ mb: 1 }}>
                  Enabling raw secret reads exposes the plaintext credential to calling agents outside the proxy/scrubber boundary. Prefer HTTP Header or Subprocess Environment injection whenever possible.
                </Typography>
                <FormControlLabel
                  control={
                    <Switch
                      size="small"
                      color="warning"
                      checked={rawReadWarningAccepted}
                      onChange={(e) => setRawReadWarningAccepted(e.target.checked)}
                      inputProps={{ 'aria-label': 'Acknowledge raw read risk' }}
                    />
                  }
                  label={<Typography variant="caption" sx={{ fontWeight: 600 }}>I understand the risk</Typography>}
                />
              </Alert>
            )}
          </Box>

          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 1 }}>
            <Button
              size="small"
              color="error"
              variant="text"
              startIcon={<DeleteOutlineIcon fontSize="small" />}
              onClick={handleReset}
              disabled={loading || saving}
            >
              Reset Default Deny
            </Button>
            <Button
              size="small"
              variant="contained"
              color="primary"
              onClick={handleSave}
              disabled={loading || saving || (policy.allow_raw_read && !rawReadWarningAccepted)}
            >
              Save Policy
            </Button>
          </Box>
        </Box>
      </Collapse>

      <PolicyCopilotModal
        open={copilotOpen}
        handle={handle}
        currentPolicy={policy}
        onClose={() => setCopilotOpen(false)}
        onApply={(drafted) => {
          setError(null);
          setRawReadWarningAccepted(false);
          setPolicy({
            ...DEFAULT_POLICY_STATE,
            ...drafted,
            allowed_hosts: [...drafted.allowed_hosts],
            header_template: drafted.header_template ?? '',
            query_param: drafted.query_param ?? '',
          });
          setSavedNotice(
            'Policy Copilot draft loaded into editor. Review and click Save Policy to persist.'
          );
        }}
      />
    </Paper>
  );
}
