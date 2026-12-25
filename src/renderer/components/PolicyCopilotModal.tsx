import { useEffect, useMemo, useState } from 'react';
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
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Switch,
  TextField,
  Typography,
} from '@mui/material';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import CloudLocalityBadge from './CloudLocalityBadge';
import CloudCapabilityConfirmModal from './CloudCapabilityConfirmModal';
import type { BrokerInjectMode, CanonicalBrokerPolicy } from '../../main/broker/types';
import type {
  DraftBrokerPolicyResult,
  PolicyValidationIssue,
} from '../../main/core/ai/policyCopilot';

export interface PolicyCopilotModalProps {
  open: boolean;
  handle: string;
  currentPolicy?: CanonicalBrokerPolicy;
  onClose: () => void;
  /** Called strictly after explicit human review and confirmation; never auto-persists. */
  onApply: (policy: CanonicalBrokerPolicy) => void;
}

const POLICY_COPILOT_CLOUD_FIELDS = [
  'Static recognized provider prefix only (e.g., sk-proj-, ghp_ — never raw secrets)',
  'User-pasted public API documentation snippet (deterministically scrubbed before egress)',
];

const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const HOSTNAME_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const QUERY_PARAM_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

const SOURCE_LABELS: Record<DraftBrokerPolicyResult['source'], string> = {
  prefix: 'Local Prefix',
  ai: 'Tier-2 AI',
  hybrid: 'Hybrid (Prefix + AI)',
  default: 'Default Deny',
};

interface ClientValidationResult {
  valid: boolean;
  policy?: CanonicalBrokerPolicy;
  errors: PolicyValidationIssue[];
  warnings: PolicyValidationIssue[];
}

function validateClientHost(raw: string): { valid: boolean; normalized?: string; isWildcard?: boolean; error?: string } {
  if (!raw || raw.length > 253) {
    return { valid: false, error: 'Host pattern must be between 1 and 253 characters.' };
  }
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) {
    return { valid: false, error: 'Host pattern must not contain whitespace or control characters.' };
  }
  if (/[\\/?#@]/.test(raw)) {
    return { valid: false, error: 'Host pattern must not include scheme, path, query, fragment, or userinfo.' };
  }
  if (raw === '*') {
    return { valid: false, error: 'Bare wildcard "*" is rejected; specify an exact host or "*.domain.tld".' };
  }

  let candidate = raw.toLowerCase();
  if (candidate.startsWith('[') && candidate.endsWith(']')) {
    candidate = candidate.slice(1, -1);
  }
  const isWildcard = candidate.startsWith('*.');
  const domainPart = isWildcard ? candidate.slice(2) : candidate;

  if (!domainPart || domainPart.includes('*')) {
    return { valid: false, error: 'Wildcards are only allowed as a single leading "*." prefix.' };
  }

  // IPv4 check
  if (IPV4_RE.test(domainPart)) {
    const octets = domainPart.split('.').map(Number);
    if (octets.every((n) => n >= 0 && n <= 255)) {
      if (isWildcard) {
        return { valid: false, error: 'Wildcard patterns are not allowed for IP literals.' };
      }
      return { valid: true, normalized: domainPart, isWildcard: false };
    }
  }

  // Simple IPv6 literal allowance without wildcards
  if (domainPart.includes(':') && /^[0-9a-f:]+$/.test(domainPart) && !isWildcard) {
    return { valid: true, normalized: domainPart, isWildcard: false };
  }
  if (domainPart.includes(':')) {
    return { valid: false, error: 'Host pattern must not include a port or scheme.' };
  }
  if (domainPart.startsWith('.') || domainPart.endsWith('.')) {
    return { valid: false, error: 'Host pattern must not start or end with a dot.' };
  }

  const labels = domainPart.split('.');
  if (isWildcard && labels.length < 2) {
    return { valid: false, error: 'Wildcard host must specify at least a two-label suffix (e.g. "*.example.com").' };
  }
  if (!labels.every((l) => HOSTNAME_LABEL_RE.test(l))) {
    return { valid: false, error: `Invalid DNS label in host pattern: ${raw}` };
  }
  return { valid: true, normalized: isWildcard ? `*.${domainPart}` : domainPart, isWildcard };
}

function validateClientDraft(raw: unknown): ClientValidationResult {
  const errors: PolicyValidationIssue[] = [];
  const warnings: PolicyValidationIssue[] = [];

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    errors.push({
      code: 'INVALID_SCHEMA',
      field: 'policy',
      severity: 'error',
      message: 'Policy JSON must be a plain object.',
    });
    return { valid: false, errors, warnings };
  }

  const obj = raw as Record<string, unknown>;
  const brokerable = obj.brokerable === undefined ? true : Boolean(obj.brokerable);

  if (obj.allow_raw_read === true) {
    errors.push({
      code: 'RAW_READ_REJECTED',
      field: 'allow_raw_read',
      severity: 'error',
      message: 'allow_raw_read: true is rejected by Policy Copilot least-privilege validation.',
    });
  }

  const rawMode = obj.inject_mode ?? 'http_header';
  let mode: BrokerInjectMode = 'http_header';
  if (rawMode === 'raw' || rawMode === 'raw_break_glass') {
    errors.push({
      code: 'RAW_BREAK_GLASS_MODE',
      field: 'inject_mode',
      severity: 'error',
      message: 'inject_mode "raw_break_glass" is rejected in Policy Copilot drafts.',
    });
    mode = 'raw_break_glass';
  } else if (rawMode === 'http_header' || rawMode === 'http_query' || rawMode === 'env') {
    mode = rawMode;
  } else {
    errors.push({
      code: 'INVALID_INJECT_MODE',
      field: 'inject_mode',
      severity: 'error',
      message: `Invalid inject_mode "${String(rawMode)}". Expected http_header, http_query, or env.`,
    });
  }

  const normalizedHosts: string[] = [];
  if (obj.allowed_hosts !== undefined) {
    if (!Array.isArray(obj.allowed_hosts)) {
      errors.push({
        code: 'INVALID_HOST',
        field: 'allowed_hosts',
        severity: 'error',
        message: 'allowed_hosts must be an array of host strings.',
      });
    } else {
      for (const h of obj.allowed_hosts) {
        if (typeof h !== 'string') {
          errors.push({
            code: 'INVALID_HOST',
            field: 'allowed_hosts',
            severity: 'error',
            message: `Invalid host "${String(h)}": must be a string.`,
          });
          continue;
        }
        const trimmed = h.trim();
        const check = validateClientHost(trimmed);
        if (!check.valid || !check.normalized) {
          errors.push({
            code: trimmed.includes('*') ? 'WILDCARD_HOST_REJECTED' : 'INVALID_HOST',
            field: 'allowed_hosts',
            severity: 'error',
            message: `Rejected host "${trimmed}": ${check.error ?? 'invalid host pattern.'}`,
          });
          continue;
        }
        if (check.isWildcard) {
          warnings.push({
            code: 'SUBDOMAIN_WILDCARD_HOST',
            field: 'allowed_hosts',
            severity: 'warning',
            message: `Subdomain wildcard "${check.normalized}" is broad; prefer an exact host when possible.`,
          });
        }
        normalizedHosts.push(check.normalized);
      }
    }
  }

  if (brokerable && normalizedHosts.length === 0 && (mode === 'http_header' || mode === 'http_query')) {
    warnings.push({
      code: 'EMPTY_ALLOWED_HOSTS',
      field: 'allowed_hosts',
      severity: 'warning',
      message: 'No allowed_hosts configured — outbound HTTP injection will be denied.',
    });
  }

  let headerTemplate: string | undefined;
  const rawHeader = obj.header_template;
  if (rawHeader !== undefined && rawHeader !== '') {
    if (typeof rawHeader !== 'string') {
      errors.push({
        code: 'MALFORMED_HEADER_TEMPLATE',
        field: 'header_template',
        severity: 'error',
        message: 'header_template must be a string.',
      });
    } else if (CONTROL_CHAR_RE.test(rawHeader)) {
      errors.push({
        code: 'MALFORMED_HEADER_TEMPLATE',
        field: 'header_template',
        severity: 'error',
        message: 'header_template must not contain control characters or CRLF.',
      });
    } else {
      const colonIdx = rawHeader.indexOf(':');
      const headerName = colonIdx > 0 ? rawHeader.slice(0, colonIdx).trim() : '';
      const headerValue = colonIdx > 0 ? rawHeader.slice(colonIdx + 1).trim() : '';
      if (
        colonIdx <= 0 ||
        !HEADER_NAME_RE.test(headerName) ||
        !headerValue ||
        !headerValue.includes('{{secret}}')
      ) {
        errors.push({
          code: 'MALFORMED_HEADER_TEMPLATE',
          field: 'header_template',
          severity: 'error',
          message: 'header_template must follow "Header-Name: value" and include {{secret}}.',
        });
      } else {
        headerTemplate = `${headerName}: ${headerValue}`;
      }
    }
  } else if (brokerable && mode === 'http_header') {
    errors.push({
      code: 'MALFORMED_HEADER_TEMPLATE',
      field: 'header_template',
      severity: 'error',
      message: 'header_template is required for brokerable http_header policies.',
    });
  }

  let queryParam: string | undefined;
  const rawQuery = obj.query_param;
  if (rawQuery !== undefined && rawQuery !== '') {
    if (typeof rawQuery !== 'string' || !QUERY_PARAM_RE.test(rawQuery)) {
      errors.push({
        code: 'INVALID_QUERY_PARAM',
        field: 'query_param',
        severity: 'error',
        message: 'query_param must be a valid identifier (alphanumeric, "_", ".", "-", max 64 chars).',
      });
    } else {
      queryParam = rawQuery;
    }
  } else if (brokerable && mode === 'http_query') {
    errors.push({
      code: 'INVALID_QUERY_PARAM',
      field: 'query_param',
      severity: 'error',
      message: 'query_param is required for brokerable http_query policies.',
    });
  }

  let maxLeaseSeconds = 600;
  if (obj.max_lease_seconds !== undefined) {
    if (
      typeof obj.max_lease_seconds !== 'number' ||
      !Number.isFinite(obj.max_lease_seconds) ||
      obj.max_lease_seconds < 1 ||
      obj.max_lease_seconds > 3600
    ) {
      errors.push({
        code: 'INVALID_LEASE_SECONDS',
        field: 'max_lease_seconds',
        severity: 'error',
        message: 'max_lease_seconds must be a number between 1 and 3600.',
      });
    } else {
      maxLeaseSeconds = Math.floor(obj.max_lease_seconds);
    }
  }

  const requireTouch = obj.require_touch !== undefined ? Boolean(obj.require_touch) : true;
  if (!requireTouch) {
    warnings.push({
      code: 'TOUCH_DISABLED',
      field: 'require_touch',
      severity: 'warning',
      message: 'require_touch is false; prefer keeping touch/consent verification enabled.',
    });
  }

  if (errors.length > 0) {
    return { valid: false, errors, warnings };
  }

  const policy: CanonicalBrokerPolicy = {
    brokerable,
    allow_raw_read: false,
    allowed_hosts: Array.from(new Set(normalizedHosts)).sort(),
    inject_mode: mode,
    ...(headerTemplate !== undefined ? { header_template: headerTemplate } : {}),
    ...(queryParam !== undefined ? { query_param: queryParam } : {}),
    require_touch: requireTouch,
    max_lease_seconds: maxLeaseSeconds,
  };

  return { valid: true, policy, errors, warnings };
}

function summarizeDiff(
  before: CanonicalBrokerPolicy | undefined,
  after: CanonicalBrokerPolicy | undefined
): string[] {
  if (!before || !after) return [];
  const changes: string[] = [];
  if (before.brokerable !== after.brokerable) {
    changes.push(`brokerable: ${String(before.brokerable)} → ${String(after.brokerable)}`);
  }
  if (before.inject_mode !== after.inject_mode) {
    changes.push(`inject_mode: ${before.inject_mode} → ${after.inject_mode}`);
  }
  const beforeHosts = [...(before.allowed_hosts || [])].sort().join(', ') || '(none)';
  const afterHosts = [...(after.allowed_hosts || [])].sort().join(', ') || '(none)';
  if (beforeHosts !== afterHosts) {
    changes.push(`allowed_hosts: ${beforeHosts} → ${afterHosts}`);
  }
  if ((before.header_template ?? '') !== (after.header_template ?? '')) {
    changes.push(
      `header_template: ${before.header_template || '(none)'} → ${after.header_template || '(none)'}`
    );
  }
  if ((before.query_param ?? '') !== (after.query_param ?? '')) {
    changes.push(
      `query_param: ${before.query_param || '(none)'} → ${after.query_param || '(none)'}`
    );
  }
  if (before.require_touch !== after.require_touch) {
    changes.push(`require_touch: ${String(before.require_touch)} → ${String(after.require_touch)}`);
  }
  if (before.max_lease_seconds !== after.max_lease_seconds) {
    changes.push(`max_lease_seconds: ${before.max_lease_seconds} → ${after.max_lease_seconds}`);
  }
  return changes;
}

export default function PolicyCopilotModal({
  open,
  handle,
  currentPolicy,
  onClose,
  onApply,
}: PolicyCopilotModalProps) {
  const [tokenPrefix, setTokenPrefix] = useState('');
  const [docsSnippet, setDocsSnippet] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DraftBrokerPolicyResult | null>(null);
  const [jsonText, setJsonText] = useState('');
  const [reviewed, setReviewed] = useState(false);
  const [cloudActive, setCloudActive] = useState(false);
  const [cloudConfirmOpen, setCloudConfirmOpen] = useState(false);

  const aiApi = typeof window !== 'undefined' ? window.ai : undefined;

  useEffect(() => {
    if (!open) return;
    setTokenPrefix('');
    setDocsSnippet('');
    setError(null);
    setResult(null);
    setJsonText('');
    setReviewed(false);
    setCloudConfirmOpen(false);
    setCloudActive(false);

    if (aiApi?.getStatus) {
      aiApi
        .getStatus()
        .then((snap) => setCloudActive(Boolean(snap?.cloudActive)))
        .catch(() => setCloudActive(false));
    }
  }, [open, handle, aiApi]);

  const parsedJsonState = useMemo(() => {
    if (!jsonText.trim()) {
      return { parseError: null as string | null, value: null as Record<string, unknown> | null };
    }
    try {
      const parsed = JSON.parse(jsonText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { parseError: 'Policy JSON must be a plain object.', value: null };
      }
      return { parseError: null, value: parsed as Record<string, unknown> };
    } catch (err) {
      return {
        parseError: err instanceof Error ? err.message : 'Invalid JSON syntax.',
        value: null,
      };
    }
  }, [jsonText]);

  const liveValidation = useMemo(() => {
    if (!parsedJsonState.value) return null;
    return validateClientDraft(parsedJsonState.value);
  }, [parsedJsonState.value]);

  const diffLines = useMemo(
    () => summarizeDiff(currentPolicy, liveValidation?.policy),
    [currentPolicy, liveValidation?.policy]
  );

  const runDraft = async (opts?: { allowCloud?: boolean }) => {
    if (!aiApi?.draftBrokerPolicy) {
      setError('Policy Copilot IPC is unavailable in this environment.');
      return;
    }
    setLoading(true);
    setError(null);
    setReviewed(false);
    try {
      const drafted = await aiApi.draftBrokerPolicy({
        handle,
        tokenPrefix,
        docsSnippet,
        ...(opts?.allowCloud !== undefined ? { allowCloud: opts.allowCloud } : {}),
      });
      setResult(drafted);
      setCloudActive(Boolean(drafted.cloudActive));
      setJsonText(JSON.stringify(drafted.draft, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to draft broker policy.');
    } finally {
      setLoading(false);
    }
  };

  const updateField = (patch: Partial<CanonicalBrokerPolicy>) => {
    const base: Record<string, unknown> = parsedJsonState.value
      ? { ...parsedJsonState.value }
      : result
        ? { ...result.draft }
        : {
            brokerable: true,
            allow_raw_read: false,
            allowed_hosts: [],
            inject_mode: 'http_header',
            header_template: 'Authorization: Bearer {{secret}}',
            require_touch: true,
            max_lease_seconds: 600,
          };
    const next = { ...base, ...patch };
    setJsonText(JSON.stringify(next, null, 2));
    setReviewed(false);
  };

  const canApply =
    Boolean(liveValidation?.valid && liveValidation.policy) &&
    !parsedJsonState.parseError &&
    reviewed &&
    !loading;

  const handleApply = () => {
    if (!canApply || !liveValidation?.policy) return;
    onApply(liveValidation.policy);
    onClose();
  };

  const activeObj = parsedJsonState.value;

  return (
    <>
      <Dialog
        open={open}
        onClose={loading ? undefined : onClose}
        maxWidth="md"
        fullWidth
        aria-labelledby="policy-copilot-title"
        data-testid="policy-copilot-modal"
      >
        <DialogTitle
          id="policy-copilot-title"
          sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <AutoAwesomeOutlinedIcon fontSize="small" color="primary" />
            <Typography variant="subtitle1" component="span" sx={{ fontWeight: 700 }}>
              Policy Copilot
            </Typography>
          </Box>
          <CloudLocalityBadge cloudActive={cloudActive} />
        </DialogTitle>

        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          <Alert severity="info" icon={<ShieldOutlinedIcon fontSize="small" />} sx={{ py: 0.75 }}>
            <Typography variant="caption">
              Inspects known token prefixes locally — full secret values are never sent to any AI
              provider. Drafts require explicit human review and never auto-save. On{' '}
              <strong>VoidNativeBackend</strong> vaults, local trust-anchoring still enforces your
              approved policy.
            </Typography>
          </Alert>

          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            <TextField
              size="small"
              fullWidth
              type="password"
              autoComplete="off"
              label="Token Prefix (optional — e.g., ghp_, sk-proj-, sk-ant-, AKIA)"
              placeholder="sk-proj-"
              value={tokenPrefix}
              disabled={loading}
              onChange={(e) => setTokenPrefix(e.target.value)}
              inputProps={{ 'aria-label': 'Token prefix' }}
              helperText="Paste only a prefix if possible; if a full token is pasted, only the static prefix matches locally."
            />

            <TextField
              size="small"
              fullWidth
              multiline
              minRows={3}
              maxRows={6}
              label="Public API Docs Snippet (optional — uses Tier-2 AI when enabled)"
              placeholder="Paste public API endpoint/auth docs (e.g., POST https://api.example.com/v1 with Authorization: Bearer <token>)"
              value={docsSnippet}
              disabled={loading}
              onChange={(e) => setDocsSnippet(e.target.value)}
              inputProps={{ 'aria-label': 'API docs snippet' }}
            />

            <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
              <Button
                variant="contained"
                size="small"
                disabled={loading || !aiApi?.draftBrokerPolicy}
                onClick={() => void runDraft()}
                startIcon={
                  loading ? <CircularProgress size={14} color="inherit" /> : <AutoAwesomeOutlinedIcon fontSize="small" />
                }
                sx={{ textTransform: 'none', fontWeight: 600 }}
              >
                {loading ? 'Drafting...' : 'Draft Policy'}
              </Button>
            </Box>
          </Box>

          {error && (
            <Alert severity="error" onClose={() => setError(null)} data-testid="policy-copilot-error">
              {error}
            </Alert>
          )}

          {result?.aiErrorCode === 'CLOUD_CONFIRMATION_REQUIRED' && (
            <Alert
              severity="warning"
              data-testid="policy-copilot-cloud-confirm-banner"
              action={
                <Button
                  color="warning"
                  size="small"
                  variant="contained"
                  disabled={loading}
                  onClick={() => setCloudConfirmOpen(true)}
                  sx={{ textTransform: 'none', fontWeight: 600, whiteSpace: 'nowrap' }}
                >
                  Confirm Cloud Drafting
                </Button>
              }
            >
              <Typography variant="body2" sx={{ fontWeight: 600 }}>
                Cloud Tier-2 confirmation required for API docs drafting
              </Typography>
              <Typography variant="caption">
                Deterministic prefix draft is shown below. Confirm once to analyze the scrubbed
                public API docs snippet via Cloud Metadata AI.
              </Typography>
            </Alert>
          )}

          {result?.aiErrorMessage && result.aiErrorCode !== 'CLOUD_CONFIRMATION_REQUIRED' && (
            <Alert severity={result.aiErrorCode === 'TIER_0_FORBIDDEN' ? 'error' : 'warning'}>
              {result.aiErrorMessage}
            </Alert>
          )}

          {result && (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
                <Chip
                  size="small"
                  color="primary"
                  variant="outlined"
                  label={`Source: ${SOURCE_LABELS[result.source]}`}
                  data-testid="policy-copilot-source-chip"
                />
                {result.recognizedProvider && (
                  <Chip
                    size="small"
                    color="success"
                    variant="outlined"
                    label={`${result.recognizedProvider.providerLabel} (${result.recognizedProvider.matchedPrefix})`}
                    data-testid="policy-copilot-provider-chip"
                  />
                )}
                {result.docsScrubbedCount > 0 && (
                  <Chip
                    size="small"
                    color="warning"
                    variant="outlined"
                    label={`${result.docsScrubbedCount} secret pattern${result.docsScrubbedCount === 1 ? '' : 's'} scrubbed`}
                  />
                )}
              </Box>

              <Typography variant="caption" color="text.secondary">
                {result.rationale}
              </Typography>

              {result.recognizedProvider?.notes && (
                <Alert severity="info" sx={{ py: 0.5 }}>
                  <Typography variant="caption">{result.recognizedProvider.notes}</Typography>
                </Alert>
              )}

              {result.rejectedIssues.length > 0 && (
                <Alert severity="warning" data-testid="policy-copilot-rejected-alert">
                  <Typography variant="caption" sx={{ fontWeight: 700, display: 'block', mb: 0.5 }}>
                    Unsafe AI draft fields were rejected and stripped:
                  </Typography>
                  {result.rejectedIssues.map((issue, idx) => (
                    <Typography key={`${issue.code}-${idx}`} variant="caption" display="block">
                      • [{issue.code}] {issue.message}
                    </Typography>
                  ))}
                </Alert>
              )}

              {diffLines.length > 0 && (
                <Box
                  data-testid="policy-copilot-diff"
                  sx={{
                    p: 1.25,
                    borderRadius: '8px',
                    border: '1px solid var(--color-surface-variant)',
                    backgroundColor: 'rgba(103, 80, 164, 0.04)',
                  }}
                >
                  <Typography variant="caption" sx={{ fontWeight: 700, display: 'block', mb: 0.5 }}>
                    Changes vs. current policy:
                  </Typography>
                  {diffLines.map((line) => (
                    <Typography
                      key={line}
                      variant="caption"
                      display="block"
                      sx={{ fontFamily: 'var(--font-mono)' }}
                    >
                      {line}
                    </Typography>
                  ))}
                </Box>
              )}

              {/* Editable quick fields synced to JSON preview */}
              {activeObj && (
                <Box
                  sx={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 1.25,
                    p: 1.5,
                    borderRadius: '8px',
                    border: '1px solid var(--color-surface-variant)',
                  }}
                >
                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2 }}>
                    <FormControlLabel
                      control={
                        <Switch
                          size="small"
                          checked={Boolean(activeObj.brokerable)}
                          onChange={(e) => updateField({ brokerable: e.target.checked })}
                        />
                      }
                      label={<Typography variant="body2">Brokerable</Typography>}
                    />
                    <FormControlLabel
                      control={
                        <Switch
                          size="small"
                          checked={activeObj.require_touch !== false}
                          onChange={(e) => updateField({ require_touch: e.target.checked })}
                        />
                      }
                      label={<Typography variant="body2">Require Touch</Typography>}
                    />
                  </Box>
                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1.5 }}>
                    <FormControl size="small" sx={{ minWidth: 180 }}>
                      <InputLabel id="copilot-inject-mode-label">Injection Mode</InputLabel>
                      <Select
                        labelId="copilot-inject-mode-label"
                        label="Injection Mode"
                        value={String(activeObj.inject_mode ?? 'http_header')}
                        onChange={(e) =>
                          updateField({ inject_mode: e.target.value as BrokerInjectMode })
                        }
                      >
                        <MenuItem value="http_header">HTTP Header</MenuItem>
                        <MenuItem value="http_query">HTTP Query</MenuItem>
                        <MenuItem value="env">Environment</MenuItem>
                      </Select>
                    </FormControl>
                    <TextField
                      size="small"
                      type="number"
                      label="Max Lease (s)"
                      value={
                        typeof activeObj.max_lease_seconds === 'number'
                          ? activeObj.max_lease_seconds
                          : 600
                      }
                      inputProps={{ min: 1, max: 3600 }}
                      onChange={(e) =>
                        updateField({ max_lease_seconds: Number(e.target.value) })
                      }
                      sx={{ width: 150 }}
                    />
                    <TextField
                      size="small"
                      label="Allowed Hosts (comma-separated)"
                      value={
                        Array.isArray(activeObj.allowed_hosts)
                          ? activeObj.allowed_hosts.join(', ')
                          : ''
                      }
                      onChange={(e) =>
                        updateField({
                          allowed_hosts: e.target.value
                            .split(',')
                            .map((s) => s.trim())
                            .filter(Boolean),
                        })
                      }
                      sx={{ flex: '1 1 220px' }}
                    />
                  </Box>
                  {activeObj.inject_mode === 'http_header' && (
                    <TextField
                      size="small"
                      fullWidth
                      label="Header Template"
                      value={typeof activeObj.header_template === 'string' ? activeObj.header_template : ''}
                      onChange={(e) => updateField({ header_template: e.target.value })}
                    />
                  )}
                  {activeObj.inject_mode === 'http_query' && (
                    <TextField
                      size="small"
                      fullWidth
                      label="Query Parameter"
                      value={typeof activeObj.query_param === 'string' ? activeObj.query_param : ''}
                      onChange={(e) => updateField({ query_param: e.target.value })}
                    />
                  )}
                </Box>
              )}

              <TextField
                size="small"
                fullWidth
                multiline
                minRows={6}
                maxRows={12}
                label="Editable BrokerPolicy JSON Preview"
                value={jsonText}
                onChange={(e) => {
                  setJsonText(e.target.value);
                  setReviewed(false);
                }}
                error={Boolean(parsedJsonState.parseError || (liveValidation && !liveValidation.valid))}
                inputProps={{
                  'data-testid': 'policy-copilot-json-input',
                  style: { fontFamily: 'var(--font-mono)', fontSize: '12px' },
                }}
              />

              {parsedJsonState.parseError && (
                <Alert severity="error" data-testid="policy-copilot-validation-errors">
                  JSON parse error: {parsedJsonState.parseError}
                </Alert>
              )}

              {liveValidation && liveValidation.errors.length > 0 && (
                <Alert severity="error" data-testid="policy-copilot-validation-errors">
                  {liveValidation.errors.map((issue, idx) => (
                    <Typography key={`${issue.code}-${idx}`} variant="caption" display="block">
                      • [{issue.code}] {issue.message}
                    </Typography>
                  ))}
                </Alert>
              )}

              {liveValidation && liveValidation.warnings.length > 0 && (
                <Alert severity="warning" data-testid="policy-copilot-validation-warnings">
                  {liveValidation.warnings.map((issue, idx) => (
                    <Typography key={`${issue.code}-${idx}`} variant="caption" display="block">
                      • {issue.message}
                    </Typography>
                  ))}
                </Alert>
              )}

              <FormControlLabel
                control={
                  <Checkbox
                    size="small"
                    checked={reviewed}
                    onChange={(e) => setReviewed(e.target.checked)}
                    disabled={Boolean(parsedJsonState.parseError || !liveValidation?.valid)}
                    inputProps={{ 'aria-label': 'I reviewed this least-privilege policy draft' }}
                  />
                }
                label={
                  <Typography variant="body2">
                    I reviewed this least-privilege policy draft (loads into editor only; click Save
                    Policy to persist)
                  </Typography>
                }
              />
            </Box>
          )}
        </DialogContent>

        <DialogActions sx={{ px: 3, pb: 2 }}>
          <Button
            onClick={onClose}
            disabled={loading}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
          >
            Cancel
          </Button>
          <Button
            variant="contained"
            color="primary"
            disabled={!canApply}
            onClick={handleApply}
            sx={{ textTransform: 'none', borderRadius: '8px', fontWeight: 600 }}
          >
            Apply Draft to Editor
          </Button>
        </DialogActions>
      </Dialog>

      <CloudCapabilityConfirmModal
        open={cloudConfirmOpen}
        capability="draft_policy"
        workflowLabel="Policy Copilot"
        fieldsSent={POLICY_COPILOT_CLOUD_FIELDS}
        onCancel={() => setCloudConfirmOpen(false)}
        onConfirm={async () => {
          setCloudConfirmOpen(false);
          await runDraft({ allowCloud: true });
        }}
      />
    </>
  );
}
