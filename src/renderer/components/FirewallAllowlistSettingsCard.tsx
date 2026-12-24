import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Typography,
} from '@mui/material';
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutlineOutlined';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import type { FirewallAllowlistRule } from '../../main/firewall/allowlistStore';

const CARD_SX = {
  p: 2.5,
  borderRadius: '16px',
  border: '1px solid var(--specular-edge)',
  backgroundColor: 'var(--color-surface)',
  boxShadow: 'var(--specular-edge-highlight)',
  display: 'flex',
  flexDirection: 'column',
  gap: 1.5,
} as const;

function formatRuleTimestamp(iso: string): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toLocaleString();
}

export default function FirewallAllowlistSettingsCard() {
  const [rules, setRules] = useState<FirewallAllowlistRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | '__all__' | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadRules = useCallback(async () => {
    const api = window.firewall;
    if (!api?.listAllowlist) return;
    setLoading(true);
    setError(null);
    try {
      const next = await api.listAllowlist();
      setRules(Array.isArray(next) ? next : []);
    } catch (err: any) {
      setError(`Failed to load firewall allowlist: ${err?.message || String(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadRules();
  }, [loadRules]);

  const handleRevoke = async (ruleId: string) => {
    const api = window.firewall;
    if (!api?.removeAllowlistRule) return;
    setBusyId(ruleId);
    setError(null);
    try {
      await api.removeAllowlistRule(ruleId);
      setRules((prev) => prev.filter((rule) => rule.id !== ruleId));
    } catch (err: any) {
      setError(`Failed to revoke allowlist rule: ${err?.message || String(err)}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleClearAll = async () => {
    const api = window.firewall;
    if (!api?.clearAllowlist) return;
    setBusyId('__all__');
    setError(null);
    try {
      await api.clearAllowlist();
      setRules([]);
    } catch (err: any) {
      setError(`Failed to clear allowlist: ${err?.message || String(err)}`);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Box sx={CARD_SX} data-testid="firewall-allowlist-settings-card">
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 1.5,
          flexWrap: 'wrap',
        }}
      >
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.25 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
            <ShieldOutlinedIcon fontSize="small" sx={{ color: 'var(--color-primary)' }} />
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              Privacy Firewall Allowlist
            </Typography>
          </Box>
          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
            Trusted destinations allowed to receive matching opaque handles without an intercept
            prompt. Raw secret plaintext is never stored.
          </Typography>
        </Box>

        <Button
          size="small"
          variant="outlined"
          color="warning"
          disabled={rules.length === 0 || busyId !== null || !window.firewall?.clearAllowlist}
          onClick={() => void handleClearAll()}
          startIcon={
            busyId === '__all__' ? <CircularProgress size={14} /> : <DeleteOutlineIcon fontSize="small" />
          }
          sx={{ textTransform: 'none', borderRadius: '8px' }}
        >
          Clear All
        </Button>
      </Box>

      {error && (
        <Alert severity="error" onClose={() => setError(null)} sx={{ py: 0.25 }}>
          {error}
        </Alert>
      )}

      {loading && rules.length === 0 ? (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 2 }}>
          <CircularProgress size={20} />
        </Box>
      ) : rules.length === 0 ? (
        <Typography
          variant="caption"
          data-testid="firewall-allowlist-empty"
          sx={{ color: 'var(--color-on-surface-variant)', py: 0.5 }}
        >
          No trusted destination rules saved. All detected outbound secrets will trigger an intercept card.
        </Typography>
      ) : (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
          {rules.map((rule) => (
            <Box
              key={rule.id}
              data-testid={`firewall-allowlist-rule-${rule.id}`}
              sx={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 1.5,
                flexWrap: 'wrap',
                px: 1.5,
                py: 1,
                borderRadius: '10px',
                border: '1px solid var(--specular-edge)',
                backgroundColor: 'var(--color-canvas)',
              }}
            >
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5, minWidth: 0, flex: 1 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                  <Chip
                    size="small"
                    variant="outlined"
                    label={rule.targetApp}
                    sx={{ fontSize: '11px', fontWeight: 600 }}
                  />
                  {rule.targetOrigin && (
                    <Chip
                      size="small"
                      variant="outlined"
                      label={rule.targetOrigin}
                      sx={{ fontFamily: 'var(--font-mono)', fontSize: '11px' }}
                    />
                  )}
                  <Chip
                    size="small"
                    label={rule.handle || 'All secrets'}
                    sx={{
                      fontFamily: rule.handle ? 'var(--font-mono)' : 'inherit',
                      fontSize: '11px',
                    }}
                  />
                </Box>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Added {formatRuleTimestamp(rule.createdAt)}
                </Typography>
              </Box>

              <Button
                size="small"
                variant="outlined"
                color="error"
                disabled={busyId !== null}
                onClick={() => void handleRevoke(rule.id)}
                sx={{ textTransform: 'none', borderRadius: '8px' }}
              >
                {busyId === rule.id ? 'Revoking...' : 'Revoke'}
              </Button>
            </Box>
          ))}
        </Box>
      )}
    </Box>
  );
}
