import { useCallback, useEffect, useMemo, useState } from 'react';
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
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Step,
  StepLabel,
  Stepper,
  TextField,
  Typography,
} from '@mui/material';
import FolderOpenIcon from '@mui/icons-material/FolderOpenOutlined';
import SecurityIcon from '@mui/icons-material/SecurityOutlined';
import ContentCopyIcon from '@mui/icons-material/ContentCopyOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlineOutlined';
import LockIcon from '@mui/icons-material/LockOutlined';
import { VoidSingularity } from './motion';
import type {
  RepoOnboardingExecuteResult,
  RepoOnboardingPreviewResult,
  RepoOnboardingScanResult,
  RepoOnboardingVarAction,
  RepoOnboardingVarMapping,
} from '../../main/workflows/repoOnboarding';

const WIZARD_STEPS = [
  'Scan .env.example',
  'Map Variables',
  'Preview Artifacts',
  'Confirm & Execute',
] as const;

export interface RepoOnboardingWizardProps {
  open: boolean;
  onClose: () => void;
  onComplete?: (result: RepoOnboardingExecuteResult) => void;
  initialDirPath?: string;
}

interface VariableDraftState {
  key: string;
  action: RepoOnboardingVarAction;
  existingHandle: string;
  targetVaultId: string;
  targetPath: string;
  length: number;
}

export default function RepoOnboardingWizard({
  open,
  onClose,
  onComplete,
  initialDirPath,
}: RepoOnboardingWizardProps) {
  const [activeStep, setActiveStep] = useState(0);
  const [dirPath, setDirPath] = useState('');
  const [scanResult, setScanResult] = useState<RepoOnboardingScanResult | null>(null);
  const [variableDrafts, setVariableDrafts] = useState<Record<string, VariableDraftState>>({});
  const [previewResult, setPreviewResult] = useState<RepoOnboardingPreviewResult | null>(null);
  const [writeMcpConfig, setWriteMcpConfig] = useState(true);
  const [confirmed, setConfirmed] = useState(false);
  const [executeResult, setExecuteResult] = useState<RepoOnboardingExecuteResult | null>(null);
  const [isBusy, setIsBusy] = useState(false);
  const [isExecuting, setIsExecuting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [copiedMcp, setCopiedMcp] = useState(false);

  const resetWizard = useCallback(() => {
    setActiveStep(0);
    setDirPath('');
    setScanResult(null);
    setVariableDrafts({});
    setPreviewResult(null);
    setWriteMcpConfig(true);
    setConfirmed(false);
    setExecuteResult(null);
    setIsBusy(false);
    setIsExecuting(false);
    setErrorMessage(null);
    setCopiedMcp(false);
  }, []);

  useEffect(() => {
    if (open) {
      resetWizard();
      if (initialDirPath?.trim()) {
        setDirPath(initialDirPath.trim());
      }
    }
  }, [open, initialDirPath, resetWizard]);

  const buildMappings = useCallback((): RepoOnboardingVarMapping[] => {
    if (!scanResult) return [];
    return scanResult.variables.map((v) => {
      const draft = variableDrafts[v.key];
      const action: RepoOnboardingVarAction = draft?.action ?? v.suggestedAction;
      if (action === 'match_existing') {
        return {
          key: v.key,
          action,
          existingHandle: draft?.existingHandle ?? v.suggestedHandle ?? '',
        };
      }
      if (action === 'generate_new') {
        return {
          key: v.key,
          action,
          targetVaultId: draft?.targetVaultId || v.suggestedVaultId || scanResult.defaultVaultId,
          targetPath: draft?.targetPath || v.suggestedPath,
          pwgenOptions: {
            length: draft?.length ?? 32,
            useLower: true,
            useUpper: true,
            useDigits: true,
            useSymbols: true,
            avoidAmbiguous: true,
          },
        };
      }
      return { key: v.key, action: 'skip' };
    });
  }, [scanResult, variableDrafts]);

  const canProceedToPreview = useMemo(() => {
    if (!scanResult) return false;
    return scanResult.variables.every((v) => {
      const draft = variableDrafts[v.key];
      const action = draft?.action ?? v.suggestedAction;
      if (action === 'match_existing') {
        return Boolean((draft?.existingHandle ?? v.suggestedHandle ?? '').startsWith('void://'));
      }
      if (action === 'generate_new') {
        return Boolean((draft?.targetPath ?? v.suggestedPath).trim());
      }
      return true;
    });
  }, [scanResult, variableDrafts]);

  const runScanDirectory = async (targetPath: string) => {
    setErrorMessage(null);
    if (!window.workflows?.repoOnboardingScan) {
      setErrorMessage('Repo onboarding workflow API is unavailable in this environment.');
      return;
    }
    try {
      setDirPath(targetPath);
      setIsBusy(true);
      const result = await window.workflows.repoOnboardingScan(targetPath);
      setScanResult(result);
      const initialDrafts: Record<string, VariableDraftState> = {};
      for (const v of result.variables) {
        initialDrafts[v.key] = {
          key: v.key,
          action: v.suggestedAction,
          existingHandle: v.suggestedHandle ?? v.matches[0]?.handle ?? '',
          targetVaultId: v.suggestedVaultId || result.defaultVaultId,
          targetPath: v.suggestedPath,
          length: 32,
        };
      }
      setVariableDrafts(initialDrafts);
      setPreviewResult(null);
      setConfirmed(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setIsBusy(false);
    }
  };

  const handleSelectDirectory = async () => {
    setErrorMessage(null);
    if (!window.workflows?.selectRepoDirectory || !window.workflows?.repoOnboardingScan) {
      setErrorMessage('Repo onboarding workflow API is unavailable in this environment.');
      return;
    }

    try {
      const selected = await window.workflows.selectRepoDirectory();
      if (!selected) return;
      await runScanDirectory(selected);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    }
  };

  const updateDraft = (key: string, patch: Partial<VariableDraftState>) => {
    setVariableDrafts((prev) => {
      const current = prev[key];
      if (!current) return prev;
      return {
        ...prev,
        [key]: { ...current, ...patch },
      };
    });
  };

  const handlePreview = async () => {
    if (!scanResult || !window.workflows?.repoOnboardingPreview) return;
    setErrorMessage(null);
    setIsBusy(true);
    try {
      const preview = await window.workflows.repoOnboardingPreview({
        dirPath: scanResult.dirPath,
        mappings: buildMappings(),
        writeMcpConfig,
      });
      setPreviewResult(preview);
      setConfirmed(false);
      setActiveStep(2);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setIsBusy(false);
    }
  };

  const handleCopyMcpConfig = async () => {
    if (!previewResult) return;
    try {
      if (window.clipboard?.writeText) {
        await window.clipboard.writeText(previewResult.mcpConfigJson, false);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(previewResult.mcpConfigJson);
      }
      setCopiedMcp(true);
      setTimeout(() => setCopiedMcp(false), 2000);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExecute = async () => {
    if (!scanResult || !previewResult || !confirmed || !window.workflows?.repoOnboardingExecute) {
      return;
    }
    setErrorMessage(null);
    setActiveStep(3);
    setIsExecuting(true);
    try {
      const result = await window.workflows.repoOnboardingExecute({
        dirPath: scanResult.dirPath,
        mappings: buildMappings(),
        writeMcpConfig,
        mcpConfigFilename: previewResult.mcpConfigFilename,
        confirmed: true,
      });
      setExecuteResult(result);
      onComplete?.(result);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setIsExecuting(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={isExecuting ? undefined : onClose}
      fullWidth
      maxWidth="md"
      PaperProps={{
        sx: {
          borderRadius: '20px',
          border: '1px solid var(--color-surface-variant)',
          backgroundImage: 'none',
        },
      }}
    >
      <DialogTitle sx={{ pb: 1.5 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
          <SecurityIcon color="primary" />
          <Box>
            <Typography variant="h6" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
              Repo Onboarding for AI Agents
            </Typography>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              Scan .env.example → .env.void (opaque handles) + least-privilege BrokerPolicy + void-mcp
            </Typography>
          </Box>
        </Box>
      </DialogTitle>

      <DialogContent dividers sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
        <Stepper activeStep={activeStep} alternativeLabel>
          {WIZARD_STEPS.map((label) => (
            <Step key={label}>
              <StepLabel>{label}</StepLabel>
            </Step>
          ))}
        </Stepper>

        {errorMessage && (
          <Alert severity="error" onClose={() => setErrorMessage(null)}>
            {errorMessage}
          </Alert>
        )}

        {/* Step 1: Scan .env.example */}
        {activeStep === 0 && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Alert severity="info" icon={<LockIcon fontSize="small" />}>
              <Typography variant="body2" sx={{ fontWeight: 600, mb: 0.25 }}>
                Why only .env.example?
              </Typography>
              Void reads <code>.env.example</code>, <code>.env.sample</code>, or{' '}
              <code>.env.template</code> to discover <em>variable names</em> and write a safe,
              committable <code>.env.void</code> pointer file (zero real secrets on disk). To
              migrate an existing plaintext <code>.env</code>, use{' '}
              <strong>+ Import / Paste</strong> in the top bar first.
            </Alert>

            <Box
              sx={{
                p: 2.5,
                borderRadius: '14px',
                border: '1px dashed var(--color-outline-variant)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 2,
              }}
            >
              <Box sx={{ minWidth: 0 }}>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  Repository Directory
                </Typography>
                <Typography
                  variant="body2"
                  sx={{
                    fontFamily: dirPath ? 'var(--font-mono)' : 'inherit',
                    color: 'var(--color-on-surface-variant)',
                    wordBreak: 'break-all',
                  }}
                >
                  {dirPath || 'No directory selected yet.'}
                </Typography>
              </Box>
              <Box sx={{ display: 'flex', gap: 1, flexShrink: 0 }}>
                {dirPath && !scanResult && (
                  <Button
                    variant="contained"
                    onClick={() => void runScanDirectory(dirPath)}
                    disabled={isBusy}
                    sx={{ textTransform: 'none', borderRadius: '10px' }}
                  >
                    {isBusy ? 'Scanning…' : 'Scan'}
                  </Button>
                )}
                <Button
                  variant={dirPath && !scanResult ? 'outlined' : 'contained'}
                  startIcon={<FolderOpenIcon />}
                  onClick={handleSelectDirectory}
                  disabled={isBusy}
                  sx={{ textTransform: 'none', borderRadius: '10px', flexShrink: 0 }}
                >
                  {isBusy ? 'Scanning…' : 'Select Repository'}
                </Button>
              </Box>
            </Box>

            {scanResult && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                  <Chip
                    size="small"
                    color="primary"
                    label={`Template: ${scanResult.templateFile}`}
                  />
                  <Chip
                    size="small"
                    variant="outlined"
                    label={`${scanResult.variables.length} variable(s) discovered`}
                  />
                  {scanResult.excludedFiles.length > 0 && (
                    <Chip
                      size="small"
                      color="success"
                      variant="outlined"
                      label={`Excluded ${scanResult.excludedFiles.length} secret env file(s)`}
                    />
                  )}
                </Box>

                {scanResult.warnings.map((w, idx) => (
                  <Alert key={idx} severity="success">
                    {w}
                  </Alert>
                ))}
              </Box>
            )}
          </Box>
        )}

        {/* Step 2: Map Variables */}
        {activeStep === 1 && scanResult && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
              Map each variable from <code>{scanResult.templateFile}</code> to an existing vault
              entry, schedule CSPRNG generation for a new local dev secret, or skip it.
            </Typography>

            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25, maxHeight: 380, overflowY: 'auto', pr: 0.5 }}>
              {scanResult.variables.map((v) => {
                const draft = variableDrafts[v.key];
                const action = draft?.action ?? v.suggestedAction;
                return (
                  <Box
                    key={v.key}
                    sx={{
                      p: 1.75,
                      borderRadius: '12px',
                      border: '1px solid var(--color-surface-variant)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 1.25,
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1.5, flexWrap: 'wrap' }}>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                        <Typography
                          variant="body2"
                          sx={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}
                        >
                          {v.key}
                        </Typography>
                        <Chip
                          size="small"
                          label={v.isLikelySecret ? 'Secret' : 'Config'}
                          color={v.isLikelySecret ? 'warning' : 'default'}
                          variant="outlined"
                        />
                      </Box>

                      <FormControl size="small" sx={{ minWidth: 200 }}>
                        <InputLabel id={`action-label-${v.key}`}>Action</InputLabel>
                        <Select
                          labelId={`action-label-${v.key}`}
                          label="Action"
                          value={action}
                          onChange={(e) =>
                            updateDraft(v.key, {
                              action: e.target.value as RepoOnboardingVarAction,
                            })
                          }
                        >
                          <MenuItem value="match_existing">Match existing entry</MenuItem>
                          <MenuItem value="generate_new">Generate new (CSPRNG)</MenuItem>
                          <MenuItem value="skip">Skip</MenuItem>
                        </Select>
                      </FormControl>
                    </Box>

                    {v.comment && (
                      <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                        {v.comment}
                      </Typography>
                    )}

                    {action === 'match_existing' && (
                      <TextField
                        size="small"
                        fullWidth
                        label={`Vault handle for ${v.key}`}
                        placeholder="void://default/api/example"
                        value={draft?.existingHandle ?? ''}
                        onChange={(e) => updateDraft(v.key, { existingHandle: e.target.value })}
                        helperText={
                          v.matches.length > 0
                            ? `Best match: ${v.matches[0].handle} (${v.matches[0].reason})`
                            : 'Enter an opaque void://<vault>/<entry> handle.'
                        }
                        sx={{
                          '& .MuiInputBase-input': { fontFamily: 'var(--font-mono)', fontSize: '12px' },
                        }}
                      />
                    )}

                    {action === 'generate_new' && (
                      <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
                        <TextField
                          size="small"
                          label="Vault ID"
                          value={draft?.targetVaultId ?? scanResult.defaultVaultId}
                          onChange={(e) => updateDraft(v.key, { targetVaultId: e.target.value })}
                          sx={{ width: 150 }}
                        />
                        <TextField
                          size="small"
                          label="Entry Path"
                          value={draft?.targetPath ?? v.suggestedPath}
                          onChange={(e) => updateDraft(v.key, { targetPath: e.target.value })}
                          sx={{
                            flex: 1,
                            minWidth: 200,
                            '& .MuiInputBase-input': { fontFamily: 'var(--font-mono)', fontSize: '12px' },
                          }}
                        />
                        <TextField
                          size="small"
                          type="number"
                          label="Length"
                          inputProps={{ min: 16, max: 128 }}
                          value={draft?.length ?? 32}
                          onChange={(e) =>
                            updateDraft(v.key, {
                              length: Math.max(16, Math.min(128, Number(e.target.value) || 32)),
                            })
                          }
                          sx={{ width: 95 }}
                        />
                      </Box>
                    )}
                  </Box>
                );
              })}
            </Box>
          </Box>
        )}

        {/* Step 3: Preview Artifacts */}
        {activeStep === 2 && previewResult && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Alert severity="info">
              Nothing has been written yet. Review the artifacts below and check the confirmation
              box to execute.
            </Alert>

            <Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.75 }}>
                .env.void (Opaque handles only — zero raw secrets)
              </Typography>
              <Box
                component="pre"
                data-testid="env-void-preview"
                sx={{
                  m: 0,
                  p: 1.5,
                  borderRadius: '10px',
                  border: '1px solid var(--color-surface-variant)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '12px',
                  overflowX: 'auto',
                  maxHeight: 160,
                }}
              >
                {previewResult.envVoidContent}
              </Box>
            </Box>

            <Box>
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.75 }}>
                Drafted Least-Privilege BrokerPolicy Rules ({previewResult.draftPolicies.length})
              </Typography>
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1, maxHeight: 160, overflowY: 'auto' }}>
                {previewResult.draftPolicies.map((dp) => (
                  <Box
                    key={dp.handle}
                    sx={{
                      p: 1.25,
                      borderRadius: '10px',
                      border: '1px solid var(--color-surface-variant)',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 0.5,
                    }}
                  >
                    <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                      {dp.key} → {dp.handle}
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
                      <Chip size="small" label={`mode: ${dp.policy.inject_mode}`} variant="outlined" />
                      <Chip
                        size="small"
                        label={
                          dp.policy.allowed_hosts.length > 0
                            ? `hosts: ${dp.policy.allowed_hosts.join(', ')}`
                            : 'hosts: none (env)'
                        }
                        variant="outlined"
                      />
                      <Chip size="small" color="primary" label="require_touch: true" variant="outlined" />
                      <Chip size="small" color="success" label="allow_raw_read: false" variant="outlined" />
                    </Box>
                  </Box>
                ))}
                {previewResult.draftPolicies.length === 0 && (
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    No broker policies drafted (all variables skipped).
                  </Typography>
                )}
              </Box>
            </Box>

            <Box>
              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 0.75 }}>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  void-mcp Client Configuration ({previewResult.mcpConfigFilename})
                </Typography>
                <Button
                  size="small"
                  startIcon={copiedMcp ? <CheckCircleIcon /> : <ContentCopyIcon />}
                  onClick={handleCopyMcpConfig}
                  sx={{ textTransform: 'none' }}
                >
                  {copiedMcp ? 'Copied' : 'Copy JSON'}
                </Button>
              </Box>
              <Box
                component="pre"
                data-testid="mcp-config-preview"
                sx={{
                  m: 0,
                  p: 1.5,
                  borderRadius: '10px',
                  border: '1px solid var(--color-surface-variant)',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '12px',
                  overflowX: 'auto',
                }}
              >
                {previewResult.mcpConfigJson}
              </Box>
              <FormControlLabel
                control={
                  <Checkbox
                    size="small"
                    checked={writeMcpConfig}
                    onChange={(e) => setWriteMcpConfig(e.target.checked)}
                  />
                }
                label={
                  <Typography variant="body2">
                    Write <code>{previewResult.mcpConfigFilename}</code> into repository root
                  </Typography>
                }
              />
            </Box>

            <Box
              sx={{
                p: 1.5,
                borderRadius: '12px',
                border: '1px solid var(--color-primary)',
                backgroundColor: 'rgba(103, 80, 164, 0.06)',
              }}
            >
              <FormControlLabel
                control={
                  <Checkbox
                    checked={confirmed}
                    onChange={(e) => setConfirmed(e.target.checked)}
                    inputProps={{ 'aria-label': 'Confirm onboarding execution' }}
                  />
                }
                label={
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>
                    I confirm generating {previewResult.plannedSecrets.length} CSPRNG secret(s), saving{' '}
                    {previewResult.draftPolicies.length} least-privilege BrokerPolicy rule(s), and
                    writing <code>.env.void</code>
                    {writeMcpConfig ? ` and ${previewResult.mcpConfigFilename}` : ''}.
                  </Typography>
                }
              />
            </Box>
          </Box>
        )}

        {/* Step 4: Confirmed Execution */}
        {activeStep === 3 && (
          <Box
            sx={{
              py: 3,
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 2,
              textAlign: 'center',
            }}
          >
            {isExecuting && (
              <>
                <VoidSingularity
                  variant="dual-phase-plasma"
                  size={64}
                  label="Executing repository onboarding"
                />
                <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                  Applying zero-exposure repository configuration…
                </Typography>
                <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Generating CSPRNG secrets in memory, saving least-privilege BrokerPolicy rules,
                  and writing opaque handle artifacts.
                </Typography>
              </>
            )}

            {!isExecuting && executeResult && (
              <Box sx={{ width: '100%', textAlign: 'left', display: 'flex', flexDirection: 'column', gap: 1.5 }}>
                <Alert severity={executeResult.ok ? 'success' : 'warning'}>
                  {executeResult.ok
                    ? 'Repository onboarding complete. Zero raw secrets were written to disk.'
                    : `Repository onboarding completed with ${executeResult.errors.length} issue(s).`}
                </Alert>

                {executeResult.errors.map((err, idx) => (
                  <Alert key={idx} severity="error">
                    {err}
                  </Alert>
                ))}

                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Written Files ({executeResult.writtenFiles.length})
                  </Typography>
                  {executeResult.writtenFiles.map((f) => (
                    <Typography key={f} variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                      • {f}
                    </Typography>
                  ))}
                </Box>

                {executeResult.createdSecrets.length > 0 && (
                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                    <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                      Created Vault Secrets ({executeResult.createdSecrets.length})
                    </Typography>
                    {executeResult.createdSecrets.map((h) => (
                      <Typography key={h} variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                        • {h}
                      </Typography>
                    ))}
                  </Box>
                )}

                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Saved Broker Policies ({executeResult.policiesSaved.length})
                  </Typography>
                  {executeResult.policiesSaved.map((h) => (
                    <Typography key={h} variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                      • {h}
                    </Typography>
                  ))}
                </Box>

                <Box
                  data-testid="repo-onboarding-run-guide"
                  sx={{
                    mt: 1,
                    p: 2,
                    borderRadius: '12px',
                    border: '1px solid var(--specular-edge, rgba(124,58,237,0.3))',
                    backgroundColor: 'rgba(124, 58, 237, 0.06)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 0.75,
                  }}
                >
                  <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                    How to run your app now (secrets stay in RAM)
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    <code>void run</code> automatically loads <code>.env.void</code>, resolves{' '}
                    <code>void://</code> pointers via Gatekeeper, and passes them strictly in RAM:
                  </Typography>
                  <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                    • Node / Python / Go: <strong>void run -- npm run dev</strong>
                  </Typography>
                  <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                    • Docker Compose: <strong>void run -- docker compose up</strong>
                  </Typography>
                  <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)' }}>
                    • Single Container: <strong>void run -- docker run -e API_KEY my-image</strong>
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Need the <code>void</code> command in your terminal? Click{' '}
                    <strong>Install `void` CLI to PATH</strong> under{' '}
                    <strong>Integrations &amp; AI Agents</strong>.
                  </Typography>
                </Box>
              </Box>
            )}
          </Box>
        )}
      </DialogContent>

      <DialogActions sx={{ px: 3, py: 2 }}>
        {activeStep < 3 && (
          <Button onClick={onClose} sx={{ textTransform: 'none' }}>
            Cancel
          </Button>
        )}

        {activeStep === 0 && (
          <Button
            variant="contained"
            onClick={() => setActiveStep(1)}
            disabled={!scanResult || isBusy}
            sx={{ textTransform: 'none', borderRadius: '10px' }}
          >
            Next: Map Variables
          </Button>
        )}

        {activeStep === 1 && (
          <>
            <Button onClick={() => setActiveStep(0)} sx={{ textTransform: 'none' }}>
              Back
            </Button>
            <Button
              variant="contained"
              onClick={handlePreview}
              disabled={!canProceedToPreview || isBusy}
              sx={{ textTransform: 'none', borderRadius: '10px' }}
            >
              {isBusy ? 'Generating Preview…' : 'Preview Artifacts'}
            </Button>
          </>
        )}

        {activeStep === 2 && (
          <>
            <Button onClick={() => setActiveStep(1)} sx={{ textTransform: 'none' }}>
              Back
            </Button>
            <Button
              variant="contained"
              color="primary"
              onClick={handleExecute}
              disabled={!confirmed || isBusy}
              sx={{ textTransform: 'none', borderRadius: '10px' }}
            >
              Confirm &amp; Execute
            </Button>
          </>
        )}

        {activeStep === 3 && (
          <Button
            variant="contained"
            onClick={onClose}
            disabled={isExecuting}
            sx={{ textTransform: 'none', borderRadius: '10px' }}
          >
            Done
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}
