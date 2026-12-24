import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Box, InputBase, List, ListItem, ListItemIcon, ListItemText, Typography, Paper } from '@mui/material';
import { useTheme } from '@mui/material/styles';
import FolderIcon from '@mui/icons-material/FolderOpenOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import SearchIcon from '@mui/icons-material/SearchOutlined';
import AddCircleIcon from '@mui/icons-material/AddCircleOutlineOutlined';
import FlashOnIcon from '@mui/icons-material/FlashOnOutlined';
import WarningAmberIcon from '@mui/icons-material/WarningAmberOutlined';
import Fuse from 'fuse.js';
import { AppConfig } from '../../main/config';
import {
  DEFAULT_PASSWORD_LENGTH,
  QuickAccessCommand,
  QuickCreateDraft,
  buildPwgenArgs,
  extractGeneratedPassword,
  parseQuickAccessCommand,
} from '../utils/quickCreate';
import SeasonalOverlay from '../seasonal/SeasonalOverlay';

const matchesShortcut = (e: React.KeyboardEvent, shortcutStr: string): boolean => {
  if (!shortcutStr) return false;
  
  const parts = shortcutStr.split('+');
  const targetKey = parts[parts.length - 1].toLowerCase();
  
  const hasCtrl = parts.some(p => p.toLowerCase() === 'control' || p.toLowerCase() === 'ctrl' || p.toLowerCase() === 'commandorcontrol' || p.toLowerCase() === 'cmdorctrl');
  const hasAlt = parts.some(p => p.toLowerCase() === 'alt');
  const hasShift = parts.some(p => p.toLowerCase() === 'shift');
  const hasMeta = parts.some(p => p.toLowerCase() === 'command' || p.toLowerCase() === 'cmd' || p.toLowerCase() === 'meta');
  
  const ctrlOk = hasCtrl === e.ctrlKey;
  const altOk = hasAlt === e.altKey;
  const shiftOk = hasShift === e.shiftKey;
  const metaOk = hasMeta === e.metaKey;
  
  let eventKey = e.key.toLowerCase();
  if (e.key === ' ') {
    eventKey = 'space';
  }
  
  const codeKey = e.code.startsWith('Key') ? e.code.slice(3).toLowerCase() : e.code.toLowerCase();
  const keyMatches = eventKey === targetKey || codeKey === targetKey;
  
  return ctrlOk && altOk && shiftOk && metaOk && keyMatches;
};

const formatShortcutForDisplay = (shortcutStr: string): string => {
  if (!shortcutStr) return '';
  return shortcutStr
    .replace(/CommandOrControl/g, 'Ctrl')
    .replace(/Control/g, 'Ctrl')
    .replace(/Command/g, '⌘')
    .replace(/Meta/g, '⌘')
    .replace(/Alt/g, '⌥')
    .replace(/Shift/g, '⇧');
};

interface QuickAccessProps {
  config: AppConfig;
}

export default function QuickAccess({ config }: QuickAccessProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [query, setQuery] = useState('');
  const [secrets, setSecrets] = useState<string[]>([]);
  const [filtered, setFiltered] = useState<string[]>([]);
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [isCreatingInstant, setIsCreatingInstant] = useState(false);
  const [commandError, setCommandError] = useState('');
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);

  const activeCommand = useMemo(() => parseQuickAccessCommand(query), [query]);
  const instantDuplicate =
    activeCommand?.kind === 'instant-create' && secrets.includes(activeCommand.path);

  const defaultVaultIdRef = useRef<string | null>(null);
  const defaultVaultKindRef = useRef<'gopass' | 'age-git' | 'void-native' | null>(null);

  const resolveDefaultVault = async () => {
    if (!window.vault?.listVaults) {
      defaultVaultIdRef.current = null;
      defaultVaultKindRef.current = null;
      return null;
    }
    try {
      const list = await window.vault.listVaults();
      const target = list.find((v) => v.isDefault) || list[0] || null;
      defaultVaultIdRef.current = target?.id ?? null;
      defaultVaultKindRef.current = target?.kind ?? null;
      return target;
    } catch {
      defaultVaultIdRef.current = null;
      defaultVaultKindRef.current = null;
      return null;
    }
  };

  // Load secret paths on startup
  const fetchSecrets = async () => {
    const defaultVault = await resolveDefaultVault();
    if (defaultVault && defaultVault.kind !== 'gopass' && window.vault?.listEntries) {
      try {
        const entries = await window.vault.listEntries(defaultVault.id);
        const paths = entries.map((e) => e.path || e.id);
        setSecrets(paths);
        setFiltered(paths.slice(0, 50));
        return;
      } catch (err) {
        console.error('Failed to load secrets from default vault in QuickAccess:', err);
        return;
      }
    }
    if (window.gopass) {
      try {
        const paths = await window.gopass.listSecrets();
        setSecrets(paths);
        setFiltered(paths.slice(0, 50)); // default list top 50
      } catch (err) {
        console.error('Failed to load secrets in QuickAccess:', err);
      }
    }
  };

  useEffect(() => {
    fetchSecrets();

    const cleanups: Array<() => void> = [];

    // Listen to focus / show events from main process
    if (window.windowControl) {
      const unsub = window.windowControl.onShowQuickAccess(() => {
        setQuery('');
        setCommandError('');
        setIsCreatingInstant(false);
        setSelectedIndex(0);
        fetchSecrets();
        setTimeout(() => {
          inputRef.current?.focus();
        }, 50);
      });
      if (unsub) cleanups.push(unsub);
    }

    if (window.windowControl?.onPurgeVolatileState) {
      const unsubPurge = window.windowControl.onPurgeVolatileState(() => {
        setQuery('');
        setSecrets([]);
        setFiltered([]);
        setCommandError('');
        setIsCreatingInstant(false);
        setSelectedIndex(0);
      });
      if (unsubPurge) cleanups.push(unsubPurge);
    }

    if (window.gopass?.onSecretsChanged) {
      const unsubSecrets = window.gopass.onSecretsChanged(() => {
        fetchSecrets();
      });
      if (unsubSecrets) cleanups.push(unsubSecrets);
    }

    return () => {
      cleanups.forEach(fn => fn());
    };
  }, []);

  // Update fuzzy filtering on query change
  useEffect(() => {
    setCommandError('');
    if (!query) {
      setFiltered(secrets.slice(0, 50));
      setSelectedIndex(0);
      return;
    }

    if (activeCommand) {
      setFiltered([]);
      setSelectedIndex(0);
      return;
    }

    // Ultra-low latency fuzzy search using Fuse.js
    const start = performance.now();
    const fuse = new Fuse(secrets, {
      threshold: 0.4,
      distance: 100,
    });
    const results = fuse.search(query).map(r => r.item);
    const end = performance.now();
    
    // Ensure we meet the <30ms requirement
    const latency = end - start;
    if (latency > 30) {
      console.warn(`Fuzzy search latency exceeded 30ms: ${latency.toFixed(2)}ms`);
    }

    setFiltered(results);
    setSelectedIndex(0);
  }, [query, secrets, activeCommand]);

  const openQuickCreateWithDraft = async (draft?: QuickCreateDraft) => {
    if (!window.windowControl) return;
    if (window.windowControl.openQuickCreate) {
      await window.windowControl.openQuickCreate(draft);
    }
    if (window.windowControl.hideQuickAccess) {
      await window.windowControl.hideQuickAccess();
    }
  };

  const executeCommand = async (cmd: QuickAccessCommand) => {
    if (cmd.kind === 'open-quick-create') {
      await openQuickCreateWithDraft({
        type: 'website',
        domain: cmd.domain,
        username: cmd.username,
      });
      return;
    }

    // Avoid silently overwriting an existing secret on instant create
    if (secrets.includes(cmd.path)) {
      await openQuickCreateWithDraft({
        type: 'website',
        domain: cmd.domain,
        username: cmd.username,
      });
      return;
    }

    const pwgenFn = window.vault?.pwgen ?? window.gopass?.pwgen;
    if (isCreatingInstant || !pwgenFn || !window.windowControl) return;
    setIsCreatingInstant(true);
    setCommandError('');
    try {
      const rawGenerated = await pwgenFn(
        buildPwgenArgs({
          length: DEFAULT_PASSWORD_LENGTH,
          useSymbols: false,
          usePassphrase: false,
        })
      );
      const generatedPwd = extractGeneratedPassword(rawGenerated, false);
      const activeVaultId = defaultVaultIdRef.current;
      const activeVaultKind = defaultVaultKindRef.current;
      if (
        activeVaultId &&
        activeVaultKind &&
        activeVaultKind !== 'gopass' &&
        window.vault?.putEntry
      ) {
        await window.vault.putEntry(activeVaultId, {
          id: cmd.path,
          path: cmd.path,
          type: 'login',
          tags: [],
          updatedAt: Date.now(),
          brokerable: false,
          secret: generatedPwd,
          metadata: { username: cmd.username, url: cmd.url },
          body: '',
        });
      } else if (window.gopass) {
        await window.gopass.quickCreateSecret(
          cmd.path,
          generatedPwd,
          { username: cmd.username, url: cmd.url },
          ''
        );
      } else {
        throw new Error('No vault write API available.');
      }
      if (window.clipboard) {
        await window.clipboard.writeText(generatedPwd, true);
      } else if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(generatedPwd);
      }
      await window.windowControl.hideQuickAccess();
    } catch (err: any) {
      console.error('Instant create failed:', err);
      setCommandError(err?.message || 'Instant create failed');
    } finally {
      setIsCreatingInstant(false);
    }
  };

  const copyToClipboardAndClose = async (path: string, type: 'password' | 'username' | 'totp' = 'password') => {
    if (!window.windowControl) return;
    if (!window.vault?.copyField && !window.totp?.copyCodeForSecret && !window.gopass) return;
    try {
      setCommandError('');
      if (window.vault?.copyField) {
        const activeVaultId = defaultVaultIdRef.current;
        const activeVaultKind = defaultVaultKindRef.current;
        const result =
          activeVaultId && activeVaultKind && activeVaultKind !== 'gopass'
            ? await window.vault.copyField(path, type, activeVaultId)
            : await window.vault.copyField(path, type);
        if (type === 'totp' && result && !result.copied) {
          setCommandError('No TOTP configured for this secret');
          return;
        }
      } else if (type === 'totp' && window.totp?.copyCodeForSecret) {
        const activeVaultId = defaultVaultIdRef.current;
        const activeVaultKind = defaultVaultKindRef.current;
        const result =
          activeVaultId && activeVaultKind && activeVaultKind !== 'gopass'
            ? await window.totp.copyCodeForSecret(path, activeVaultId)
            : await window.totp.copyCodeForSecret(path);
        if (!result.copied) {
          setCommandError(result.reason || 'No TOTP configured for this secret');
          return;
        }
      } else if (window.gopass) {
        const data = await window.gopass.showSecret(path);
        let textToCopy = '';

        const getMetaCaseInsensitive = (obj: Record<string, string> | undefined, targetKey: string) => {
          if (!obj) return '';
          const foundKey = Object.keys(obj).find(k => k.toLowerCase() === targetKey.toLowerCase());
          return foundKey ? obj[foundKey] : '';
        };

        if (type === 'password') {
          textToCopy = data.password;
        } else if (type === 'username') {
          textToCopy = getMetaCaseInsensitive(data.metadata, 'username') ||
                       getMetaCaseInsensitive(data.metadata, 'login') ||
                       getMetaCaseInsensitive(data.metadata, 'user') ||
                       '';
        } else if (type === 'totp') {
          textToCopy = data.totpUri ||
                       getMetaCaseInsensitive(data.metadata, 'totp') ||
                       getMetaCaseInsensitive(data.metadata, 'otp') ||
                       '';
        }

        if (textToCopy) {
          if (window.clipboard) {
            await window.clipboard.writeText(textToCopy, type !== 'username');
          } else if (navigator.clipboard?.writeText) {
            await navigator.clipboard.writeText(textToCopy);
          }
        }
      }

      // Auto-close
      await window.windowControl.hideQuickAccess();
    } catch (err: any) {
      console.error(`Failed to retrieve secret to copy ${type}:`, err);
      if (type === 'totp') {
        setCommandError(err?.message || 'Failed to generate TOTP code');
      }
    }
  };

  // Keyboard Navigation
  const handleKeyDown = async (e: React.KeyboardEvent) => {
    // Local Ctrl+N / Ctrl+Shift+N (Cmd on macOS): open Quick Create even when search has 0 results
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') {
      e.preventDefault();
      if (activeCommand) {
        await openQuickCreateWithDraft({
          type: 'website',
          domain: activeCommand.domain,
          username: activeCommand.username,
        });
      } else {
        const trimmed = query.trim();
        await openQuickCreateWithDraft(
          trimmed && !trimmed.startsWith('/') ? { type: 'website', domain: trimmed } : { type: 'website' }
        );
      }
      return;
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex(prev => (prev < filtered.length - 1 ? prev + 1 : prev));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex(prev => (prev > 0 ? prev - 1 : prev));
    } else if (e.key === 'Escape') {
      e.preventDefault();
      if (window.windowControl) {
        await window.windowControl.hideQuickAccess();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();

      if (activeCommand) {
        await executeCommand(activeCommand);
        return;
      }

      if (filtered[selectedIndex]) {
        await copyToClipboardAndClose(filtered[selectedIndex], 'password');
      }
    } else {
      const activePath = filtered[selectedIndex];
      if (!activePath) return;

      const scPassword = config.application.shortcut_copy_password || 'Control+C';
      const scUsername = config.application.shortcut_copy_username || 'Alt+U';
      const scTotp = config.application.shortcut_copy_totp || 'Alt+O';
      const scEdit = config.application.shortcut_edit_secret || 'Alt+E';

      if (matchesShortcut(e, scPassword)) {
        e.preventDefault();
        await copyToClipboardAndClose(activePath, 'password');
      } else if (matchesShortcut(e, scUsername)) {
        e.preventDefault();
        await copyToClipboardAndClose(activePath, 'username');
      } else if (matchesShortcut(e, scTotp)) {
        e.preventDefault();
        await copyToClipboardAndClose(activePath, 'totp');
      } else if (matchesShortcut(e, scEdit)) {
        e.preventDefault();
        if (window.windowControl) {
          if (typeof localStorage !== 'undefined' && typeof localStorage.setItem === 'function') {
            localStorage.setItem('focused-secret-path', activePath);
          }
          await window.windowControl.openDashboard({ action: 'edit', path: activePath });
          await window.windowControl.hideQuickAccess();
        }
      }
    }
  };

  // Scroll active item into view
  useEffect(() => {
    if (listRef.current) {
      const activeElement = listRef.current.children[selectedIndex] as HTMLElement;
      if (activeElement) {
        activeElement.scrollIntoView({ block: 'nearest' });
      }
    }
  }, [selectedIndex]);

  return (
    <Box
      sx={{
        width: '100vw',
        height: '100vh',
        padding: '12px',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        alignItems: 'center',
        background: 'transparent',
      }}
    >
      <Paper
        className="glass-panel animate-fade-in"
        elevation={3}
        sx={{
          width: '100%',
          height: '100%',
          borderRadius: '24px',
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
          boxShadow: 'var(--elevation-3)',
          position: 'relative',
        }}
      >
        <SeasonalOverlay surface="quick-access" config={config} isDarkMode={isDarkMode} />
        {/* Search Input Area */}
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            padding: '16px 20px',
            borderBottom: '1px solid var(--color-surface-variant)',
            gap: 1.5,
          }}
        >
          <SearchIcon sx={{ color: 'var(--color-outline)' }} />
          <InputBase
            inputRef={inputRef}
            fullWidth
            autoFocus
            placeholder="Search secrets, paths, or commands..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            sx={{
              fontSize: '16px',
              fontFamily: 'var(--font-body)',
              color: 'var(--color-on-surface)',
            }}
          />
        </Box>

        {/* Results list */}
        <Box sx={{ flex: 1, overflowY: 'auto', padding: '8px' }}>
          {activeCommand ? (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              <List disablePadding>
                <ListItem
                  disablePadding
                  onClick={() => executeCommand(activeCommand)}
                  sx={{
                    padding: '10px 16px',
                    borderRadius: '12px',
                    cursor: isCreatingInstant ? 'wait' : 'pointer',
                    backgroundColor: instantDuplicate
                      ? 'rgba(245, 158, 11, 0.14)'
                      : 'var(--color-primary-container)',
                    color: instantDuplicate
                      ? '#f59e0b'
                      : 'var(--color-on-primary-container)',
                    border: instantDuplicate
                      ? '1px solid rgba(245, 158, 11, 0.4)'
                      : '1px solid transparent',
                  }}
                >
                  <ListItemIcon
                    sx={{
                      minWidth: 40,
                      color: instantDuplicate ? '#f59e0b' : 'var(--color-primary)',
                    }}
                  >
                    {instantDuplicate ? (
                      <WarningAmberIcon />
                    ) : activeCommand.kind === 'instant-create' ? (
                      <FlashOnIcon />
                    ) : (
                      <AddCircleIcon />
                    )}
                  </ListItemIcon>
                  <ListItemText
                    primary={
                      isCreatingInstant
                        ? `Creating ${activeCommand.label}...`
                        : activeCommand.label
                    }
                    secondary={
                      instantDuplicate
                        ? 'Already exists — press Enter to open Quick Create instead of overwriting'
                        : activeCommand.description
                    }
                    primaryTypographyProps={{ fontWeight: 600, fontSize: '14px' }}
                    secondaryTypographyProps={{
                      fontSize: '11.5px',
                      color: instantDuplicate ? '#f59e0b' : 'var(--color-primary)',
                    }}
                  />
                </ListItem>
              </List>
              {commandError && (
                <Typography
                  variant="caption"
                  role="alert"
                  sx={{ px: 2, color: '#ff6b6b', fontWeight: 500 }}
                >
                  {commandError}
                </Typography>
              )}
            </Box>
          ) : filtered.length === 0 ? (
            <Box sx={{ padding: '32px', textAlign: 'center', display: 'flex', flexDirection: 'column', gap: 1 }}>
              <Typography variant="body2" sx={{ color: 'var(--color-outline)' }}>
                No secrets found matching "{query}"
              </Typography>
              <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                Press <strong>Ctrl+N</strong> to create one in Quick Create
              </Typography>
            </Box>
          ) : (
            <List ref={listRef} disablePadding>
              {filtered.map((item, index) => {
                const parts = item.split('/');
                const name = parts[parts.length - 1];
                const folder = parts.slice(0, -1).join(' / ');
                const isSelected = index === selectedIndex;

                return (
                  <ListItem
                    key={item}
                    disablePadding
                    onClick={() => copyToClipboardAndClose(item, 'password')}
                    sx={{
                      padding: '8px 16px',
                      borderRadius: '12px',
                      cursor: 'pointer',
                      backgroundColor: isSelected ? 'var(--color-primary-container)' : 'transparent',
                      color: isSelected ? 'var(--color-on-primary-container)' : 'var(--color-on-surface)',
                      transition: 'background-color 100ms var(--easing-standard)',
                      '&:hover': {
                        backgroundColor: isSelected ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                      },
                      marginBottom: '4px',
                    }}
                  >
                    <ListItemIcon sx={{ minWidth: 40, color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)' }}>
                      {parts.length > 1 ? <FolderIcon size={20} /> : <KeyIcon size={20} />}
                    </ListItemIcon>
                    <ListItemText
                      primary={name}
                      secondary={folder || 'root'}
                      primaryTypographyProps={{
                        fontWeight: isSelected ? 500 : 400,
                        fontSize: '14px',
                      }}
                      secondaryTypographyProps={{
                        fontSize: '11px',
                        color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                      }}
                    />
                  </ListItem>
                );
              })}
            </List>
          )}
        </Box>

        {!activeCommand && commandError && (
          <Typography
            variant="caption"
            role="alert"
            sx={{ px: 2.5, pb: 1, color: '#ff6b6b', fontWeight: 500 }}
          >
            {commandError}
          </Typography>
        )}

        {/* Footer shortcuts */}
        <Box
          sx={{
            padding: '12px 20px',
            backgroundColor: 'var(--color-surface-variant)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            borderTop: '1px solid var(--color-surface-variant)',
          }}
        >
          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
            <span><strong>Ctrl+N</strong> Quick Create</span>
            <span>•</span>
            <span><strong>/new</strong> domain user</span>
            <span>•</span>
            <span><strong>{formatShortcutForDisplay(config.application.shortcut_copy_password || 'Control+C')}</strong> Pass</span>
            <span>•</span>
            <span><strong>{formatShortcutForDisplay(config.application.shortcut_copy_username || 'Alt+U')}</strong> User</span>
            <span>•</span>
            <span><strong>{formatShortcutForDisplay(config.application.shortcut_copy_totp || 'Alt+O')}</strong> TOTP</span>
            <span>•</span>
            <span><strong>{formatShortcutForDisplay(config.application.shortcut_edit_secret || 'Alt+E')}</strong> Edit</span>
          </Typography>
          <Typography variant="caption" sx={{ color: 'var(--color-outline)', fontWeight: 500 }}>
            Void (Q)
          </Typography>
        </Box>
      </Paper>
    </Box>
  );
}
