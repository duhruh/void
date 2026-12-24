import { execFile } from 'child_process';

export type DestinationRiskCategory =
  | 'ai_chat'
  | 'messaging'
  | 'issue_tracker'
  | 'browser'
  | 'terminal_ide'
  | 'unknown';

export type OsPermissionState = 'granted' | 'denied' | 'limited' | 'unavailable';

export interface DestinationPermissionStatus {
  platform: NodeJS.Platform;
  foregroundInspection: OsPermissionState;
  clipboardMonitoring: OsPermissionState;
  waylandSession: boolean;
  browserExtensionConnected: boolean;
  accessibilityGranted?: boolean;
  inputMonitoringGranted?: boolean;
  guidance?: string;
}

export interface ForegroundAppInfo {
  appName: string;
  windowTitle?: string;
  bundleId?: string;
  processName?: string;
  pid?: number;
  urlHint?: string;
  riskCategory: DestinationRiskCategory;
  source: 'os-probe' | 'fallback';
  observedAt: number;
}

export interface RawForegroundProbeResult {
  appName: string;
  windowTitle?: string;
  bundleId?: string;
  processName?: string;
  pid?: number;
  urlHint?: string;
}

export interface ProbePermissionResult {
  accessibilityGranted?: boolean;
  inputMonitoringGranted?: boolean;
  waylandSession?: boolean;
  foregroundInspection?: OsPermissionState;
  clipboardMonitoring?: OsPermissionState;
  guidance?: string;
}

export interface TargetInspectorProbe {
  inspectForeground?(): Promise<RawForegroundProbeResult | null>;
  getPermissionStatus?(): Promise<ProbePermissionResult>;
}

export interface TargetInspectorOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  probe?: TargetInspectorProbe;
  isBrowserExtensionConnected?: () => boolean;
  now?: () => number;
  probeTimeoutMs?: number;
}

export const DEFAULT_PROBE_TIMEOUT_MS = 2000;

interface RiskRule {
  category: Exclude<DestinationRiskCategory, 'unknown'>;
  patterns: readonly RegExp[];
}

const RISK_RULES: readonly RiskRule[] = [
  {
    category: 'ai_chat',
    patterns: [
      /\bchatgpt\b/i,
      /\bopenai\b/i,
      /\bclaude\b/i,
      /\banthropic\b/i,
      /\bgemini\b/i,
      /\bperplexity\b/i,
      /\bcopilot\b/i,
      /\bdeepseek\b/i,
      /\bmistral\b/i,
      /\bgrok\b/i,
      /\bnotebooklm\b/i,
      /\blm\s*studio\b/i,
      /\bcharacter\.ai\b/i,
      /(?:^|[.\s/-])poe\.com\b/i,
      /^poe$/i,
    ],
  },
  {
    category: 'messaging',
    patterns: [
      /\bslack\b/i,
      /\bdiscord\b/i,
      /\bmicrosoft\s*teams\b/i,
      /\bteams\.microsoft\.com\b/i,
      /\bteams\b/i,
      /\btelegram\b/i,
      /\bwhatsapp\b/i,
      /\bsignal\b/i,
      /\bmattermost\b/i,
      /\bzulip\b/i,
      /\brocket\.?chat\b/i,
      /\bgoogle\s*chat\b/i,
      /\bimessage\b/i,
      /\bwebex\b/i,
      /\belement\b/i,
      /^messages$/i,
    ],
  },
  {
    category: 'issue_tracker',
    patterns: [
      /\bjira\b/i,
      /\blinear\b/i,
      /\bgithub\b/i,
      /\bgitlab\b/i,
      /\bbitbucket\b/i,
      /\bazure\s*devops\b/i,
      /\basana\b/i,
      /\btrello\b/i,
      /\bnotion\b/i,
      /\bconfluence\b/i,
      /\byoutrack\b/i,
      /\bbugzilla\b/i,
      /\bzendesk\b/i,
      /\bintercom\b/i,
      /\bpagerduty\b/i,
      /\bshortcut\.com\b/i,
    ],
  },
  {
    category: 'terminal_ide',
    patterns: [
      /\bvisual\s*studio\s*code\b/i,
      /\bvscode\b/i,
      /\bcom\.microsoft\.vscode\b/i,
      /\bcursor\b/i,
      /\bwindsurf\b/i,
      /\bneovim\b/i,
      /\bnvim\b/i,
      /\bvim\b/i,
      /\bemacs\b/i,
      /\bwebstorm\b/i,
      /\bintellij\b/i,
      /\bpycharm\b/i,
      /\bgoland\b/i,
      /\bclion\b/i,
      /\brider\b/i,
      /\brustrover\b/i,
      /\bxcode\b/i,
      /\bandroid\s*studio\b/i,
      /\bjetbrains\b/i,
      /\bwindowsterminal\b/i,
      /\bwindows\s*terminal\b/i,
      /\bterminal\b/i,
      /\biterm2?\b/i,
      /\balacritty\b/i,
      /\bkitty\b/i,
      /\bwezterm\b/i,
      /\bwarp\b/i,
      /\bghostty\b/i,
      /\bkonsole\b/i,
      /\bgnome-terminal\b/i,
      /\bpowershell\b/i,
      /\bpwsh\b/i,
      /\bbash\b/i,
      /\bzsh\b/i,
      /\btmux\b/i,
      /\bhyper\b/i,
      /\btabby\b/i,
      /^code(?:\.exe)?$/i,
      /^zed(?:\.exe)?$/i,
      /^wt(?:\.exe)?$/i,
      /^cmd(?:\.exe)?$/i,
    ],
  },
  {
    category: 'browser',
    patterns: [
      /\bgoogle\s*chrome\b/i,
      /\bchrome(?:\.exe)?\b/i,
      /\bchromium\b/i,
      /\bbrave(?:\s*browser)?\b/i,
      /\bmicrosoft\s*edge\b/i,
      /\bmsedge(?:\.exe)?\b/i,
      /\bfirefox\b/i,
      /\bsafari\b/i,
      /\bvivaldi\b/i,
      /\bopera\b/i,
      /\bzen\s*browser\b/i,
      /\blibrewolf\b/i,
      /\bwaterfox\b/i,
      /\borion\b/i,
      /\bcompany\.thebrowser\.browser\b/i,
      /^arc(?:\.exe)?$/i,
    ],
  },
];

/**
 * Pure risk classifier mapping foreground app metadata and optional browser origin
 * to a privacy firewall risk category.
 * High-risk site/service signals (AI chat, messaging, issue tracker) take precedence
 * over generic browser classification.
 */
export function classifyDestinationRisk(
  info: Pick<RawForegroundProbeResult, 'appName' | 'windowTitle' | 'bundleId' | 'processName' | 'urlHint'>,
  originHostname?: string
): DestinationRiskCategory {
  const highRiskFields = [originHostname, info.urlHint, info.windowTitle, info.appName, info.bundleId, info.processName]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0);

  for (const category of ['ai_chat', 'messaging', 'issue_tracker'] as const) {
    const rule = RISK_RULES.find((r) => r.category === category);
    if (!rule) continue;
    if (highRiskFields.some((field) => rule.patterns.some((re) => re.test(field)))) {
      return category;
    }
  }

  const appFields = [info.appName, info.processName, info.bundleId]
    .filter((v): v is string => typeof v === 'string' && v.trim().length > 0);

  for (const category of ['terminal_ide', 'browser'] as const) {
    const rule = RISK_RULES.find((r) => r.category === category);
    if (!rule) continue;
    if (appFields.some((field) => rule.patterns.some((re) => re.test(field)))) {
      return category;
    }
  }

  if (originHostname && originHostname.trim().length > 0) {
    return 'browser';
  }

  return 'unknown';
}

export function isWaylandEnvironment(env: NodeJS.ProcessEnv = process.env): boolean {
  const sessionType = (env.XDG_SESSION_TYPE || '').trim().toLowerCase();
  if (sessionType === 'wayland') {
    return true;
  }
  return Boolean((env.WAYLAND_DISPLAY || '').trim());
}

const WINDOWS_FOREGROUND_SCRIPT = [
  'Add-Type -TypeDefinition @"',
  'using System;',
  'using System.Runtime.InteropServices;',
  'public static class VoidFgWin {',
  '  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();',
  '  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);',
  '}',
  '"@ -ErrorAction SilentlyContinue;',
  '$h = [VoidFgWin]::GetForegroundWindow();',
  'if ($h -eq [IntPtr]::Zero) { exit 0 }',
  '[uint32]$wpid = 0;',
  '[void][VoidFgWin]::GetWindowThreadProcessId($h, [ref]$wpid);',
  'if ($wpid -eq 0) { exit 0 }',
  '$p = Get-Process -Id $wpid -ErrorAction SilentlyContinue;',
  'if (-not $p) { exit 0 }',
  '$obj = @{ appName = $p.ProcessName; processName = $p.ProcessName; windowTitle = $p.MainWindowTitle; pid = [int]$wpid };',
  '$obj | ConvertTo-Json -Compress',
].join(' ');

const MACOS_FOREGROUND_SCRIPT = [
  'ObjC.import("Foundation");',
  'var se = Application("System Events");',
  'var procs = se.applicationProcesses.whose({ frontmost: true });',
  'if (procs.length === 0) { JSON.stringify(null); } else {',
  '  var p = procs[0];',
  '  var name = p.name() || "";',
  '  var bundleId = "";',
  '  try { bundleId = p.bundleIdentifier() || ""; } catch (e) {}',
  '  var pid = 0;',
  '  try { pid = Number(p.unixId()) || 0; } catch (e) {}',
  '  var title = "";',
  '  try { var ws = p.windows(); if (ws.length > 0) { title = ws[0].name() || ""; } } catch (e) {}',
  '  JSON.stringify({ appName: name, processName: name, bundleId: bundleId, windowTitle: title, pid: pid });',
  '}',
].join(' ');

function execFileText(
  command: string,
  args: string[],
  timeoutMs: number
): Promise<{ ok: true; stdout: string } | { ok: false; stderr: string; message: string }> {
  return new Promise((resolve) => {
    execFile(
      command,
      args,
      { windowsHide: true, timeout: timeoutMs, encoding: 'utf8', maxBuffer: 64 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          resolve({
            ok: false,
            stderr: typeof stderr === 'string' ? stderr : '',
            message: err.message || 'execFile failed',
          });
          return;
        }
        resolve({ ok: true, stdout: typeof stdout === 'string' ? stdout : '' });
      }
    );
  });
}

function normalizePid(pid: unknown): number | undefined {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) {
    return undefined;
  }
  return pid;
}

function isMacPermissionError(text: string): boolean {
  return /not allowed assistive access|assistive|accessibility|\(-1719\)|\(-25211\)|not authorized/i.test(
    text
  );
}

/**
 * Cross-platform foreground application inspector (RFC 0002 §4.2, #86).
 *
 * Inspects OS foreground window metadata (Windows, macOS, Linux) with clean
 * degradation on macOS missing Accessibility permissions and Linux Wayland sessions.
 * All probes are injectable for deterministic unit testing.
 */
export class TargetInspector {
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly probe?: TargetInspectorProbe;
  private readonly isBrowserExtensionConnected: () => boolean;
  private readonly now: () => number;
  private readonly probeTimeoutMs: number;
  private lastMacAccessibilityGranted?: boolean;

  constructor(options: TargetInspectorOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.env = options.env ?? process.env;
    this.probe = options.probe;
    this.isBrowserExtensionConnected = options.isBrowserExtensionConnected ?? (() => false);
    this.now = options.now ?? (() => Date.now());
    this.probeTimeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  }

  async getActiveDestination(
    browserOrigin?: { origin?: string; hostname?: string } | null
  ): Promise<ForegroundAppInfo> {
    const observedAt = this.now();
    const originHostname = browserOrigin?.hostname?.trim() || undefined;
    const raw = await this.runForegroundProbe();

    if (!raw || !raw.appName || !raw.appName.trim()) {
      return {
        appName: 'unknown',
        riskCategory: classifyDestinationRisk({ appName: 'unknown' }, originHostname),
        source: 'fallback',
        observedAt,
      };
    }

    const appName = raw.appName.trim();
    const windowTitle = raw.windowTitle?.trim() || undefined;
    const bundleId = raw.bundleId?.trim() || undefined;
    const processName = raw.processName?.trim() || undefined;
    const urlHint = raw.urlHint?.trim() || undefined;
    const pid = normalizePid(raw.pid);

    return {
      appName,
      ...(windowTitle ? { windowTitle } : {}),
      ...(bundleId ? { bundleId } : {}),
      ...(processName ? { processName } : {}),
      ...(pid !== undefined ? { pid } : {}),
      ...(urlHint ? { urlHint } : {}),
      riskCategory: classifyDestinationRisk(
        { appName, windowTitle, bundleId, processName, urlHint },
        originHostname
      ),
      source: 'os-probe',
      observedAt,
    };
  }

  async getPermissionStatus(): Promise<DestinationPermissionStatus> {
    const browserExtensionConnected = Boolean(this.isBrowserExtensionConnected());

    if (this.probe?.getPermissionStatus) {
      const probed = await this.probe.getPermissionStatus();
      const waylandSession =
        probed.waylandSession ?? (this.platform === 'linux' ? isWaylandEnvironment(this.env) : false);
      return this.buildPermissionStatus({
        browserExtensionConnected,
        waylandSession,
        accessibilityGranted: probed.accessibilityGranted,
        inputMonitoringGranted: probed.inputMonitoringGranted,
        foregroundInspection: probed.foregroundInspection,
        clipboardMonitoring: probed.clipboardMonitoring,
        guidance: probed.guidance,
      });
    }

    if (this.platform === 'darwin') {
      const accessibilityGranted = this.lastMacAccessibilityGranted;
      return this.buildPermissionStatus({
        browserExtensionConnected,
        waylandSession: false,
        accessibilityGranted,
      });
    }

    if (this.platform === 'linux') {
      return this.buildPermissionStatus({
        browserExtensionConnected,
        waylandSession: isWaylandEnvironment(this.env),
      });
    }

    return this.buildPermissionStatus({
      browserExtensionConnected,
      waylandSession: false,
    });
  }

  private buildPermissionStatus(input: {
    browserExtensionConnected: boolean;
    waylandSession: boolean;
    accessibilityGranted?: boolean;
    inputMonitoringGranted?: boolean;
    foregroundInspection?: OsPermissionState;
    clipboardMonitoring?: OsPermissionState;
    guidance?: string;
  }): DestinationPermissionStatus {
    const {
      browserExtensionConnected,
      waylandSession,
      accessibilityGranted,
      inputMonitoringGranted,
    } = input;

    let foregroundInspection: OsPermissionState = input.foregroundInspection ?? 'granted';
    let clipboardMonitoring: OsPermissionState = input.clipboardMonitoring ?? 'granted';
    let guidance = input.guidance;

    if (this.platform === 'darwin') {
      if (accessibilityGranted === false) {
        foregroundInspection = input.foregroundInspection ?? 'denied';
        guidance =
          guidance ??
          'Grant Accessibility permission to Void in System Settings > Privacy & Security > Accessibility to inspect active destination apps.';
      } else if (inputMonitoringGranted === false) {
        guidance =
          guidance ??
          'Optional: Grant Input Monitoring permission in System Settings > Privacy & Security > Input Monitoring for paste-shortcut detection.';
      }
    } else if (this.platform === 'linux' && waylandSession) {
      foregroundInspection = input.foregroundInspection ?? 'limited';
      clipboardMonitoring = input.clipboardMonitoring ?? 'limited';
      guidance =
        guidance ??
        'Wayland session detected: OS-level foreground window and clipboard inspection may be isolated. Install the optional Void Origin Bridge browser extension for exact tab origin checks.';
    } else if (this.platform !== 'win32' && this.platform !== 'linux') {
      foregroundInspection = input.foregroundInspection ?? 'unavailable';
      clipboardMonitoring = input.clipboardMonitoring ?? 'unavailable';
      guidance =
        guidance ??
        'Foreground destination inspection is unsupported on this platform; falling back to local clipboard checks.';
    }

    return {
      platform: this.platform,
      foregroundInspection,
      clipboardMonitoring,
      waylandSession,
      browserExtensionConnected,
      ...(accessibilityGranted !== undefined ? { accessibilityGranted } : {}),
      ...(inputMonitoringGranted !== undefined ? { inputMonitoringGranted } : {}),
      ...(guidance ? { guidance } : {}),
    };
  }

  private async runForegroundProbe(): Promise<RawForegroundProbeResult | null> {
    if (this.probe?.inspectForeground) {
      try {
        return await this.probe.inspectForeground();
      } catch {
        return null;
      }
    }

    if (this.platform === 'win32') {
      return this.probeWindowsForeground();
    }
    if (this.platform === 'darwin') {
      return this.probeMacForeground();
    }
    if (this.platform === 'linux') {
      return this.probeLinuxForeground();
    }
    return null;
  }

  private async probeWindowsForeground(): Promise<RawForegroundProbeResult | null> {
    const res = await execFileText(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', WINDOWS_FOREGROUND_SCRIPT],
      this.probeTimeoutMs
    );
    if (!res.ok) return null;
    const trimmed = res.stdout.trim();
    if (!trimmed) return null;
    try {
      const parsed = JSON.parse(trimmed) as RawForegroundProbeResult;
      return parsed && typeof parsed.appName === 'string' ? parsed : null;
    } catch {
      return null;
    }
  }

  private async probeMacForeground(): Promise<RawForegroundProbeResult | null> {
    const res = await execFileText(
      'osascript',
      ['-l', 'JavaScript', '-e', MACOS_FOREGROUND_SCRIPT],
      this.probeTimeoutMs
    );
    if (!res.ok) {
      if (isMacPermissionError(`${res.stderr} ${res.message}`)) {
        this.lastMacAccessibilityGranted = false;
      }
      return null;
    }
    this.lastMacAccessibilityGranted = true;
    const trimmed = res.stdout.trim();
    if (!trimmed || trimmed === 'null') return null;
    try {
      const parsed = JSON.parse(trimmed) as RawForegroundProbeResult;
      return parsed && typeof parsed.appName === 'string' ? parsed : null;
    } catch {
      return null;
    }
  }

  private async probeLinuxForeground(): Promise<RawForegroundProbeResult | null> {
    const winIdRes = await execFileText('xdotool', ['getactivewindow'], this.probeTimeoutMs);
    if (!winIdRes.ok) return null;
    const winId = winIdRes.stdout.trim();
    if (!/^\d+$/.test(winId)) return null;

    const [nameRes, pidRes] = await Promise.all([
      execFileText('xdotool', ['getwindowname', winId], this.probeTimeoutMs),
      execFileText('xdotool', ['getwindowpid', winId], this.probeTimeoutMs),
    ]);

    const windowTitle = nameRes.ok ? nameRes.stdout.trim() : undefined;
    const pid = pidRes.ok ? normalizePid(Number(pidRes.stdout.trim())) : undefined;

    let processName: string | undefined;
    if (pid !== undefined) {
      const commRes = await execFileText('cat', [`/proc/${pid}/comm`], this.probeTimeoutMs);
      if (commRes.ok) {
        processName = commRes.stdout.trim() || undefined;
      }
    }

    const appName = processName || windowTitle || '';
    if (!appName) return null;

    return {
      appName,
      ...(processName ? { processName } : {}),
      ...(windowTitle ? { windowTitle } : {}),
      ...(pid !== undefined ? { pid } : {}),
    };
  }
}
