const fs = require('fs');
const path = require('path');
const esbuild = require('esbuild');

const rootDir = path.resolve(__dirname, '..');
const outDir = path.join(rootDir, 'dist-cli');

const entries = [
  { name: 'void', src: path.join(rootDir, 'src', 'cli', 'voidCli.ts') },
  { name: 'void-mcp', src: path.join(rootDir, 'src', 'cli', 'voidMcp.ts') },
  { name: 'void-run', src: path.join(rootDir, 'src', 'cli', 'voidRun.ts') },
  { name: 'void-origin-host', src: path.join(rootDir, 'src', 'cli', 'voidOriginHost.ts') },
];

async function buildAll() {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  for (const entry of entries) {
    const outfile = path.join(outDir, `${entry.name}.cjs`);
    console.log(`Bundling ${entry.name} -> ${path.relative(rootDir, outfile)}`);
    await esbuild.build({
      entryPoints: [entry.src],
      bundle: true,
      platform: 'node',
      format: 'cjs',
      target: 'node20',
      outfile,
      external: ['electron'],
      logLevel: 'info',
    });

    // Windows .cmd wrapper (runs inside Electron's bundled Node when packaged, falls back to node in dev).
    // For interactive CLI entrypoints (void, void-run), temporarily switch the console codepage to UTF-8
    // so Unicode box-drawing/block glyphs render cleanly instead of CP437 mojibake.
    const needsUtf8 = entry.name === 'void' || entry.name === 'void-run';
    const cmdWrapper = path.join(outDir, `${entry.name}.cmd`);
    const cmdLines = needsUtf8
      ? [
          '@echo off',
          'setlocal',
          'for /f "tokens=2 delims=:" %%a in (\'chcp 2^>nul\') do set "_VOID_CP=%%a"',
          'if defined _VOID_CP set "_VOID_CP=%_VOID_CP: =%"',
          'chcp 65001 >nul 2>&1',
          'set "SCRIPT_DIR=%~dp0"',
          'if exist "%SCRIPT_DIR%..\\..\\Void.exe" (',
          '  set "ELECTRON_RUN_AS_NODE=1"',
          `  "%SCRIPT_DIR%..\\..\\Void.exe" "%SCRIPT_DIR%${entry.name}.cjs" %*`,
          ') else (',
          `  node "%SCRIPT_DIR%${entry.name}.cjs" %*`,
          ')',
          'set "_VOID_RC=%ERRORLEVEL%"',
          'if defined _VOID_CP chcp %_VOID_CP% >nul 2>&1',
          'exit /b %_VOID_RC%',
          '',
        ]
      : [
          '@echo off',
          'setlocal',
          'set "SCRIPT_DIR=%~dp0"',
          'if exist "%SCRIPT_DIR%..\\..\\Void.exe" (',
          '  set "ELECTRON_RUN_AS_NODE=1"',
          `  "%SCRIPT_DIR%..\\..\\Void.exe" "%SCRIPT_DIR%${entry.name}.cjs" %*`,
          '  exit /b %ERRORLEVEL%',
          ')',
          `node "%SCRIPT_DIR%${entry.name}.cjs" %*`,
          '',
        ];
    fs.writeFileSync(cmdWrapper, cmdLines.join('\r\n'), 'utf8');

    // POSIX shell wrapper (macOS Contents/Resources/cli -> ../../MacOS/Void; Linux resources/cli -> ../../void)
    const shWrapper = path.join(outDir, entry.name);
    fs.writeFileSync(
      shWrapper,
      [
        '#!/bin/sh',
        'SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"',
        'if [ -x "$SCRIPT_DIR/../../MacOS/Void" ]; then',
        `  ELECTRON_RUN_AS_NODE=1 exec "$SCRIPT_DIR/../../MacOS/Void" "$SCRIPT_DIR/${entry.name}.cjs" "$@"`,
        'elif [ -x "$SCRIPT_DIR/../../void" ]; then',
        `  ELECTRON_RUN_AS_NODE=1 exec "$SCRIPT_DIR/../../void" "$SCRIPT_DIR/${entry.name}.cjs" "$@"`,
        'else',
        `  exec node "$SCRIPT_DIR/${entry.name}.cjs" "$@"`,
        'fi',
        '',
      ].join('\n'),
      'utf8'
    );
    try {
      fs.chmodSync(shWrapper, 0o755);
    } catch {
      // chmod is a no-op on Windows filesystems
    }
  }
}

buildAll().catch((err) => {
  console.error('Failed to build CLI bundles:', err);
  process.exit(1);
});
