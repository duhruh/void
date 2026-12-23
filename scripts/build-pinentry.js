const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const rootDir = path.resolve(__dirname, '..');
const pinentryDir = path.join(rootDir, 'pinentry');
const outRoot = path.join(rootDir, 'dist-pinentry');
const pkg = require(path.join(rootDir, 'package.json'));
const version = pkg.version || 'dev';

function getTargets() {
  switch (process.platform) {
    case 'win32':
      return [{ dir: 'win-x64', goos: 'windows', goarch: 'amd64', ext: '.exe' }];
    case 'darwin':
      return [
        { dir: 'mac-x64', goos: 'darwin', goarch: 'amd64', ext: '' },
        { dir: 'mac-arm64', goos: 'darwin', goarch: 'arm64', ext: '' },
      ];
    default:
      return [{ dir: 'linux-x64', goos: 'linux', goarch: 'amd64', ext: '' }];
  }
}

const binaries = [
  { name: 'pinentry-void', pkg: '.' },
  { name: 'void-gatekeeper-ipc', pkg: './cmd/gatekeeper-ipc' },
];

for (const target of getTargets()) {
  const outDir = path.join(outRoot, target.dir);
  fs.mkdirSync(outDir, { recursive: true });

  for (const bin of binaries) {
    const outFile = path.join(outDir, `${bin.name}${target.ext}`);
    const ldflagsParts = ['-s', '-w', `-X main.Version=${version}`];
    if (target.goos === 'windows') {
      ldflagsParts.push('-H=windowsgui');
    }

    console.log(`Building ${bin.name} for ${target.goos}/${target.goarch} -> ${path.relative(rootDir, outFile)}`);
    execFileSync(
      'go',
      ['build', '-trimpath', '-ldflags', ldflagsParts.join(' '), '-o', outFile, bin.pkg],
      {
        cwd: pinentryDir,
        stdio: 'inherit',
        env: {
          ...process.env,
          CGO_ENABLED: '0',
          GOOS: target.goos,
          GOARCH: target.goarch,
        },
      }
    );
  }
}
