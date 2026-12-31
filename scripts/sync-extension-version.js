const fs = require('fs');
const path = require('path');

const EXTENSION_MANIFEST_REL = 'extensions/void-origin-bridge/manifest.json';
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const MANIFEST_VERSION_RE = /^(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){0,3}$/;

function isValidManifestVersion(value) {
  if (typeof value !== 'string' || !MANIFEST_VERSION_RE.test(value)) {
    return false;
  }
  return value.split('.').every((part) => Number(part) <= 65535);
}

function toManifestVersion(semverVersion) {
  if (typeof semverVersion !== 'string' || !SEMVER_RE.test(semverVersion)) {
    throw new Error(
      `Invalid semver version for extension manifest sync: ${JSON.stringify(semverVersion)}`
    );
  }
  const core = semverVersion.replace(/[-+].*$/, '');
  if (!isValidManifestVersion(core)) {
    throw new Error(
      `Version ${JSON.stringify(semverVersion)} produces an invalid MV3 manifest version: ${JSON.stringify(core)}`
    );
  }
  return core;
}

function syncExtensionManifestVersion({
  rootDir = path.resolve(__dirname, '..'),
  version,
} = {}) {
  let sourceVersion = version;
  if (sourceVersion === undefined) {
    const pkgPath = path.join(rootDir, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    sourceVersion = pkg.version;
  }

  const manifestVersion = toManifestVersion(sourceVersion);
  const manifestPath = path.join(rootDir, EXTENSION_MANIFEST_REL);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const previousVersion = manifest.version;

  if (previousVersion === manifestVersion) {
    return {
      changed: false,
      previousVersion,
      version: manifestVersion,
      manifestPath,
    };
  }

  manifest.version = manifestVersion;
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  return {
    changed: true,
    previousVersion,
    version: manifestVersion,
    manifestPath,
  };
}

if (require.main === module) {
  try {
    const result = syncExtensionManifestVersion();
    if (result.changed) {
      console.log(
        `Synced ${EXTENSION_MANIFEST_REL} version: ${result.previousVersion} -> ${result.version}`
      );
    } else {
      console.log(`${EXTENSION_MANIFEST_REL} already at version ${result.version}`);
    }
  } catch (err) {
    console.error(err && err.message ? err.message : String(err));
    process.exit(1);
  }
}

module.exports = {
  EXTENSION_MANIFEST_REL,
  isValidManifestVersion,
  toManifestVersion,
  syncExtensionManifestVersion,
};
