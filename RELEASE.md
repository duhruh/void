# Release Process

This document is the single source of truth for cutting, verifying, and publishing a new **Void** desktop release. Humans and AI agents should follow these steps in order.

---

## Prerequisites

- **Node.js 20+** and `npm`
- **git** on a clean `main` branch synced with `origin/main`
- **GitHub CLI (`gh`)** installed and authenticated with push/release access to `duhruh/void`

---

## Custom Tooling in This Repository

- **`npm version <patch|minor|major>`**
  Triggers the `version` lifecycle hook in `package.json`, which runs `node scripts/update-version-json.js` to sync version strings and download URLs across `docs/update.json`, `README.md`, and `docs/index.html`, stages those files into the version bump commit, and creates the `vX.Y.Z` Git tag.
- **`node scripts/capture-screenshots.js`**
  Playwright script that loads the built renderer (`dist/index.html`) with mocked IPC APIs to regenerate `docs/assets/{dashboard,void-drop,quick-access,pwgen}.png`. Run `npm run build` first whenever UI changes warrant refreshed screenshots.
- **`.github/workflows/build-and-release.yml`**
  GitHub Actions workflow triggered automatically when a `v*` tag is pushed. It runs `npm run test`, packages installers across `ubuntu-latest`, `macos-latest` (`arm64` + `x64`), and `windows-latest` (`nsis` + `portable`), and publishes the GitHub Release via `softprops/action-gh-release`.

---

## Step-by-Step Release Process

### 1. Pre-flight Verification

1. Ensure you are on an up-to-date, clean `main` branch:
   ```bash
   git status
   git checkout main
   git pull --ff-only origin main
   ```
2. Run tests and build:
   ```bash
   npm run test
   npm run build
   ```
3. Review commits since the previous release tag to decide whether this is a `patch`, `minor`, or `major` bump:
   ```bash
   git log $(git describe --tags --abbrev=0)..HEAD --oneline
   ```
   *(On Windows PowerShell 5.1, run `git describe --tags --abbrev=0` first and pass that tag into `git log <PREV_TAG>..HEAD --oneline`.)*

### 2. Optional: Refresh Screenshots (UI Changes Only)

Skip this step if there are no visible UI changes. Otherwise, after `npm run build`:

```bash
node scripts/capture-screenshots.js
```

Inspect the generated files in `docs/assets/` (`dashboard.png`, `void-drop.png`, `quick-access.png`, `pwgen.png`). If they look good, commit them to `main` before bumping the version.

### 3. Bump Version & Create Tag

```bash
npm version <patch|minor|major>
```

> **Windows GPG gotcha:** If local commit/tag signing fails with `gpg-agent: socket file removed`, temporarily disable signing, run the bump, and immediately restore it:
> ```powershell
> git config commit.gpgsign false
> npm version <patch|minor|major>
> git config commit.gpgsign true
> ```

Verify what changed in the bump commit and confirm `docs/update.json`, `docs/index.html`, and `README.md` all reference the new version with valid asset names:

```bash
git show --stat
```

### 4. Push Commit & Tag

```bash
git push origin main --follow-tags
```

*(Alternatively, push `main` and `vX.Y.Z` explicitly: `git push origin main` and `git push origin vX.Y.Z`.)*

### 5. Monitor CI & Verify Release Assets

1. Find and watch the `Build and Release` run triggered for the `vX.Y.Z` tag:
   ```bash
   gh run list
   gh run watch <run-id>
   ```
   Wait until all three build jobs (`ubuntu-latest`, `macos-latest`, `windows-latest`) **and** `Create GitHub Release` pass.
2. Confirm the `pages-build-deployment` workflow on `main` also completed successfully so `docs/update.json` and the landing page (`docs/index.html`) are live.
3. Verify the published release assets:
   ```bash
   gh release view vX.Y.Z
   ```
   Confirm all expected installers are present:
   - **Windows**: `Void-Setup-X.Y.Z.exe` (NSIS installer — used by the auto-updater) and `Void-X.Y.Z.exe` (portable)
   - **macOS**: `Void-X.Y.Z-arm64.dmg` (Apple Silicon) and `Void-X.Y.Z.dmg` (Intel x86_64 — **no** `-x64` suffix)
   - **Linux**: `Void-X.Y.Z.AppImage` and `void-desktop_X.Y.Z_amd64.deb`

### 6. Write & Publish Curated Release Notes

GitHub Actions initializes the release with an auto-generated commit list. Replace it with concise, user-facing Markdown release notes using the template below:

1. Write the notes to a temporary file (e.g., `release-notes-vX.Y.Z.md`).
2. Update the GitHub release:
   ```bash
   gh release edit vX.Y.Z --notes-file release-notes-vX.Y.Z.md
   ```
3. Delete the temporary file and verify the working tree is clean:
   ```bash
   rm release-notes-vX.Y.Z.md   # PowerShell: Remove-Item release-notes-vX.Y.Z.md
   git status
   ```

---

## Release Notes Template

Include only the sections that apply to the release:

```markdown
# Void vX.Y.Z: <Short Headline>

<1–2 sentence summary highlighting the main theme or value of this release.>

### ✨ What's New
- **<Feature Name>**: <Concise, user-focused explanation of what changed and why it matters.>

### 🛠️ Fixes & Improvements
- **<Fix Title>**: <What was broken, root cause if helpful, and how it is resolved.>

### 📚 Documentation & Tooling
- **<Item>**: <Brief summary of doc, website, or automation updates.>

---

**Full Changelog**: https://github.com/duhruh/void/compare/vPREV...vX.Y.Z
```

---

## Known Pitfalls & Conventions

- **Exact `electron-builder` filenames**:
  - Intel macOS builds are named `Void-X.Y.Z.dmg` (no `-x64` suffix); Apple Silicon builds are `Void-X.Y.Z-arm64.dmg`.
  - Windows NSIS installers are named `Void-Setup-X.Y.Z.exe`; portable executables are `Void-X.Y.Z.exe` (there is no `-portable.exe` file).
- **Auto-updater manifest (`docs/update.json`)**:
  - `win32-x64` must always point to `Void-Setup-X.Y.Z.exe` (so upgrades overwrite the installed app and update Add/Remove Programs).
  - `darwin-x64` must point to `Void-X.Y.Z.dmg`.
  - `darwin-arm64` must point to `Void-X.Y.Z-arm64.dmg`.
  - `linux-x64` must point to `Void-X.Y.Z.AppImage`.
- **Clean working tree**: Always remove temporary `release-notes-*.md` files after calling `gh release edit`.
- **Version-sync regex order**: In `scripts/update-version-json.js`, always replace `Void-Setup-\d+\.\d+\.\d+` before `Void-\d+\.\d+\.\d+` so both Windows filenames stay in sync cleanly.
