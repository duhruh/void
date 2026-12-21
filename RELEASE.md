# Release Process

This document is the single source of truth for cutting, verifying, and publishing a new **Void** desktop release. Humans and AI agents should follow these steps in order.

---

## Prerequisites

- **Node.js 20+** and `npm`
- **git** on a clean release branch (e.g., `release/vX.Y.Z`) or linked Git worktree synced with `origin/main` (direct pushes to `main` are blocked by repository rulesets)
- **GitHub CLI (`gh`)** installed and authenticated with push/release access to `duhruh/void`

---

## Custom Tooling in This Repository

- **`npm version <patch|minor|major> --no-git-tag-version`**
  Triggers the `version` lifecycle hook in `package.json`, which runs `node scripts/update-version-json.js` to sync version strings and download URLs across `docs/update.json`, `README.md`, and `docs/index.html` and stages those files, without creating a local tag or pushing directly to `main`. The version bump goes through a release PR, and the `vX.Y.Z` tag is created on `origin/main` after the PR is squash-merged.
- **`node scripts/capture-screenshots.js`**
  Playwright script that loads the built renderer (`dist/index.html`) with mocked IPC APIs to regenerate `docs/assets/{dashboard,void-drop,quick-access,pwgen}.png`. Run `npm run build` first whenever UI changes warrant refreshed screenshots.
- **`.github/workflows/build-and-release.yml`**
  GitHub Actions workflow triggered automatically when a `v*` tag is pushed. It runs `npm run test`, packages installers across `ubuntu-latest`, `macos-latest` (`arm64` + `x64`), and `windows-latest` (`nsis` + `portable`), and publishes the GitHub Release via `softprops/action-gh-release`.

---

## Step-by-Step Release Process

### 1. Pre-flight Verification

1. Fetch `origin/main` and start from a clean release branch (or reset a clean linked Git worktree onto `origin/main`):
   ```bash
   git status
   git fetch origin main --prune
   # Normal repository checkout:
   git checkout -b release/vX.Y.Z origin/main
   # Linked Git worktree (when clean and already merged/synced):
   # git reset --hard origin/main
   ```
2. Run tests and build:
   ```bash
   npm run test
   npm run build
   ```
3. Review commits since the previous release tag to decide whether this is a `patch`, `minor`, or `major` bump:
   ```bash
   git log $(git describe --tags --abbrev=0)..origin/main --oneline
   ```
   *(On Windows PowerShell 5.1, run `git describe --tags --abbrev=0` first and pass that tag into `git log <PREV_TAG>..origin/main --oneline`.)*

### 2. Optional: Refresh Screenshots (UI Changes Only)

Skip this step if there are no visible UI changes. Otherwise, after `npm run build`:

```bash
node scripts/capture-screenshots.js
```

Inspect the generated files in `docs/assets/` (`dashboard.png`, `void-drop.png`, `quick-access.png`, `pwgen.png`). If they look good, include them in the release PR commit in Step 3 (do not commit directly to `main`).

### 3. Bump Version & Open Release PR

1. Bump the version without creating a Git tag or commit yet:
   ```bash
   npm version <patch|minor|major> --no-git-tag-version
   ```
2. Inspect `git status` and `git diff` to confirm `package.json`, `package-lock.json`, `docs/update.json`, `docs/index.html`, and `README.md` all reference the new version (`X.Y.Z`) with valid asset names:
   ```bash
   git status
   git diff --stat
   ```
3. Stage the bumped files (plus `docs/assets/` if refreshed in Step 2) and commit:
   ```bash
   git add package.json package-lock.json docs/update.json README.md docs/index.html
   # If screenshots were refreshed:
   # git add docs/assets/
   git commit -m "chore(release): vX.Y.Z"
   ```

   > **Windows GPG gotcha:** If local commit signing fails with `gpg-agent: socket file removed`, temporarily disable signing, make the commit, and immediately restore it:
   > ```powershell
   > git config commit.gpgsign false
   > git commit -m "chore(release): vX.Y.Z"
   > git config commit.gpgsign true
   > ```

4. Follow [PULL_REQUESTS.md](./PULL_REQUESTS.md) to push the release branch, open a PR targeting `main` titled `chore(release): vX.Y.Z`, wait for all three required CI checks (`Build & Release on ubuntu-latest`, `Build & Release on macos-latest`, `Build & Release on windows-latest`) to pass, squash-merge (`gh pr merge <number> --squash`), and clean up/resync the branch.

### 4. Tag Merged `main` & Push `vX.Y.Z`

After the release PR is squash-merged into `main`:

1. Fetch `origin/main` and confirm the squashed release commit is at the tip:
   ```bash
   git fetch origin main --prune
   git log -1 --oneline origin/main
   ```
2. Create an annotated tag pointing directly to `origin/main` (works identically in normal checkouts and linked worktrees without needing to check out `main`) and push it:
   ```bash
   git tag -a vX.Y.Z origin/main -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

   > **Windows GPG gotcha:** If local tag signing fails with `gpg-agent: socket file removed` (when `tag.gpgSign` is enabled), temporarily disable signing, create the tag, and immediately restore it:
   > ```powershell
   > git config tag.gpgSign false
   > git tag -a vX.Y.Z origin/main -m "vX.Y.Z"
   > git config tag.gpgSign true
   > ```

   > **Immutable tags:** The `Protect release tags` ruleset blocks deleting or force-updating `v*` tags. Always double-check that `origin/main` points to the exact squashed release commit before running `git push origin vX.Y.Z`.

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
- **GitHub rulesets (`Protect main` & `Protect release tags`)**: Both rulesets are active with no bypass actors. Direct pushes, deletions, and force-pushes to `main` are blocked (changes must arrive via squash-merged PRs with up-to-date passing CI checks across `ubuntu-latest`, `macos-latest`, and `windows-latest`), and pushed `v*` release tags cannot be deleted or force-updated.
