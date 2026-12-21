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
  Bumps `package.json` and `package-lock.json` without creating a local tag or pushing directly to `main`. There is no manual version-sync script or `docs/update.json` anymore: the landing page (`docs/index.html`) uses stable `/releases/latest/download/` links, `README.md` uses a dynamic GitHub Release badge, and **Velopack** generates its own `releases.<channel>.json` manifests on each GitHub Release. The version bump goes through a release PR, and the `vX.Y.Z` tag is created on `origin/main` after the PR is squash-merged.
- **`node scripts/capture-screenshots.js`**
  Playwright script that loads the built renderer (`dist/index.html`) with mocked IPC APIs to regenerate `docs/assets/{dashboard,void-drop,quick-access,pwgen}.png`. Run `npm run build` first whenever UI changes warrant refreshed screenshots.
- **`.github/workflows/build-and-release.yml`**
  GitHub Actions workflow triggered automatically when a `v*` tag is pushed. Across four Velopack channels (`win`, `osx-arm64`, `osx-x64`, `linux`) on three OS runners (`windows-latest`, `macos-latest`, `ubuntu-latest`), it runs `npm run test`, builds the app (`npm run build`), packages an unpacked directory via `electron-builder --dir`, installs .NET 8 + `vpk`, pulls the previous release via `vpk download github` for binary delta patching, packs installers + `.nupkg` full/delta packages + `releases.<channel>.json` manifests via `vpk pack`, and publishes everything atomically to GitHub Releases via `softprops/action-gh-release`.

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
2. Inspect `git status` and `git diff` to confirm `package.json` and `package-lock.json` reference the new version (`X.Y.Z`):
   ```bash
   git status
   git diff --stat
   ```
3. Stage the bumped files (plus `docs/assets/` if refreshed in Step 2) and commit:
   ```bash
   git add package.json package-lock.json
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
   Wait until all three OS build jobs (`Build & Release on windows-latest`, `Build & Release on macos-latest` [packing `osx-arm64` + `osx-x64`], `Build & Release on ubuntu-latest`) **and** `Create GitHub Release` pass.
2. *(Only if `docs/` changed)* Confirm the `pages-build-deployment` workflow on `main` also completed successfully. Auto-updates no longer depend on GitHub Pages.
3. Verify the published release assets:
   ```bash
   gh release view vX.Y.Z
   ```
   Confirm all expected Velopack assets are present:
   - **Windows (`win`)**: `Void-win-Setup.exe`, `Void-X.Y.Z-full.nupkg`, `releases.win.json` (plus `Void-X.Y.Z-delta.nupkg` starting from the 2nd Velopack release)
   - **macOS Apple Silicon (`osx-arm64`)**: `Void-osx-arm64-Setup.pkg`, `releases.osx-arm64.json`, full `.nupkg` (and delta `.nupkg` from the 2nd release onward)
   - **macOS Intel (`osx-x64`)**: `Void-osx-x64-Setup.pkg`, `releases.osx-x64.json`, full `.nupkg` (and delta `.nupkg` from the 2nd release onward)
   - **Linux (`linux`)**: `Void-linux.AppImage`, `releases.linux.json`, full `.nupkg` (and delta `.nupkg` from the 2nd release onward)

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

- **Velopack channels & auto-updater feed**:
  - Channel names are `win`, `osx-arm64`, `osx-x64`, and `linux`.
  - Clients fetch `https://github.com/duhruh/void/releases/latest/download/releases.<channel>.json` directly (no `docs/update.json` and no GitHub Pages dependency).
- **First Velopack release & deltas**:
  - `vpk download github` uses `continue-on-error: true`, so the very first Velopack release ships full `.nupkg` packages only; binary delta `.nupkg` files are generated automatically from the second release onward.
- **Unsigned build status**:
  - Builds are currently unsigned (Windows SmartScreen / macOS Gatekeeper warnings apply on initial install). Once certificates are ready (e.g., SignPath Foundation / Azure Artifact Signing for Windows, Apple Developer ID + notarization for macOS), add the signing flags right above `vpk pack` in `.github/workflows/build-and-release.yml` (commented hooks are already in place).
- **Clean working tree**: Always remove temporary `release-notes-*.md` files after calling `gh release edit`.
- **GitHub rulesets (`Protect main` & `Protect release tags`)**: Both rulesets are active with no bypass actors. Direct pushes, deletions, and force-pushes to `main` are blocked (changes must arrive via squash-merged PRs with up-to-date passing CI checks across `ubuntu-latest`, `macos-latest`, and `windows-latest`), and pushed `v*` release tags cannot be deleted or force-updated.
