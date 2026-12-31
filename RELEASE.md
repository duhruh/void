# Release Process

This document is the single source of truth for cutting, verifying, and publishing a new **Void** desktop release. Humans and AI agents—whether using **Jujutsu (`jj`)** (non-colocated or colocated) or **Git (`git`)**—should follow these steps in order.

---

## Prerequisites

- **Node.js 20+** and `npm`
- **Jujutsu (`jj`)** or **Git (`git`)** on a clean release bookmark/branch (e.g., `release/vX.Y.Z`) or `jj` workspace / linked Git worktree synced with `main` on `origin` (direct pushes to `main` are blocked by repository rulesets)
- **GitHub CLI (`gh`)** installed and authenticated with push/release access to `duhruh/void`

### Detecting the Active VCS

- If a `.jj/` directory exists at the workspace root (or an ancestor), use the **`jj`** commands below.
- Otherwise, use the **`git`** commands below.

> **Non-colocated `jj` note:** Every `gh` command below passes `-R duhruh/void` so it works identically in non-colocated `jj` workspaces without a `.git/` directory at the repository root.

---

## Custom Tooling in This Repository

- **`npm version <patch|minor|major> --no-git-tag-version`**
  Bumps `package.json` and `package-lock.json` without creating a local tag or pushing directly to `main`, and automatically triggers `scripts/sync-extension-version.js` via `package.json`'s `"version"` lifecycle hook to keep `extensions/void-origin-bridge/manifest.json` in lock-step (you can also run `npm run sync:extension-version` standalone). Any `-prerelease` or `+build` suffix is stripped for the MV3 numeric manifest version. There is no `docs/update.json` anymore: the landing page (`docs/index.html`) uses stable `/releases/latest/download/` links, `README.md` uses a dynamic GitHub Release badge, and **Velopack** generates its own `releases.<channel>.json` manifests on each GitHub Release. The version bump goes through a release PR, and the `vX.Y.Z` tag is created on `main` after the PR is squash-merged.
- **`node scripts/capture-screenshots.js`**
  Playwright script that loads the built renderer (`dist/index.html`) with mocked IPC APIs (and HiDPI dark-mode contexts) to regenerate all 9 screenshots in `docs/assets/`: `dashboard.png`, `void-drop.png`, `pinentry-settings.png`, `quick-access.png`, `pwgen.png`, `pinentry.png`, `pinentry-create.png`, `pinentry-confirm.png`, and `update-splash.png`. Run `npm run build` first whenever UI changes warrant refreshed screenshots.
- **`.github/workflows/build-and-release.yml`**
  GitHub Actions workflow triggered on `main` pushes, `v*` tags, pull requests, and manual `workflow_dispatch`.
  - **Version-bump-only fast-path:** On PRs and `main` pushes that modify only `"version"` fields in `package.json`, `package-lock.json`, and `extensions/void-origin-bridge/manifest.json` (plus optional docs/Markdown/marketing scripts), the `changes` job verifies strict JSON equality outside version fields and lock-step matching across all three files (failing closed on any other change or mismatch) and skips the build matrix so `CI Gate` passes in ~10 seconds. Merging a version-bump release PR also cancels any still-running `push: main` build from an earlier commit via the concurrency group without starting a new build—preventing macOS runner queue collisions when pushing the `v*` tag.
  - **Routine PRs:** Run `ubuntu-latest` + `windows-latest` (plus macOS `pinentry` Go cross-compilation on Ubuntu) and skip Velopack setup/packaging/upload; add the `run-macos` label to also run `macos-15-intel` on a PR.
  - **`main` pushes:** Run tests, `npm run build`, and `electron-builder --dir` across all three OS runners (`windows-latest`, `macos-15-intel`, `ubuntu-latest`), skipping `.NET 8`, `vpk`, and Velopack packaging.
  - **`v*` release tags & `workflow_dispatch`:** Run all three OS runners across all four Velopack channels (`win`, `osx-arm64`, `osx-x64`, `linux`), installing .NET 8 + `vpk`, pulling the previous release via `vpk download github` for binary delta patching (on `v*` tags), packing installers + `.nupkg` full/delta packages + `releases.<channel>.json` manifests via `vpk pack`, and (on `v*` tags) publishing everything atomically to GitHub Releases via `softprops/action-gh-release`.

---

## Fast Patch Release Process

Use this streamlined track for **patch releases (`vX.Y.Z+1`)** cut from an already-green `main` with no new code edits or screenshot refreshes.

1. **Sync to `main` and confirm a patch bump** *(skip local `npm run test` / `npm run build` and skip screenshots when committing only the version bump)*:
   - **`jj`:** `jj status`, `jj git fetch`, `jj new main@origin`, `jj tag list`, `jj log -r '<PREV_TAG>..main@origin'`
   - **`git`:** `git status`, `git fetch origin --prune`, `git checkout -b release/vX.Y.Z origin/main` (or `git reset --hard origin/main` in a clean linked worktree), `git describe --tags --abbrev=0`, `git log <PREV_TAG>..origin/main --oneline`
2. **Bump version, verify diff is version-only, commit, and push:**
   ```bash
   npm version patch --no-git-tag-version
   ```
   Confirm `diff` only updates `"version"` in `package.json`, `package-lock.json`, and `extensions/void-origin-bridge/manifest.json`, then commit `chore(release): vX.Y.Z` and push (using the Windows GPG workaround from Step 3 below only if Git signing fails).
   - **`jj`:** `jj commit -m "chore(release): vX.Y.Z"`, `jj bookmark set release/vX.Y.Z -r @-`, `jj git push -b release/vX.Y.Z`
   - **`git`:** `git add package.json package-lock.json extensions/void-origin-bridge/manifest.json`, `git commit -m "chore(release): vX.Y.Z"`, `git push -u origin <branch>`
3. **Open the release PR, wait ~10s for `CI Gate`, squash-merge, and resync:**
   - Open the PR targeting `main` titled `chore(release): vX.Y.Z` (using `pr-body.md` and deleting it immediately, per [PULL_REQUESTS.md](./PULL_REQUESTS.md)).
   - **Fast-path exception to `PULL_REQUESTS.md`:** When the user explicitly requested a patch release and the diff is strictly version-only, do **not** pause at Stage 1. Immediately run `gh pr checks -R duhruh/void <number> --watch` (~10s for the version-only `CI Gate`), squash-merge (`gh pr merge -R duhruh/void <number> --squash`), verify remote deletion, and resync your branch/workspace.
4. **Tag merged `main` & push `vX.Y.Z`:** Follow [Step 4](#4-tag-merged-main--push-vxyz) below.
5. **Monitor CI & verify release assets:** Follow [Step 5](#5-monitor-ci--verify-release-assets) below.
6. **Publish concise patch release notes:** Use a brief headline, 1-sentence summary, `Fixes & Improvements`, and the Full Changelog link via `gh release edit -R duhruh/void vX.Y.Z --notes-file release-notes-vX.Y.Z.md`, then delete the temporary file and confirm a clean working copy.

> **Optional single-PR hotfix shortcut:** When authoring a single-PR bug fix that you already intend to ship immediately as a patch release, you may include `npm version patch --no-git-tag-version` in the fix PR itself (which runs normal CI because code changed), then tag `vX.Y.Z` on `main` right after merge—avoiding a separate release PR altogether.

---

## Step-by-Step Release Process (Minor, Major, or UI-Changing Releases)

### 1. Pre-flight Verification

1. Fetch `main` on `origin` and start from a clean release bookmark/branch (or reset a clean `jj` workspace / linked Git worktree onto `main`):
   - **`jj`:**
     ```bash
     jj status
     jj git fetch
     jj new main@origin
     ```
   - **`git`:**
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
   - **`jj`:**
     ```bash
     jj tag list
     jj log -r '<PREV_TAG>..main@origin'
     ```
   - **`git`:**
     ```bash
     git log $(git describe --tags --abbrev=0)..origin/main --oneline
     ```
     *(On Windows PowerShell 5.1, run `git describe --tags --abbrev=0` first and pass that tag into `git log <PREV_TAG>..origin/main --oneline`.)*

### 2. Optional: Refresh Screenshots (UI Changes Only)

Skip this step if there are no visible UI changes. Otherwise, after `npm run build`:

```bash
node scripts/capture-screenshots.js
```

Inspect the generated files in `docs/assets/` (`dashboard.png`, `void-drop.png`, `pinentry-settings.png`, `quick-access.png`, `pwgen.png`, `pinentry.png`, `pinentry-create.png`, `pinentry-confirm.png`, `update-splash.png`). If they look good, include them in the release PR commit in Step 3 (do not commit directly to `main`).

### 3. Bump Version & Open Release PR

1. Bump the version without creating a VCS tag or commit yet:
   ```bash
   npm version <patch|minor|major> --no-git-tag-version
   ```
2. Inspect status and diff to confirm `package.json`, `package-lock.json`, and `extensions/void-origin-bridge/manifest.json` reference the new version (`X.Y.Z`), then commit the bump (plus `docs/assets/` if refreshed in Step 2):
   - **`jj`:**
     ```bash
     jj status
     jj diff --stat
     jj commit -m "chore(release): vX.Y.Z"
     jj bookmark set release/vX.Y.Z -r @-
     ```
   - **`git`:**
     ```bash
     git status
     git diff --stat
     git add package.json package-lock.json extensions/void-origin-bridge/manifest.json
     # If screenshots were refreshed:
     # git add docs/assets/
     git commit -m "chore(release): vX.Y.Z"
     ```
     > **Windows GPG gotcha (Git only):** If local commit signing fails with `gpg-agent: socket file removed`, temporarily disable signing, make the commit, and immediately restore it:
     > ```powershell
     > git config commit.gpgsign false
     > git commit -m "chore(release): vX.Y.Z"
     > git config commit.gpgsign true
     > ```
3. Follow [PULL_REQUESTS.md](./PULL_REQUESTS.md) to push the release bookmark/branch, open a PR targeting `main` titled `chore(release): vX.Y.Z`, wait for `CI Gate` to pass (~10s for version-only bumps; otherwise `ubuntu-latest` + `windows-latest` by default, or all 3 OSes if labeled `run-macos`, noting `v*` tags always run all three OSes), squash-merge (`gh pr merge -R duhruh/void <number> --squash`), and clean up/resync the branch or workspace. If the user explicitly requested a release and the PR diff is strictly version-only, you may proceed straight through Stage 1/2 without pausing for review.

### 4. Tag Merged `main` & Push `vX.Y.Z`

After the release PR is squash-merged into `main`:

- **`jj`:**
  1. Fetch `main@origin` and confirm the squashed release commit is at the tip:
     ```bash
     jj git fetch
     jj log -r 'main@origin' --no-graph -T 'commit_id.short() ++ " " ++ description.first_line() ++ "\n"'
     ```
  2. Create the tag pointing directly to `main@origin` and push it:
     ```bash
     jj tag set vX.Y.Z -r main@origin
     jj git push --tag vX.Y.Z
     ```
- **`git`:**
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
     > **Windows GPG gotcha (Git only):** If local tag signing fails with `gpg-agent: socket file removed` (when `tag.gpgSign` is enabled), temporarily disable signing, create the tag, and immediately restore it:
     > ```powershell
     > git config tag.gpgSign false
     > git tag -a vX.Y.Z origin/main -m "vX.Y.Z"
     > git config tag.gpgSign true
     > ```

> **Immutable tags:** The `Protect release tags` ruleset blocks deleting or force-updating `v*` tags. Always double-check that `main@origin` / `origin/main` points to the exact squashed release commit before pushing `vX.Y.Z`.

### 5. Monitor CI & Verify Release Assets

1. Find and watch the `Build and Release` run triggered for the `vX.Y.Z` tag:
   ```bash
   gh run list -R duhruh/void
   gh run watch -R duhruh/void <run-id>
   ```
   Wait until all three OS build jobs (`Build & Release on windows-latest`, `Build & Release on macos-15-intel` [packing `osx-arm64` + `osx-x64`], `Build & Release on ubuntu-latest`) **and** `Create GitHub Release` pass.
2. *(Only if `docs/` changed)* Confirm the `pages-build-deployment` workflow on `main` also completed successfully. Auto-updates no longer depend on GitHub Pages.
3. Verify the published release assets:
   ```bash
   gh release view -R duhruh/void vX.Y.Z
   ```
   Confirm all expected Velopack assets are present:
   - **Windows (`win`)**: `Void-win-Setup.exe`, `Void-X.Y.Z-full.nupkg`, `releases.win.json` (plus `Void-X.Y.Z-delta.nupkg` starting from the 2nd Velopack release)
   - **macOS Apple Silicon (`osx-arm64`)**: `Void-osx-arm64-Setup.pkg`, `releases.osx-arm64.json`, full `.nupkg` (and delta `.nupkg` from the 2nd release onward)
   - **macOS Intel (`osx-x64`)**: `Void-osx-x64-Setup.pkg`, `releases.osx-x64.json`, full `.nupkg` (and delta `.nupkg` from the 2nd release onward)
   - **Linux (`linux`)**: `Void.AppImage`, `releases.linux.json`, full `.nupkg` (and delta `.nupkg` from the 2nd release onward)
   - **Android (`android`)**: `Void-Android-arm64-v8a.apk`, `Void-Android-universal.apk`, and `Void-Android-SHA256SUMS.txt` (Obtainium-compatible; filter regex `Void-Android-arm64-v8a\.apk$`)

   > **Android Release Signing & GitHub OAuth Secrets (Optional):** Configure these repository secrets under **Settings → Secrets and variables → Actions** for production-signed APKs and one-tap GitHub Deploy Key onboarding:
   > - `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` (if unset, release APKs safely fall back to debug signing so CI releases never break)
   > - `VOID_GITHUB_CLIENT_ID` (GitHub OAuth App Client ID for Device Flow onboarding)

### 6. Write & Publish Curated Release Notes

GitHub Actions initializes the release with an auto-generated commit list. Replace it with concise, user-facing Markdown release notes using the template below:

1. Write the notes to a temporary file (e.g., `release-notes-vX.Y.Z.md`).
2. Update the GitHub release:
   ```bash
   gh release edit -R duhruh/void vX.Y.Z --notes-file release-notes-vX.Y.Z.md
   ```
3. Delete the temporary file and verify the working copy is clean:
   ```powershell
   Remove-Item release-notes-vX.Y.Z.md   # POSIX: rm release-notes-vX.Y.Z.md
   jj status                             # or: git status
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

- **Non-colocated `jj` & `gh` CLI:** Always pass `-R duhruh/void` on every `gh` command so it works without a `.git/` directory at the repo root.
- **Velopack channels & auto-updater feed**:
  - Channel names are `win`, `osx-arm64`, `osx-x64`, and `linux`.
  - Clients fetch `https://github.com/duhruh/void/releases/latest/download/releases.<channel>.json` directly (no `docs/update.json` and no GitHub Pages dependency).
- **First Velopack release & deltas**:
  - `vpk download github` uses `continue-on-error: true`, so the very first Velopack release ships full `.nupkg` packages only; binary delta `.nupkg` files are generated automatically from the second release onward.
- **Unsigned build status**:
  - Builds are currently unsigned (Windows SmartScreen / macOS Gatekeeper warnings apply on initial install). Once certificates are ready (e.g., SignPath Foundation / Azure Artifact Signing for Windows, Apple Developer ID + notarization for macOS), add the signing flags right above `vpk pack` in `.github/workflows/build-and-release.yml` (commented hooks are already in place).
- **Clean working copy**: Always remove temporary `release-notes-*.md` files after calling `gh release edit`.
- **GitHub rulesets (`Protect main` & `Protect release tags`)**: `Protect main` allows Repository Admin bypass on pull requests only (`pull_request` mode, enabling the UI bypass checkbox and `gh pr merge -R duhruh/void <number> --squash --admin`); direct pushes, deletions, and force-pushes to `main` remain blocked. `Protect release tags` has no bypass actors, so pushed `v*` release tags cannot be deleted or force-updated. Version-bump-only PRs and `main` pushes skip the build matrix and pass `CI Gate` in ~10s; routine code PRs validate on `ubuntu-latest` and `windows-latest` (plus `macos-15-intel` when labeled `run-macos`); `main` code pushes run tests and `electron-builder --dir` across all three OSes without Velopack packing; and `v*` release tags (and `workflow_dispatch`) always run the full build and Velopack pack across all three OS runners.
