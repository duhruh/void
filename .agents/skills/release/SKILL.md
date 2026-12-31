---
name: release
description: >-
  Prepare, tag, verify, and publish a new Void desktop release using either
  Jujutsu (`jj`) or Git (`git`), including version bumping, GitHub Actions CI
  monitoring, asset verification, and curated GitHub release notes. Use when the
  user asks to cut, create, bump, tag, or publish a release for this
  repository.
---

# Release Workflow

Read [RELEASE.md](../../../RELEASE.md) at the repository root before proceeding. It is the authoritative runbook for releases in this repository.

## VCS Detection & `gh` Usage

- If `.jj/` exists at the workspace root (or an ancestor), use **`jj`**. Otherwise, use **`git`**.
- Always pass `-R duhruh/void` to every `gh` command so commands work in non-colocated `jj` workspaces without a `.git/` directory.

Choose the matching track from `RELEASE.md`:

## Track A: Fast Patch Release (pure version-bump patch releases from green `main`)

Use when cutting a patch release (`vX.Y.Z+1`) with no new code changes or screenshot refreshes:

1. **Sync & confirm patch bump**: Sync a clean release bookmark/branch or workspace/worktree to `main@origin` / `origin/main` and inspect commits since the previous tag. Skip local `npm run test` / `npm run build` and skip screenshots when committing only the version bump.
2. **Bump, commit & push**: Run `npm version patch --no-git-tag-version`, verify the diff touches only `"version"` in `package.json`, `package-lock.json`, and `extensions/void-origin-bridge/manifest.json` (synced automatically via the `"version"` lifecycle hook), commit `chore(release): vX.Y.Z` (using the Windows GPG workaround only if Git signing fails), and push.
3. **Open PR, watch ~10s `CI Gate`, squash-merge & resync**: Open the `chore(release): vX.Y.Z` PR (deleting `pr-body.md` immediately). Because the user explicitly requested a patch release and the diff is strictly version-only, do **not** pause at `PULL_REQUESTS.md`'s Stage 1 gate—watch `CI Gate` (~10s version-only fast-path), squash-merge (`gh pr merge -R duhruh/void <number> --squash`), verify remote deletion, and resync.
4. **Tag merged `main` & push `vX.Y.Z`**: Follow Step 4 below.
5. **Monitor CI & verify release assets**: Follow Step 5 below.
6. **Publish concise patch release notes**: Write a brief headline, 1-sentence summary, `Fixes & Improvements`, and Full Changelog link, apply with `gh release edit -R duhruh/void vX.Y.Z --notes-file ...`, delete the temp file, and verify a clean working copy.

*(Optional shortcut: for a single-PR bug fix intended to ship immediately as a patch, the bump may be included in the fix PR itself, then tagged on `main` right after merge.)*

## Track B: Standard Release (minor, major, or UI-changing releases)

Execute every phase from `RELEASE.md` in order:

1. **Pre-flight checks**: Start from a clean release bookmark/branch or `jj` workspace / linked Git worktree synced with `main` on `origin` (`jj`: `jj status`, `jj git fetch`, `jj new main@origin`, `jj tag list`, `jj log -r '<PREV_TAG>..main@origin'`; `git`: `git status`, `git fetch origin main --prune`, `git checkout -b release/vX.Y.Z origin/main` / `git reset --hard origin/main`, `git describe --tags --abbrev=0`, `git log <PREV_TAG>..origin/main --oneline`), and run `npm run test` and `npm run build`.
2. **Optional screenshots**: Refresh with `node scripts/capture-screenshots.js` only if UI changes warrant it (include updated `docs/assets/` in the release PR commit).
3. **Bump version & open release PR**: Run `npm version <patch|minor|major> --no-git-tag-version`, verify `package.json`, `package-lock.json`, and `extensions/void-origin-bridge/manifest.json` (synced automatically via the `"version"` lifecycle hook), and commit `chore(release): vX.Y.Z` (`jj`: `jj commit -m "chore(release): vX.Y.Z"`, `jj bookmark set release/vX.Y.Z -r @-`; `git`: `git add package.json package-lock.json extensions/void-origin-bridge/manifest.json`, `git commit -m "chore(release): vX.Y.Z"` using the documented Windows GPG workaround only if signing fails). Follow `PULL_REQUESTS.md` to open a release PR, wait for `CI Gate` to pass (~10s for version-only bumps; otherwise `ubuntu-latest` + `windows-latest` by default, or all 3 OSes if labeled `run-macos`, while `v*` tags always run all 3 OSes), squash-merge into `main`, and clean up/resync. For pure version-only release PRs during an explicitly requested release, proceed straight through Stage 1/2 without pausing.
4. **Tag merged `main` & push `vX.Y.Z`**:
   - `jj`: `jj git fetch`, confirm the squashed release commit at `main@origin`, run `jj tag set vX.Y.Z -r main@origin`, and push with `jj git push --tag vX.Y.Z`.
   - `git`: `git fetch origin main --prune`, confirm the squashed release commit at `origin/main`, create the annotated tag (`git tag -a vX.Y.Z origin/main -m "vX.Y.Z"`), and push only the tag (`git push origin vX.Y.Z`).
5. **Monitor CI & verify release assets**: Watch the `Build and Release` tag workflow with `gh run list -R duhruh/void` / `gh run watch -R duhruh/void <run-id>` until all three OS build jobs (`win`, `osx` [packing `osx-arm64` + `osx-x64`], `linux`) and `Create GitHub Release` pass (check `pages-build-deployment` only if `docs/` changed), then verify the Velopack installers, `.nupkg` packages, and `releases.<channel>.json` manifests via `gh release view -R duhruh/void vX.Y.Z`.
6. **Publish curated release notes**: Write notes using the template in `RELEASE.md`, run `gh release edit -R duhruh/void vX.Y.Z --notes-file ...`, delete the temporary file, and confirm the working copy is clean (`jj status` / `git status`).
