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

Execute every phase from `RELEASE.md` in order:

1. **Pre-flight checks**: Start from a clean release bookmark/branch or `jj` workspace / linked Git worktree synced with `main` on `origin` (`jj`: `jj status`, `jj git fetch`, `jj new main@origin`, `jj tag list`, `jj log -r '<PREV_TAG>..main@origin'`; `git`: `git status`, `git fetch origin main --prune`, `git checkout -b release/vX.Y.Z origin/main` / `git reset --hard origin/main`, `git describe --tags --abbrev=0`, `git log <PREV_TAG>..origin/main --oneline`), and run `npm run test` and `npm run build`.
2. **Optional screenshots**: Refresh with `node scripts/capture-screenshots.js` only if UI changes warrant it (include updated `docs/assets/` in the release PR commit).
3. **Bump version & open release PR**: Run `npm version <patch|minor|major> --no-git-tag-version`, verify `package.json` and `package-lock.json`, and commit `chore(release): vX.Y.Z` (`jj`: `jj commit -m "chore(release): vX.Y.Z"`, `jj bookmark set release/vX.Y.Z -r @-`; `git`: `git add package.json package-lock.json`, `git commit -m "chore(release): vX.Y.Z"` using the documented Windows GPG workaround only if signing fails). Follow `PULL_REQUESTS.md` to open a release PR, wait for `CI Gate` to pass (`ubuntu-latest` + `windows-latest` by default; add the `run-macos` label for pre-merge macOS validation, while `v*` tags always run all 3 OSes), squash-merge into `main`, and clean up/resync.
4. **Tag merged `main` & push `vX.Y.Z`**:
   - `jj`: `jj git fetch`, confirm the squashed release commit at `main@origin`, run `jj tag set vX.Y.Z -r main@origin`, and push with `jj git push --tag vX.Y.Z`.
   - `git`: `git fetch origin main --prune`, confirm the squashed release commit at `origin/main`, create the annotated tag (`git tag -a vX.Y.Z origin/main -m "vX.Y.Z"`), and push only the tag (`git push origin vX.Y.Z`).
5. **Monitor CI & verify release assets**: Watch the `Build and Release` tag workflow with `gh run list -R duhruh/void` / `gh run watch -R duhruh/void <run-id>` until all three OS build jobs (`win`, `osx` [packing `osx-arm64` + `osx-x64`], `linux`) and `Create GitHub Release` pass (check `pages-build-deployment` only if `docs/` changed), then verify the Velopack installers, `.nupkg` packages, and `releases.<channel>.json` manifests via `gh release view -R duhruh/void vX.Y.Z`.
6. **Publish curated release notes**: Write notes using the template in `RELEASE.md`, run `gh release edit -R duhruh/void vX.Y.Z --notes-file ...`, delete the temporary file, and confirm the working copy is clean (`jj status` / `git status`).
