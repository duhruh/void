---
name: release
description: >-
  Prepare, tag, verify, and publish a new Void desktop release including version
  bumping, GitHub Actions CI monitoring, asset verification, and curated GitHub
  release notes. Use when the user asks to cut, create, bump, tag, or publish a
  release for this repository.
---

# Release Workflow

Read [RELEASE.md](../../../RELEASE.md) at the repository root before proceeding. It is the authoritative runbook for releases in this repository.

Execute every phase from `RELEASE.md` in order:

1. Run pre-flight checks on a clean release branch or linked Git worktree synced with `origin/main` (`git status`, `git fetch origin main --prune`, `npm run test`, `npm run build`, and review commits since the previous tag against `origin/main`).
2. Refresh screenshots with `node scripts/capture-screenshots.js` only if UI changes warrant it (include updated `docs/assets/` in the release PR commit).
3. Bump the version with `npm version <patch|minor|major> --no-git-tag-version`, verify `package.json` and `package-lock.json`, commit `chore(release): vX.Y.Z` (using the documented Windows GPG workaround only if signing fails), and follow `PULL_REQUESTS.md` to open a release PR, wait for all 3 required OS CI checks (`Build & Release on ubuntu-latest`, `Build & Release on macos-latest`, `Build & Release on windows-latest`), squash-merge into `main`, and clean up/resync the branch.
4. Fetch `origin/main` (`git fetch origin main --prune`), confirm the squashed release commit is at the tip, create the annotated tag on `origin/main` (`git tag -a vX.Y.Z origin/main -m "vX.Y.Z"`), and push only the tag (`git push origin vX.Y.Z`).
5. Monitor the `Build and Release` tag workflow with `gh` until all three OS build jobs (`win`, `osx` [packing `osx-arm64` + `osx-x64`], `linux`) and `Create GitHub Release` pass (check `pages-build-deployment` only if `docs/` changed), then verify the Velopack installers, `.nupkg` packages, and `releases.<channel>.json` manifests via `gh release view vX.Y.Z`.
6. Publish curated user-facing release notes using the template in `RELEASE.md` via `gh release edit vX.Y.Z --notes-file ...`, delete the temporary file, and confirm `git status` is clean.
