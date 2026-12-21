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

1. Run pre-flight checks (`git status`, `git pull --ff-only`, `npm run test`, `npm run build`, and review commits since the previous tag).
2. Refresh screenshots with `node scripts/capture-screenshots.js` only if UI changes warrant it.
3. Bump the version and create the tag with `npm version <patch|minor|major>` (using the documented Windows GPG workaround only if signing fails).
4. Push `main` and the new tag (`git push origin main --follow-tags`).
5. Monitor the `Build and Release` tag workflow and `pages-build-deployment` with `gh`, then verify all expected installer assets via `gh release view vX.Y.Z`.
6. Publish curated user-facing release notes using the template in `RELEASE.md` via `gh release edit vX.Y.Z --notes-file ...`, delete the temporary file, and confirm `git status` is clean.
