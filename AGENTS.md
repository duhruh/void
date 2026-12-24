# Agent Instructions

## Version Control Detection
This repository supports both **Jujutsu (`jj`)** and **Git (`git`)**. Before running VCS commands, check which tool manages the workspace:
- If a `.jj/` directory exists at the workspace root (or an ancestor), use **`jj`** (works for both non-colocated and colocated repos).
- Otherwise, use **`git`**.

Always pass `-R duhruh/void` to `gh` CLI commands (and explicit `--head <bookmark-or-branch>` where applicable) so workflows work identically in non-colocated `jj` workspaces without a `.git/` directory.

## Releases
Whenever asked to prepare, bump, tag, verify, or publish a release for this repository, read and follow [RELEASE.md](./RELEASE.md) step by step. It is the single source of truth for both the **Fast Patch Release** track (pure version-bump patch releases from an already-green `main`) and the standard release track (minor, major, or UI-changing releases), as well as release tooling, CI monitoring, asset verification, and curated release notes.

## Pull Requests
Whenever pushing commits/changes on any non-`main` bookmark or branch (including `jj` workspaces or Git worktrees) to `origin`, read and follow [PULL_REQUESTS.md](./PULL_REQUESTS.md) step by step. The workflow has two distinct stages:

- **Stage 1 (runs on every push):**
  - Open a Pull Request targeting `main`, or update the existing PR's title and formatted description if one is already open.
  - Keep the PR title and formatted description accurate and synced with the full current diff against `main@origin` / `origin/main` on every push.
  - **Stop and report the PR URL.** Do **not** automatically monitor CI checks or merge after opening or updating a PR. *(Narrow exception: pure version-bump release PRs opened as part of an explicit release request per [RELEASE.md](./RELEASE.md) may proceed immediately through Stage 2.)*
- **Stage 2 (runs only after explicit user confirmation, e.g., *"we're code done"*, *"merge the PR"*, or *"ship it"*):**
  - Monitor CI checks, verify mergeability and that the final PR title/description match the diff, and **squash merge** into `main` (`gh pr merge -R duhruh/void <number> --squash`).
  - Verify the remote branch/bookmark is deleted afterward, and clean up or resync the local `jj` workspace (`jj git fetch`, clean up bookmark, `jj new main@origin`) or `git` branch/worktree (avoiding `--delete-branch` in linked Git worktrees).

## Repository Conventions
- Verify code changes with `npm run test` and `npm run build` before committing or releasing.
- Keep the working copy clean—never leave temporary files (such as `release-notes-*.md` or `pr-body*.md`) behind or commit them.
