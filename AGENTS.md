# Agent Instructions

## Releases
Whenever asked to prepare, bump, tag, verify, or publish a release for this repository, read and follow [RELEASE.md](./RELEASE.md) step by step. It is the single source of truth for release tooling, CI monitoring, asset verification, and curated release notes.

## Pull Requests
Whenever pushing commits on any non-`main` branch (including Git worktree branches) to `origin`, read and follow [PULL_REQUESTS.md](./PULL_REQUESTS.md) step by step:
- Always open a Pull Request targeting `main`, or update the existing PR's title and description if one is already open.
- Always keep the PR title and formatted description accurate and synced with the full current diff against `origin/main` on every push.
- When a PR is complete and CI checks pass, always **squash merge** into `main` (`gh pr merge <number> --squash`), ensure the remote head branch is deleted afterward, and in a linked Git worktree (avoiding `--delete-branch`) resync the clean branch onto `origin/main` (`git fetch origin --prune`, `git reset --hard origin/main`, and `git branch --unset-upstream`) so it can be reused cleanly.

## Repository Conventions
- Verify code changes with `npm run test` and `npm run build` before committing or releasing.
- Keep the working tree clean—never leave temporary files (such as `release-notes-*.md` or `pr-body*.md`) behind or commit them.
