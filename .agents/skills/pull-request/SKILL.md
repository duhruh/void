---
name: pull-request
description: >-
  Open, maintain, verify, squash-merge, and clean up GitHub pull requests
  whenever pushing commits on a non-main or Git worktree branch to origin. Keeps
  the PR title and formatted Markdown description synced with the full diff
  against origin/main, monitors CI checks, squash-merges into main, and ensures
  merged branches are deleted safely.
---

# Pull Request Workflow

Read [PULL_REQUESTS.md](../../../PULL_REQUESTS.md) at the repository root before proceeding. It is the authoritative runbook for pull requests in this repository.

Execute every applicable phase from `PULL_REQUESTS.md` in order:

1. **Pre-push verification**: Confirm the working tree is clean of temporary files, run `npm run test` and `npm run build`, fetch `origin/main`, and inspect the full branch diff (`git log origin/main..HEAD --oneline` and `git diff --stat origin/main...HEAD`).
2. **Push branch to `origin`**: Never push feature or worktree work directly to `main`; push with `git push -u origin <branch>` (using the documented Windows GPG workaround only if signing fails).
3. **Open or update the PR (always synced with code)**: Check for an existing open PR (`gh pr view --json number,url,state` or `gh pr list --head <branch> --state open`). Generate a Conventional Commits title and a pretty Markdown body from the full `git diff origin/main...HEAD` using the template in `PULL_REQUESTS.md`, write it to `pr-body.md`, run `gh pr create --base main` (new) or `gh pr edit <number>` (existing) with `--body-file pr-body.md`, delete `pr-body.md`, and confirm `git status` is clean.
4. **Monitor CI & pre-merge checks**: Watch `.github/workflows/build-and-release.yml` checks with `gh pr checks <number> --watch`, verify `mergeable`/`mergeStateStatus`, and ensure the title/body still match the final code.
5. **Squash merge into `main`**: When ready and CI is green, always merge with `gh pr merge <number> --squash` (never merge commit or rebase) and verify `state`/`mergedAt`.
6. **Post-merge branch cleanup & worktree resync**: Verify remote branch deletion with `git ls-remote --heads origin <branch>` and run `git push origin --delete <branch>` if it still exists. In a normal checkout, switch to `main`, pull, prune, and delete the local branch. In a linked Git worktree, after confirming the PR is `MERGED`, the remote branch is deleted, and `git status` is clean (no uncommitted changes or unpushed commits beyond the merged PR), run `git fetch origin --prune`, `git reset --hard origin/main`, and `git branch --unset-upstream` so the stale tracking ref and upstream warning are cleared and the worktree branch stays cleanly reusable for future PRs.
