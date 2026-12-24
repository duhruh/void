---
name: pull-request
description: >-
  Open, update, and—only after explicit user confirmation—monitor CI,
  squash-merge, and clean up GitHub pull requests using either Jujutsu (`jj`)
  or Git (`git`). Keeps the PR title and formatted Markdown description synced
  with the full diff against `main` on every push, then stops and waits for the
  user to confirm code is done before watching CI or merging.
---

# Pull Request Workflow

Read [PULL_REQUESTS.md](../../../PULL_REQUESTS.md) at the repository root before proceeding. It is the authoritative runbook for pull requests in this repository.

## VCS Detection & `gh` Usage

- If `.jj/` exists at the workspace root (or an ancestor), use **`jj`**. Otherwise, use **`git`**.
- Always pass `-R duhruh/void` to every `gh` command (and `--head <bookmark-or-branch>` on `gh pr list` and `gh pr create`) so commands work in non-colocated `jj` workspaces without a `.git/` directory.

## Stage 1: Push & Open/Update PR (Runs on Every Push)

1. **Pre-push verification**: Confirm the working copy is clean of temporary files, fetch `origin`, inspect the full diff stat (`jj`: `jj status`, `jj git fetch`, `jj log -r 'main@origin..@'`, `jj diff --stat -r 'main@origin..@'`; `git`: `git status`, `git fetch origin main`, `git log origin/main..HEAD --oneline`, `git diff --stat origin/main...HEAD`), and run `npm run test` and `npm run build`.
2. **Push bookmark / branch to `origin`**: Never push feature or workspace/worktree work directly to `main`.
   - `jj`: `jj bookmark set <bookmark> -r <rev>` then `jj git push -b <bookmark>`.
   - `git`: `git push -u origin <branch>` (using the documented Windows GPG workaround only if signing fails).
3. **Open or update the PR (always synced with code)**: Check for an existing open PR with `gh pr list -R duhruh/void --head <bookmark-or-branch> --state open --json number,url,state`. Generate a Conventional Commits title and a formatted Markdown body from the full diff against `main@origin` / `origin/main` using the template in `PULL_REQUESTS.md`, write it to `pr-body.md`, run `gh pr create -R duhruh/void --base main --head <bookmark-or-branch>` (new) or `gh pr edit -R duhruh/void <number>` (existing) with `--body-file pr-body.md`, delete `pr-body.md`, and confirm the working copy is clean (`jj status` / `git status`).
4. **Stop & wait gate**: Report the PR number and URL to the user and **stop here**. Do **not** watch CI checks (`gh pr checks --watch`) or merge until the user explicitly confirms code is done or asks to merge (e.g., *"we're code done"*, *"merge the PR"*, *"ship it"*). If more changes are requested, repeat Stage 1 and stop again. *(Narrow exception: pure version-bump release PRs during an explicitly requested release per `RELEASE.md` may proceed immediately through Stage 2.)*

## Stage 2: Monitor CI, Squash-Merge & Cleanup (Only After Explicit User Confirmation)

5. **Monitor CI & pre-merge checks**: Watch `.github/workflows/build-and-release.yml` checks with `gh pr checks -R duhruh/void <number> --watch`, verify `mergeable`/`mergeStateStatus`, and ensure the PR title/body still match the final diff.
6. **Squash merge into `main`**: Always merge with `gh pr merge -R duhruh/void <number> --squash` (never merge commit or rebase) and verify `state`/`mergedAt`.
7. **Post-merge cleanup & workspace resync**:
   - `jj`: Confirm `MERGED` and no unpushed changes beyond the merged PR, run `jj git fetch`, check `jj bookmark list --all-remotes <bookmark>` (if `<bookmark>@origin` remains, `jj bookmark delete <bookmark>` then `jj git push -b <bookmark>`; if only a stale local bookmark remains, `jj bookmark forget <bookmark>`), and run `jj new main@origin` (for temporary secondary workspaces, forget from the primary repo and remove the directory).
   - `git`: Verify remote deletion via `git ls-remote --heads origin <branch>` (falling back to `git push origin --delete <branch>`). In a normal checkout, switch to `main`, pull, prune, and delete the local branch. In a linked Git worktree (never use `--delete-branch`), after confirming `MERGED` and a clean `git status`, run `git fetch origin --prune`, `git reset --hard origin/main`, and `git branch --unset-upstream`.
