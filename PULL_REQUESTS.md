# Pull Request Process

This document is the single source of truth for opening, maintaining, squash-merging, and cleaning up pull requests in **Void** (`duhruh/void`). Humans and AI agents—whether using **Jujutsu (`jj`)** (non-colocated or colocated) or **Git (`git`)**—should follow these steps in order.

---

## Prerequisites

- **Node.js 20+** and `npm`
- **Jujutsu (`jj`)** or **Git (`git`)** on a dedicated non-`main` bookmark/branch (or `jj` workspace / Git worktree)
- **GitHub CLI (`gh`)** installed and authenticated with push, PR, and merge access to `duhruh/void`

### Detecting the Active VCS

- If a `.jj/` directory exists at the workspace root (or an ancestor), use the **`jj`** commands below.
- Otherwise, use the **`git`** commands below.

> **Non-colocated `jj` note:** Every `gh` command below passes `-R duhruh/void` (and explicit `--head <bookmark-or-branch>` where needed) so it works without requiring a `.git/` directory at the repository root.

---

## Recommended GitHub Repository Settings

Configure these repository-level guardrails once on GitHub so squash merging and remote branch deletion are enforced even outside agent workflows:

1. Open **`https://github.com/duhruh/void/settings`** (**Settings** → **General**).
2. Scroll to the **Pull Requests** section.
3. Uncheck **Allow merge commits**.
4. Uncheck **Allow rebase merging**.
5. Keep **Allow squash merging** checked.
6. Under **Default commit message**, select **Pull request title** (or **Pull request title and description** if you want the full PR body preserved in commit history).
7. Check **Automatically delete head branches**.

> **CLI alternative:** Apply the same settings in one command with `gh`:
> ```bash
> gh repo edit duhruh/void --enable-squash-merge --enable-merge-commit=false --enable-rebase-merge=false --delete-branch-on-merge
> ```

### GitHub Rulesets

Two active repository rulesets enforce these guardrails directly on GitHub:

- **`Protect main`** (branch ruleset targeting the default branch `main`, with **Repository Admin** bypass in **`pull_request` mode only** so admins can force-merge PRs during CI outages while direct pushes to `main` remain blocked):
  - **Restrict deletions**, **Block force pushes**, and **Require linear history**.
  - **Require a pull request before merging**: squash-only merge method, `0` required approvals (suitable for solo merging while still gating merges behind PRs), and **Require conversation resolution**.
  - **Require status checks to pass** (with **Require branches to be up to date before merging** enabled):
    - `CI Gate` (GitHub Actions) — passes immediately when a PR only touches `*.md`, `docs/**`, `scripts/capture-screenshots.js`, and/or `scripts/generate-icons.js` files, or when it only bumps `"version"` fields in `package.json`, `package-lock.json`, and `extensions/void-origin-bridge/manifest.json` (verified by strict JSON equality outside version fields and lock-step matching across all three files, failing closed on any other edit or mismatch). It runs only pinentry jobs (`Build & Test Pinentry (...)`) when a PR only touches `pinentry/**` (plus optional docs/Markdown/marketing scripts), and runs full app build/test jobs (`Build & Release on ...`) when app/workflow files change. Routine PRs run `ubuntu-latest` and `windows-latest` (plus macOS `pinentry` Go cross-compilation on Ubuntu) and skip Velopack setup/packaging/upload to keep feedback fast; `macos-15-intel` runs on non-version-only `push` to `main`, `v*` release tags, manual `workflow_dispatch` runs, and PRs labeled `run-macos`. Velopack setup/packaging (`vpk pack`) runs only on `v*` tags and `workflow_dispatch`.
- **`Protect release tags`** (tag ruleset targeting `refs/tags/v*`, **no bypass actors**):
  - **Restrict deletions**, **Restrict updates**, and **Block force pushes** so published release tags remain immutable.

---

## Two-Stage Workflow Overview

1. **Stage 1 — Push & Open/Update PR (runs on every push):** Verify, push the bookmark/branch, open or update the PR synced with the full diff, **then stop and report the PR URL.** Do **not** watch CI checks or merge automatically.
2. **Stage 2 — Monitor CI, Squash-Merge & Cleanup (runs only after explicit user confirmation):** Wait until the user confirms code is done or asks to merge (e.g., *"we're code done"*, *"merge the PR"*, *"ship it"*), then watch CI, squash-merge into `main`, verify remote deletion, and resync the workspace/branch.

---

## Stage 1: Push & Open/Update PR (Runs on Every Push)

### 1. Pre-Push Verification

1. Confirm your working copy has no stray temporary files (such as `pr-body*.md` or `release-notes-*.md`), fetch `origin`, and review what will be sent:
   - **`jj`:**
     ```bash
     jj status
     jj git fetch
     jj log -r 'main@origin..@'
     jj diff --stat -r 'main@origin..@'
     ```
   - **`git`:**
     ```bash
     git status
     git fetch origin main
     git log origin/main..HEAD --oneline
     git diff --stat origin/main...HEAD
     ```
2. Run tests and build:
   ```bash
   npm run test
   npm run build
   ```

### 2. Push Bookmark / Branch to `origin`

Never push feature or workspace/worktree changes directly to `main`.

- **`jj`:**
  Ensure your changes are described/committed, point a bookmark at the revision you want to submit, and push it (auto-tracks on `jj 0.48+`):
  ```bash
  jj bookmark set <bookmark> -r <rev>
  jj git push -b <bookmark>
  ```
- **`git`:**
  Push your branch and set upstream tracking:
  ```bash
  git push -u origin <branch>
  ```
  > **Windows GPG gotcha (Git only):** If local commit signing fails with `gpg-agent: socket file removed`, temporarily disable signing, make the commit, and immediately restore it:
  > ```powershell
  > git config commit.gpgsign false
  > git commit -m "<type>: <summary>"
  > git config commit.gpgsign true
  > ```

### 3. Open or Update the Pull Request (Always Synced with Code)

Every time you push changes on a non-`main` bookmark or branch—whether it is the first push or a follow-up update—make sure an open Pull Request exists and accurately reflects the **entire** diff against `main@origin` / `origin/main` (not just the latest commit).

1. Check if an open PR already exists for your bookmark/branch:
   ```bash
   gh pr list -R duhruh/void --head <bookmark-or-branch> --state open --json number,url,state
   ```
2. Inspect the full diff against `main` so every claim in the PR title and body is grounded in the current code:
   - **`jj`:**
     ```bash
     jj diff -r 'main@origin..<bookmark>'
     jj log -r 'main@origin..<bookmark>'
     ```
   - **`git`:**
     ```bash
     git diff origin/main...HEAD
     git log origin/main..HEAD --oneline
     ```
3. Write the formatted PR description (using the [PR Title & Description Template](#pr-title--description-template) below) to a temporary file named `pr-body.md`. Using `--body-file` avoids PowerShell 5.1 quoting and newline escaping issues.
4. Create the PR if none exists, or update the existing PR on every follow-up push:
   - **New PR:**
     ```bash
     gh pr create -R duhruh/void --base main --head <bookmark-or-branch> --title "<type>(<optional-scope>): <concise summary>" --body-file pr-body.md
     ```
   - **Existing PR:**
     ```bash
     gh pr edit -R duhruh/void <number> --title "<type>(<optional-scope>): <concise summary>" --body-file pr-body.md
     ```
5. Immediately delete the temporary file and verify the working copy is clean:
   ```powershell
   Remove-Item pr-body.md   # POSIX: rm pr-body.md
   jj status                # or: git status
   ```

> [!IMPORTANT]
> **Stop & Wait Gate:** After creating or updating the PR and deleting `pr-body.md`, **stop here.** Report the PR number and URL to the user and **do not** start watching CI checks (`gh pr checks --watch`) or merging the PR. Wait until the user explicitly confirms code is done or asks to merge (e.g., *"we're code done"*, *"merge the PR"*, *"ship it"*). If additional changes are requested before merge, repeat Stage 1 and stop again. *(Narrow exception: pure version-bump release PRs when the user explicitly requested a release per [RELEASE.md](./RELEASE.md) may proceed immediately through Stage 2.)*

---

## Stage 2: Monitor CI, Squash-Merge & Cleanup (Only After Explicit User Confirmation)

Only begin this stage once the user explicitly asks to merge or confirms the PR is code-done.

### 4. Monitor CI & Pre-Merge Checks

1. Watch the PR checks triggered by `.github/workflows/build-and-release.yml` (`CI Gate`, plus `ubuntu-latest` and `windows-latest` by default—or all three OSes including `macos-15-intel` when the `run-macos` label is applied—under `Build & Test Pinentry (...)` for `pinentry/**`-only changes or `Build & Release on ...` for app/workflow changes):
   ```bash
   gh pr checks -R duhruh/void <number> --watch
   ```
   *(Or run `gh pr checks -R duhruh/void <number>` for a point-in-time snapshot.)*
2. Verify there are no merge conflicts and the PR is mergeable:
   ```bash
   gh pr view -R duhruh/void <number> --json mergeable,mergeStateStatus
   ```
3. Confirm the PR title and description still match the final pushed code. Because squash merging uses the **PR title** as the commit subject on `main`, a stale or vague title pollutes repository history.

### 5. Squash Merge into `main`

When the work is confirmed done, CI checks pass, and the PR description is up to date, always **squash merge** (never use a merge commit or rebase merge):

```bash
gh pr merge -R duhruh/void <number> --squash
```

Confirm the merge completed cleanly:

```bash
gh pr view -R duhruh/void <number> --json state,mergedAt
```

> **Admin Force-Merge (Bypass):** Because `Protect main` grants Repository Admins bypass in `pull_request` mode, you can override a blocked/capacity-failed check (such as a queued `macos-15-intel` runner outage) when necessary:
> - **GitHub UI:** Check **Merge without waiting for requirements to be met (bypass branch protections)** on the PR merge box before clicking **Squash and merge**.
> - **CLI:** Run `gh pr merge -R duhruh/void <number> --squash --admin`.
>
> Direct pushes to `main` remain blocked.

### 6. Post-Merge Cleanup & Workspace Resync

Choose the right path for your active VCS and workspace layout:

- **`jj` (primary repository or `jj workspace`):**
  1. Confirm the PR state is `MERGED` and there are no unpushed local changes beyond the merged PR:
     ```bash
     jj status
     jj log -r 'main@origin..@'
     ```
  2. Fetch updated remote refs:
     ```bash
     jj git fetch
     ```
  3. Check whether the remote bookmark still exists:
     ```bash
     jj bookmark list --all-remotes <bookmark>
     ```
     - If `<bookmark>@origin` still exists, delete and push the deletion:
       ```bash
       jj bookmark delete <bookmark>
       jj git push -b <bookmark>
       ```
     - If only a stale local bookmark remains, forget it locally:
       ```bash
       jj bookmark forget <bookmark>
       ```
  4. Start a clean working copy directly on the squashed `main@origin`:
     ```bash
     jj new main@origin
     ```
     *(If you used a temporary secondary `jj workspace` and are done with it, run `jj workspace forget <name>` from the primary repository and delete its directory.)*

- **`git` (normal checkout or linked Git worktree):**
  1. **Remote branch:** Verify whether GitHub's **Automatically delete head branches** setting already removed the branch on `origin`:
     ```bash
     git ls-remote --heads origin <branch>
     ```
     If the command still returns a ref, delete the remote branch manually:
     ```bash
     git push origin --delete <branch>
     ```
  2. **Local branch cleanup or resync:**
     - **Normal repository checkout:**
       ```bash
       git checkout main
       git pull --ff-only origin main
       git fetch --prune
       git branch -D <branch>
       ```
     - **Linked Git worktree:** Do **not** run `gh pr merge --delete-branch` or delete the active worktree directory while operating inside it (`git checkout main` fails when `main` is already checked out in the primary repository). Instead, resync the worktree branch onto the squashed `origin/main` so you can keep using the same worktree and branch name for future PRs:
       1. Confirm the PR state is `MERGED` and `git status` is completely clean (no uncommitted changes or unpushed local commits beyond the merged PR).
       2. Fetch all refs (omitting `main` so `--prune` removes the deleted `origin/<branch>` tracking ref), reset the branch onto `origin/main`, and unset the deleted upstream:
          ```bash
          git fetch origin --prune
          git reset --hard origin/main
          git branch --unset-upstream
          ```
       *(Omitting `main` from `git fetch origin --prune` is required so Git prunes the deleted remote branch ref, and `--unset-upstream` clears the "upstream is gone" warning in `git status` until your next `git push -u`. The branch is now cleanly aligned with the squashed commit on `origin/main`—avoiding stale pre-squash commits and self-conflicts when you later push again to open a new PR under the same branch name.)*

---

## PR Title & Description Template

### Title Convention

Use a Conventional Commits-style title in imperative mood (aim for ≤ 72 characters), since squash merging turns the PR title into the `main` commit subject:

```text
<type>(<optional-scope>): <concise summary>
```

Common types: `feat`, `fix`, `refactor`, `docs`, `chore`, `test`.

### Description Template

Include only the sections that apply to the PR and never leave placeholder text behind:

```markdown
## ✨ Summary

<1–3 concise sentences explaining what this PR changes, why it matters, and the high-level approach.>

## 🔍 What Changed

| Area / File | Change |
| :--- | :--- |
| `path/to/file` | <Exact behavior or logic changed.> |

<!-- Or use concise bullets when a table is unnecessary: -->
- **`<Component or File>`**: <Exact explanation of what changed in the code and why.>

## 🧠 Technical Details

<!-- Optional: include only for non-obvious design decisions, edge cases, config changes, or tradeoffs. -->
- <Key decision, invariant, or edge case handled.>

## ✅ Verification

- [x] `npm run test` — <result, e.g., all X tests passed>
- [x] `npm run build` — <result, e.g., succeeded with zero errors>
- [ ] <CI / manual / UI checks as applicable>

## 📸 Screenshots

<!-- Optional: include only for visible UI changes. Omit this section otherwise. -->
```

---

## Known Pitfalls & Conventions

- **Never auto-watch CI or auto-merge on PR open/update:** Always stop after Stage 1 (creating/updating the PR and reporting the URL). Only enter Stage 2 (CI monitoring, squash merge, and cleanup) when the user explicitly confirms code is done or requests a merge—except for pure version-bump release PRs during an explicitly requested release per [RELEASE.md](./RELEASE.md).
- **Non-colocated `jj` & `gh` CLI:** Without a `.git/` directory at the repo root, `gh` cannot infer the GitHub repository or current branch. Always pass `-R duhruh/void` on every `gh` command and `--head <bookmark-or-branch>` on `gh pr list` / `gh pr create`.
- **PowerShell 5.1 quoting:** Never inline multi-line Markdown with `--body "..."` on Windows PowerShell 5.1—always write to `pr-body.md`, pass `--body-file pr-body.md`, and delete it right after.
- **Linked Git worktrees & `--delete-branch`:** Running `gh pr merge <number> --squash --delete-branch` inside a linked worktree attempts to switch to `main` and remove the active branch/directory, which fails when `main` is checked out elsewhere. Always merge with `gh pr merge -R duhruh/void <number> --squash`, verify remote deletion via `git ls-remote --heads origin <branch>` (falling back to `git push origin --delete <branch>`), and resync the worktree branch with `git fetch origin --prune` (no `main` refspec, so the deleted `origin/<branch>` ref is actually pruned), `git reset --hard origin/main`, and `git branch --unset-upstream` once clean and confirmed `MERGED`.
- **Resync vs. rebase after squash merge:** Squash-merging creates a brand-new commit SHA on `main` with no merge link back to the original branch commits. After confirming the PR is `MERGED` and no unpushed changes remain, use `jj new main@origin` (for `jj`) or `git reset --hard origin/main` (for `git`) rather than rebasing pre-squash commits, which can trigger self-conflicts.
- **Stale PR descriptions after follow-up pushes:** Always regenerate the title and body from the full diff against `main@origin` / `origin/main` on every push—never describe only the most recent commit.
- **Clean working copy:** Never commit or leave behind temporary files such as `pr-body.md`, `pr-body-*.md`, or `release-notes-*.md`.
