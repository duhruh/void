# Pull Request Process

This document is the single source of truth for opening, maintaining, squash-merging, and cleaning up pull requests in **Void** (`duhruh/void`). Humans and AI agents—especially when working in Git worktrees—should follow these steps in order.

---

## Prerequisites

- **Node.js 20+** and `npm`
- **git** on a dedicated non-`main` branch (or Git worktree branch)
- **GitHub CLI (`gh`)** installed and authenticated with push, PR, and merge access to `duhruh/void`

---

## Recommended GitHub Repository Settings

Configure these repository-level guardrails once on GitHub so squash merging and remote branch deletion are enforced even outside agent workflows:

1. Open **`https://github.com/duhruh/void/settings`** (**Settings** → **General**).
2. Scroll to the **Pull Requests** section.
3. Uncheck **Allow merge commits**.
4. Uncheck **Allow rebase merging**.
5. Keep **Allow squash merging** checked.
6. Under **Default commit message**, select **Pull request title** (or **Pull request title and description** if you want the full PR body preserved in `git log`).
7. Check **Automatically delete head branches**.

> **CLI alternative:** Apply the same settings in one command with `gh`:
> ```bash
> gh repo edit duhruh/void --enable-squash-merge --enable-merge-commit=false --enable-rebase-merge=false --delete-branch-on-merge
> ```

### GitHub Rulesets

Two active repository rulesets (with **no bypass actors**) enforce these guardrails directly on GitHub:

- **`Protect main`** (branch ruleset targeting the default branch `main`):
  - **Restrict deletions**, **Block force pushes**, and **Require linear history**.
  - **Require a pull request before merging**: squash-only merge method, `0` required approvals (suitable for solo merging while still gating merges behind PRs), and **Require conversation resolution**.
  - **Require status checks to pass** (with **Require branches to be up to date before merging** enabled):
    - `Build & Release on ubuntu-latest` (GitHub Actions)
    - `Build & Release on macos-latest` (GitHub Actions)
    - `Build & Release on windows-latest` (GitHub Actions)
- **`Protect release tags`** (tag ruleset targeting `refs/tags/v*`):
  - **Restrict deletions**, **Restrict updates**, and **Block force pushes** so published release tags remain immutable.

---

## Step-by-Step Pull Request Workflow

### 1. Pre-Push Verification

1. Confirm your working tree has no stray temporary files (such as `pr-body*.md` or `release-notes-*.md`) and review what will be sent:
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

### 2. Push Branch to `origin`

Never push feature or worktree changes directly to `main`. Push your branch and set upstream tracking:

```bash
git push -u origin <branch>
```

> **Windows GPG gotcha:** If local commit signing fails with `gpg-agent: socket file removed`, temporarily disable signing, make the commit, and immediately restore it:
> ```powershell
> git config commit.gpgsign false
> git commit -m "<type>: <summary>"
> git config commit.gpgsign true
> ```

### 3. Open or Update the Pull Request (Always Synced with Code)

Every time you push commits on a non-`main` branch—whether it is the first push or a follow-up update—make sure an open Pull Request exists and accurately reflects the **entire** branch diff against `origin/main` (not just the latest commit).

1. Check if an open PR already exists for your branch:
   ```bash
   gh pr view --json number,url,state
   # Or explicitly by branch name:
   gh pr list --head <branch> --state open
   ```
2. Inspect the full diff against `origin/main` so every claim in the PR title and body is grounded in the current code:
   ```bash
   git diff origin/main...HEAD
   git log origin/main..HEAD --oneline
   ```
3. Write the formatted PR description (using the [PR Description Template](#pr-title--description-template) below) to a temporary file named `pr-body.md`. Using `--body-file` avoids PowerShell 5.1 quoting and newline escaping issues.
4. Create the PR if none exists, or update the existing PR on every follow-up push:
   - **New PR:**
     ```bash
     gh pr create --base main --title "<type>(<optional-scope>): <concise summary>" --body-file pr-body.md
     ```
   - **Existing PR:**
     ```bash
     gh pr edit <number> --title "<type>(<optional-scope>): <concise summary>" --body-file pr-body.md
     ```
5. Immediately delete the temporary file and verify the working tree is clean:
   ```powershell
   Remove-Item pr-body.md   # POSIX: rm pr-body.md
   git status
   ```

### 4. Monitor CI & Pre-Merge Checks

1. Watch the PR checks triggered by `.github/workflows/build-and-release.yml` across `ubuntu-latest`, `macos-latest`, and `windows-latest`:
   ```bash
   gh pr checks <number> --watch
   ```
   *(Or run `gh pr checks <number>` for a point-in-time snapshot.)*
2. Verify there are no merge conflicts and the PR is mergeable:
   ```bash
   gh pr view <number> --json mergeable,mergeStateStatus
   ```
3. Confirm the PR title and description still match the final pushed code. Because squash merging uses the **PR title** as the commit subject on `main`, a stale or vague title pollutes repository history.

### 5. Squash Merge into `main`

When the work is complete, CI checks pass, and the PR description is up to date, always **squash merge** (never use a merge commit or rebase merge):

```bash
gh pr merge <number> --squash
```

Confirm the merge completed cleanly:

```bash
gh pr view <number> --json state,mergedAt
```

### 6. Post-Merge Branch Cleanup & Worktree Resync

1. **Remote branch:** Verify whether GitHub's **Automatically delete head branches** setting already removed the branch on `origin`:
   ```bash
   git ls-remote --heads origin <branch>
   ```
   If the command still returns a ref, delete the remote branch manually:
   ```bash
   git push origin --delete <branch>
   ```
2. **Local branch cleanup or resync:** Choose the right path for your checkout type:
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

- **PowerShell 5.1 quoting:** Never inline multi-line Markdown with `--body "..."` on Windows PowerShell 5.1—always write to `pr-body.md`, pass `--body-file pr-body.md`, and delete it right after.
- **Linked Git worktrees & `--delete-branch`:** Running `gh pr merge <number> --squash --delete-branch` inside a linked worktree attempts to switch to `main` and remove the active branch/directory, which fails when `main` is checked out elsewhere. Always merge with `gh pr merge <number> --squash`, verify remote deletion via `git ls-remote --heads origin <branch>` (falling back to `git push origin --delete <branch>`), and resync the worktree branch with `git fetch origin --prune` (no `main` refspec, so the deleted `origin/<branch>` ref is actually pruned), `git reset --hard origin/main`, and `git branch --unset-upstream` once clean and confirmed `MERGED`.
- **Resync vs. rebase after squash merge:** Squash-merging creates a brand-new commit SHA on `main` with no merge link back to the original branch commits. Always use `git reset --hard origin/main` (only after verifying the PR is `MERGED` and `git status` is clean with no unpushed commits beyond the merged PR) rather than `git rebase`, which can replay pre-squash commits and trigger self-conflicts.
- **Stale PR descriptions after follow-up pushes:** Always regenerate the title and body from the full `git diff origin/main...HEAD` and `git log origin/main..HEAD` on every push—never describe only the most recent commit.
- **Clean working tree:** Never commit or leave behind temporary files such as `pr-body.md`, `pr-body-*.md`, or `release-notes-*.md`.
