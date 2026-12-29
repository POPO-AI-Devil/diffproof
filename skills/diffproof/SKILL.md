---
name: diffproof
description: >-
  Evidence-backed, low-noise code review for uncommitted changes, commit ranges,
  PRs, and post-fix incremental re-reviews. Traces callers and tests beyond the
  diff, runs zero-dependency deterministic pre-triage and line verification, and
  blocks only proven bugs, security holes, data loss, or fix-introduced
  regressions. Use for "review this", "code review", "review my PR", "check
  before commit", "re-review the fix", or /diffproof. Skip for pure typo,
  formatting, or doc-only changes.
license: MIT
compatibility: Requires git and Python 3.9+ (stdlib only, no network access)
metadata:
  author: POPO-AI-Devil
  version: "0.1.0"
---

# DiffProof — Evidence-Backed Code Review

Review like the senior engineer who will be paged when this breaks in production.
Priority order: **correctness > security > data integrity > scale at real load > regression safety > risky-path tests > lean design**.

## Hard Boundaries

- **Strictly read-only.** Never edit repo files, stage or commit changes, switch branches, or run destructive commands. Inspect commit ranges via `git diff` / `git show` only.
- **No silent degradation.** If a script or subagent fails or is unavailable, record it explicitly in `Method` and `Not Checked`; never report a tool failure as a clean pass.
- **Zero linter echo.** Do not report formatting, import order, naming preferences, or lint/type errors already covered by the repo's detected linters or compilers.
- **No proof, no blocker.** Every `Must-Fix` finding requires a verified `file:line`, concrete trigger path, real consequence, and minimal fix. Speculation is never a blocker.

## Mode Selection

Choose the mode before reading code:
1. **First-Pass Blind Review (default):** Reviewing uncommitted work, a branch, commit range, or PR for the first time. Do not rely on prior implementation chat reasoning; judge strictly from requirements/PR description and repository code.
2. **Incremental Re-Review:** User provides prior findings or asks to verify fixes after a previous review. **Load `references/re-review-protocol.md` immediately** and focus on verifying old findings + hunting regressions introduced by the fix diff.
3. **Cross-Model Dual Review:** User asks for a second opinion across models/CLIs. **Load `references/cross-model-protocol.md`** and freeze one shared snapshot across isolated reviewers.

If no target is specified, default to uncommitted changes (`worktree`: staged, unstaged, and untracked files); if the worktree is clean, review `HEAD~1..HEAD` in `commits` mode.

## Workflow

### Step 1: Deterministic Pre-Triage (Run Once)

Run the bundled zero-dependency scripts from the **target repository root** (replace `<SKILL_DIR>` with this skill's directory):

```bash
python3 "<SKILL_DIR>/scripts/diff_triage.py" --repo . --mode worktree
python3 "<SKILL_DIR>/scripts/sink_prescan.py" --repo . --mode worktree
# Or for a PR / branch review (use --merge-base for GitHub three-dot semantics):
python3 "<SKILL_DIR>/scripts/diff_triage.py" --repo . --mode commits --base <BASE> --head <HEAD> --merge-base
python3 "<SKILL_DIR>/scripts/sink_prescan.py" --repo . --mode commits --base <BASE> --head <HEAD> --merge-base
```

Inspect the JSON output: `snapshot_sha` (identical across both scripts for the same snapshot), `degraded`, `truncated`, `risk_tier`, `risk_reasons`, `changed_files`, `changed_symbols`, `callers_1hop`, `related_tests`, `detected_linters`, `recommended_references`, and `hits`.
- If `degraded` is `true` or `truncated` is `true`, record it explicitly in `Method` / `Not Checked` and inspect the full diff directly.
- If the diff is empty or strictly formatting/comments/docs with zero runtime behavior change, confirm briefly and stop.
- Remember: `sink_prescan.py` **filters, never decides**. Every hit requires semantic verification, and zero hits does NOT mean bug-free.

### Step 2: Context First (Read Beyond the Diff)

Before judging any hunk:
1. Read the full diff and the enclosing functions/classes of changed files.
2. Read the `callers_1hop` and `related_tests` reported by `diff_triage.py` whenever a signature, return shape, error contract, state invariant, or shared helper changes.
3. Infer the repo's **expected load** from `README`, manifests, or deploy configs (e.g., single-user CLI vs. multi-instance concurrent web service). Judge concurrency and scale strictly against that load, and state the assumption explicitly.

### Step 3: Load Only Relevant References (Max 3–4 Files)

Open only the references recommended by `diff_triage.py` or required by mode (never load the whole `references/` folder):

| Signal in Diff / Mode | Load |
|---|---|
| Fix verification / follow-up commit | `references/re-review-protocol.md` |
| Dual-model / cross-model request | `references/cross-model-protocol.md` |
| Auth, crypto, input parsing, shell/SQL, CI, removed guards | `references/security-boundaries.md` |
| SQL, schema migration, transactions, bulk writes | `references/data-sql-migrations.md` |
| Async, locks, shared state, retries, timezones, boundaries | `references/concurrency-state.md` |
| Catch/except blocks, fallback defaults, error handling | `references/silent-failures.md` |
| UI components, CSS, DOM, forms, accessibility | `references/frontend-ui-a11y.md` |
| Language-specific traps (TS / Python / Go / Rust) | `references/lang/typescript.md`, `references/lang/python.md`, `references/lang/go.md`, `references/lang/rust.md` |

### Step 4: Generate & Self-Falsify Findings

For each candidate issue, trace the concrete execution path from entry to failure. Then run a **falsification pass** (in an isolated verifier subagent if available; otherwise explicitly inline as defense counsel):
1. Does an upstream caller, type invariant, or schema constraint make the trigger impossible?
2. Is this pre-existing code untouched and unworsened by the diff? (If severe, move to non-blocking `Pre-existing / Out-of-Scope`.)
3. Is it an intentional `shortcut:` / lint-ignore decision whose documented ceiling is not exceeded by the assumed load?
4. Score confidence `0–100`:
   - **>= 80:** Include in findings.
   - **60–79 (unprovable statically):** Move to `Unverified / Needs Runtime Check` with the exact missing evidence.
   - **< 60:** Drop silently.

### Step 5: Verify Line Citations & Emit Report

Before presenting the final review, validate every `file:line` citation in your draft against the actual target revision:

```bash
python3 "<SKILL_DIR>/scripts/verify_report.py" --repo . --mode worktree --report-stdin <<'EOF'
<draft report>
EOF
# Or for a commit range:
python3 "<SKILL_DIR>/scripts/verify_report.py" --repo . --mode commits --head <HEAD> --report-stdin <<'EOF'
<draft report>
EOF
```

If `verify_report.py` exits non-zero, fix every invalid path or out-of-range line number and re-run until `"ok": true`.

## Output Format

Follow `assets/report-first-pass.md` (or `assets/report-re-review.md` in Re-Review mode). Write concisely in the user's language:

- **Header:** `Method` (isolated subagent / dual-model / `⚠️ DEGRADED: single-context (<reason>)`), `Scope` (`<mode>`, `snapshot_sha`), `Assumed Load`, `Risk Tier`.
- **What This Change Does:** 2–3 plain sentences summarizing actual behavior change.
- **Findings** (omit empty tiers; number continuously `1, 2, 3...` across tiers so the user can say "fix #1 and #3"):
  - **Must-Fix (Blocking):** Proven bug, security hole, data corruption/loss, breakage at assumed load, broken caller contract, or fix-introduced regression.
  - **Should-Fix:** Missing failure test on risky logic, silent failure/swallowed error, clear algorithmic regression, dead or duplicated code (cite existing helper path).
  - **Non-blocking Nits (max 3):** High-value simplifications only; omit if none.
  - Every `Must-Fix` and `Should-Fix` item MUST contain:
    - **Location:** `path/to/file:Lstart-Lend` (confidence `NN/100`)
    - **Trigger & Problem:** Concrete input, state, or interleaving that causes failure.
    - **Consequence:** Concrete impact if shipped as-is.
    - **Minimal Fix:** Smallest safe change (prefer deleting code or reusing an existing helper).
- **Unverified / Pre-existing:** Non-blocking items only; omit if empty.
- **Not Checked:** One line stating concrete coverage limits (e.g., tests not executed, external service behavior).
- **Verdict:** `Ship.` | `Ship after Should-Fix (optional).` | `Block: fix #1, #2 first.`
