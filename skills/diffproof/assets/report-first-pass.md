# DiffProof Review Report

- **Method:** `isolated-subagent` | `dual-model (<model-a> + <model-b>)` | `⚠️ DEGRADED: single-context (<reason>)`
- **Scope:** `<worktree | base..head>` · `snapshot_sha: <sha256-prefix>`
- **Assumed Load:** `<e.g., single-user CLI | multi-instance web service sharing PostgreSQL>`
- **Risk Tier:** `<CRITICAL | HIGH | MEDIUM | LOW>` (`<risk reasons>`)

## What This Change Does

<2–3 plain sentences describing the actual behavioral change.>

## Must-Fix (Blocking)

> Omit this entire section if there are zero blocking findings. Number continuously across all finding sections (`1, 2, 3...`).

### 1. <Short imperative title>
- **Location:** `path/to/file.ext:L12-L24` (confidence `92/100`)
- **Trigger & Problem:** <Concrete input, state, or interleaving that triggers the fault, referencing verified caller/callee code.>
- **Consequence:** <What breaks in production if shipped as-is.>
- **Minimal Fix:** <Smallest safe patch; prefer reusing an existing helper or deleting faulty code.>

## Should-Fix

> Omit if none. Continue numbering from Must-Fix.

### 2. <Short imperative title>
- **Location:** `path/to/file.ext:L40-L48` (confidence `85/100`)
- **Trigger & Problem:** <Concrete gap or silent failure path.>
- **Consequence:** <Operational or maintenance impact.>
- **Minimal Fix:** <Targeted fix or missing test case.>

## Non-blocking Nits (Max 3)

> Omit if none. Keep to high-value simplifications only; zero linter echo.

- `path/to/file.ext:L70` — <One-line simplification.>

## Unverified / Pre-existing (Non-blocking)

> Omit if none.

- **Unverified (`60–79/100`):** `path/to/file.ext:L95` — <Question and exact runtime check needed.>
- **Pre-existing (Out-of-Scope):** `path/to/other.ext:L18` — <Severe pre-existing hazard untouched by this diff.>

## Not Checked

<One line stating concrete limits: e.g., integration tests not run, third-party API contract assumed.>

## Verdict

`Ship.` | `Ship after Should-Fix (optional).` | `Block: fix #1 first.`
