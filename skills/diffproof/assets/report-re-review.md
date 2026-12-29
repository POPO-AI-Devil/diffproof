# DiffProof Incremental Re-Review Report

- **Method:** `isolated-subagent` | `dual-model (<model-a> + <model-b>)` | `⚠️ DEGRADED: single-context (<reason>)`
- **Scope:** `re-review` · `<prev_head..new_head | worktree>` · `snapshot_sha: <sha256-prefix>`
- **Assumed Load:** `<same assumed load unless architecture changed>`
- **Risk Tier:** `<CRITICAL | HIGH | MEDIUM | LOW>` (`<risk reasons>`)

## Prior Findings Disposition

| Prior ID | Summary | Status | Evidence |
|---|---|---|---|
| `#1` | `<short summary>` | `FIXED` \| `PARTIAL` \| `STILL_OPEN` \| `WONTFIX` | `path/to/file.ext:L12-L20` — `<one-line proof>` |

> Status rule: `PARTIAL` (half-fixed or missing caller/edge case) remains **blocking** just like `STILL_OPEN`.

## New Regressions Introduced by Fix (Blocking)

> Highest priority in re-review. Omit if none. Number continuously (`1, 2, 3...`).

### 1. <Short imperative title>
- **Location:** `path/to/file.ext:L30-L38` (confidence `90/100`)
- **Trigger & Problem:** <How the fix patch broke a boundary, caller, lock ordering, auth guard, or weakened a test assertion.>
- **Consequence:** <Production or correctness regression.>
- **Minimal Fix:** <Smallest correction preserving the original fix.>

## Remaining Unresolved Blockers

> List any prior `PARTIAL` or `STILL_OPEN` blockers with what is still missing. Omit if all resolved.

### 2. <Prior #N still open / partial>
- **Location:** `path/to/file.ext:L15-L22` (confidence `92/100`)
- **Trigger & Problem:** <Exact remaining gap.>
- **Consequence:** <Remaining impact.>
- **Minimal Fix:** <Minimal step to close the finding.>

## Out-of-Scope Observations (Non-blocking)

> Never block a re-review on untouched legacy code. Omit if none.

- `path/to/legacy.ext:L50` — <Brief note for follow-up.>

## Not Checked

<One line stating concrete limits.>

## Verdict

`Ship.` | `Block: fix #1, #2 first.`
