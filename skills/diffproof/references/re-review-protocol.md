# Incremental Re-Review Protocol

Use this protocol whenever reviewing follow-up fixes after a prior review round.
Goal: **verify every prior finding against current code, catch regressions introduced by the fix itself, and prevent infinite review loops.**

## 1. Anchor the Fix Delta First

Run `diff_triage.py` and `sink_prescan.py` on the fix delta (`prev_head..new_head` or current `worktree`).
Record the new `snapshot_sha`. Never reuse conclusions from an older snapshot.

## 2. Four-State Disposition for Every Prior Finding

Inspect the current source at and around each prior citation and assign **exactly one** state:

| State | Meaning | Blocking? | Required Proof |
|---|---|---|---|
| `FIXED` | Root cause eliminated across all affected paths/callers; test added if required. | No | Current `file:Lstart-Lend` showing the corrected logic. |
| `PARTIAL` | Only one branch/caller fixed, guard is bypassable, or edge case left broken. | **Yes** | Cite the fixed line AND the unaddressed path/caller. |
| `STILL_OPEN` | Prior fault remains intact (e.g., only renamed or moved). | **Yes** | Cite current `file:Lstart-Lend` where the fault persists. |
| `WONTFIX` | Author gave explicit, valid trade-off or `shortcut:` within assumed load. | No | Record stated rationale and ceiling. |

**Rule:** `PARTIAL` equals **not fixed**. Half-patches create false confidence and ship the same outage under a slightly different input.

## 3. Hunt Fix-Introduced Regressions (Highest Priority)

Fixes under time pressure are the #1 source of subtle new outages. Actively check the fix delta for:

1. **Broken caller / sibling contract:** Did the fix change a return type, nullability, error type, or status code without updating all `callers_1hop`?
2. **Guard / boundary side effects:** Did adding validation reject legitimate inputs (empty list, zero amount, unicode, admin override, pagination boundary)?
3. **New concurrency / lock hazard:** Did adding a lock, retry, cache, or `await` introduce lock-order inversion, deadlock, or double execution?
4. **Weakened or deleted tests:** Did the author delete assertions, widen mocks, catch-and-ignore errors, or change expected values just to make CI green?
5. **Silent degradation masked as a fix:** Did the fix wrap a real bug in `try/except: return None` instead of fixing the cause?

## 4. Strict Out-of-Scope Isolation (Anti-Loop Guard)

- Do **not** re-audit untouched legacy code to invent fresh blockers in Round 2+.
- If you notice a real pre-existing bug completely outside the fix delta and unrelated to prior findings, put it under **Out-of-Scope Observations (Non-blocking)** only.
- Exception: if the fix delta directly exposes or amplifies a pre-existing bug (e.g., removes a rate limit or widens input reachability), it **is** in-scope as a fix-introduced regression.

## 5. Verification & Output

- Follow `assets/report-re-review.md`.
- Run `verify_report.py` on the final report before replying.
- Verdict is `Ship.` once zero `PARTIAL`/`STILL_OPEN` blockers and zero fix-introduced regressions remain.
