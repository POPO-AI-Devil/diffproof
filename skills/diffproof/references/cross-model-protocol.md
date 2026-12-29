# Cross-Model & De-Biased Review Protocol

Use when the user asks for a cross-model second opinion (e.g., dual-model blind review) or when orchestrating isolated reviewers across model families.

## 1. Freeze One Shared Snapshot First

Before invoking any reviewer, run `diff_triage.py` and `sink_prescan.py` once and freeze:
- Exact target range (`base..head` or `worktree`) and `snapshot_sha`
- The exact diff and triage JSON summary

Both reviewers **must** evaluate the identical `snapshot_sha`. If the worktree changes mid-review, abort and re-triage so neither model reviews a stale tree.

## 2. True Blind Isolation

- **Strip implementation history:** Never pass the authoring chat transcript, author explanations, or "I already fixed X" rationalizations to blind reviewers. Pass only: requirements/PR summary, repo path, target ref range, and triage output.
- **No cross-contamination:** Reviewer A and Reviewer B must produce independent drafts before seeing each other's findings.
- **Strict read-only:** Every reviewer operates read-only against the target repo.

## 3. Adjudication Rules (Consensus != Proof)

When merging findings from Reviewer A and Reviewer B:

| Agreement Pattern | Handling Rule |
|---|---|
| **Both models flag same root cause** | Higher prior probability, **still must pass proof gate**. Verify `file:line`, trigger path, and falsification checks in source. Two models can hallucinate the same cliché. |
| **Only one model flags it** | **Do not discard by majority vote.** Label source model, inspect the cited source lines and callers directly, and keep if proven (>=80/100). Deep edge-case catches are often single-model. |
| **Contradictory severity or verdict** | Resolve strictly from repository evidence (callers, types, tests, assumed load), not rhetoric. |

## 4. Failure & Single-Model Degradation Rules

**Never silently degrade.**
- If a secondary model/CLI/subagent fails, times out, or is unavailable, **do not** report the review as dual-model or clean.
- Put in report header:
  - `Method: ⚠️ DEGRADED: single-context (<exact reason, e.g., secondary CLI timed out / no subagent tool>)`
  - Record the missing reviewer in `Not Checked`.

## 5. Inline Single-Model De-Biasing Procedure

When degraded to a single context, enforce two explicit passes before writing the report:
1. **Recall Pass:** Read full context (`callers_1hop`, tests, enclosing functions) and list every candidate defect with raw line citations.
2. **Adversarial Falsification Pass:** Play defense counsel against each candidate—check upstream validation, type invariants, `shortcut:` comments, and assumed load. Drop anything `<60`, move `60–79` to `Unverified`, keep `>=80`.
3. **Deterministic Gate:** Run `verify_report.py` on the final draft and fix all citation errors before output.
