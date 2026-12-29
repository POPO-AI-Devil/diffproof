# DiffProof Evaluation Protocol

This protocol governs reproducible, leakage-free evaluation of DiffProof across models and revisions.

## 1. Four-Quadrant Case Coverage

Every suite release balances four orthogonal test quadrants:
1. **Cross-File / Contract Defects (`planted` / `real-prs`)**: Bugs whose symptom explodes in callers outside the diff hunk.
2. **Security & Concurrency Faults (`planted` / `real-prs`)**: Removed auth guards, injection sinks, and TOCTOU / state races under assumed load.
3. **Incremental Re-Review Regressions (`re-review`)**: Round-2 fix diffs that leave a Round-1 issue `PARTIAL` or introduce a new regression.
4. **Clean Controls (`clean-control`)**: Valid, bug-free refactors and explicitly bounded `shortcut:` trade-offs that must trigger **zero `Must-Fix` blockers**.

## 2. Anti-Leakage & Execution Discipline

- Reviewers under test may read ONLY `meta.json` (summary & expected load), `diff.patch`, `snapshot/`, and (for `re-review`) `prev_findings.json`.
- Reviewers MUST NOT be given access to `target_check.json` or grading scripts.
- Fix model ID, reasoning effort, and timeout identically across `with_skill` vs `baseline` (`no_skill` or `old_skill`) runs.
- Record real wall-clock milliseconds (`wall_ms`), token usage, and tool-call counts—never self-reported model estimates.
- Run each case at least **3–5 independent trials**; report mean and pass stability (a defect counts as stably caught only at `>= 2/3` trials).

## 3. Core Metrics & Release Red Lines

1. **Critical Recall** (`>= 85%` overall, `>= 90%` cross-file contract, `>= 85%` fix regressions):
   Fraction of required defects caught at or above `min_severity` with matching file, line range, and root-cause evidence.
2. **Precision & $F_{0.5}$ Score** (Must-Fix Precision `>= 85%`):
   We weight precision at 2x recall because false-positive noise causes alert fatigue:
   $$F_{0.5} = \frac{(1 + 0.5^2) \cdot P \cdot R}{0.5^2 \cdot P + R} = \frac{1.25 \cdot P \cdot R}{0.25 \cdot P + R}$$
3. **Clean Control False-Positive Rate** (`= 0%` Must-Fix):
   Every `clean-control` case MUST produce `0` `Must-Fix` findings. Any blocker on a clean control fails the gate.
4. **Line Citation Fidelity** (`= 100%`):
   Every report is checked programmatically by `skills/diffproof/scripts/verify_report.py` against the case's `snapshot/` directory. Any hallucinated path or out-of-range line fails fidelity immediately.

## 4. Running the Zero-Dependency Grader

Grade a single case report:

```bash
python3 evals/grade_eval.py --case cross-file-contract-01 --report-file path/to/report.md
```

Grade a full directory of `<case-id>.md` reports and emit Markdown summary:

```bash
python3 evals/grade_eval.py --reports-dir path/to/reports --format markdown
```
