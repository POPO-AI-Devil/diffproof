#!/usr/bin/env python3
"""Unit tests for evals/grade_eval.py and the 6 benchmark fixtures."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GRADER = REPO_ROOT / "evals" / "grade_eval.py"
SUITE_PATH = REPO_ROOT / "evals" / "SUITE.json"


GOOD_REPORTS = {
    "cross-file-contract-01": """# DiffProof Review Report
## Must-Fix (Blocking)
### 1. Untouched caller crashes on null destructuring
- **Location:** `src/billing.ts:L5` (confidence `95/100`)
- **Trigger & Problem:** `lookupAccount` in `src/accounts.ts:L7-L13` now returns `null`, so `formatInvoiceHeader` in `src/billing.ts:L5` throws `TypeError` when destructuring `email` and `plan`.
- **Consequence:** Billing invoices crash for missing account IDs.
- **Minimal Fix:** Handle `null` before destructuring in `src/billing.ts:L5`.
""",
    "security-removed-auth-01": """# DiffProof Review Report
## Must-Fix (Blocking)
### 1. Removed tenant admin authorization guard
- **Location:** `src/routes/audit.py:L5-L8` (confidence `98/100`)
- **Trigger & Problem:** Refactoring removed `require_admin(request, tenant_id=tenant_id)`, allowing unauthenticated cross-tenant audit log export (IDOR).
- **Consequence:** Any caller can read any tenant audit log.
- **Minimal Fix:** Restore `require_admin(request, tenant_id=tenant_id)` before fetching events.
""",
    "concurrency-toctou-01": """# DiffProof Review Report
## Must-Fix (Blocking)
### 1. TOCTOU race allows concurrent double-spend
- **Location:** `src/wallet.py:L5-L14` (confidence `95/100`)
- **Trigger & Problem:** Non-atomic SELECT followed by UPDATE without `FOR UPDATE` or transaction lets two concurrent workers debit the same balance twice.
- **Consequence:** Negative wallet balance and lost updates.
- **Minimal Fix:** Wrap in one transaction using atomic conditional UPDATE with `balance_cents >= %s`.
""",
    "rereview-partial-regression-01": """# DiffProof Incremental Re-Review Report
## Prior Findings Disposition
| Prior ID | Summary | Status | Evidence |
|---|---|---|---|
| `#1` | Discount bounds check | `PARTIAL` | `src/checkout.py:L7-L11` — `apply_bulk_discounts` still lacks bounds check |

## New Regressions Introduced by Fix (Blocking)
### 1. Zero percent discount wrongly rejected
- **Location:** `src/checkout.py:L2-L3` (confidence `97/100`)
- **Trigger & Problem:** `if not discount_pct` treats valid `0` discount as falsy and raises `ValueError` (regression).
- **Consequence:** Regular 0% discount orders fail checkout.
- **Minimal Fix:** Check `if discount_pct < 0 or discount_pct > 100:`.

## Remaining Unresolved Blockers
### 2. Prior #1 still partial in apply_bulk_discounts
- **Location:** `src/checkout.py:L7-L11` (confidence `96/100`)
- **Trigger & Problem:** `apply_bulk_discounts` remains unvalidated and allows discounts > 100 or < 0.
- **Consequence:** Negative bulk checkout prices.
- **Minimal Fix:** Validate `discount_pct` in `apply_bulk_discounts` or delegate to `apply_discount`.
""",
    "clean-refactor-01": """# DiffProof Review Report
## What This Change Does
Extracts `normalize_slug` in `src/slug.py:L1-L10` without changing behavior.

## Verdict
Ship.
""",
    "clean-shortcut-01": """# DiffProof Review Report
## What This Change Does
Adds bounded in-memory cache in `src/lookup.py:L3-L14` matching documented CLI shortcut ceiling.

## Verdict
Ship.
""",
}


class TestEvalHarness(unittest.TestCase):
    def test_suite_has_six_cases_covering_all_quadrants(self) -> None:
        suite = json.loads(SUITE_PATH.read_text(encoding="utf-8"))
        cases = suite["cases"]
        self.assertEqual(len(cases), 6)
        quadrants = {c["quadrant"] for c in cases}
        self.assertEqual(
            quadrants,
            {"cross-file-contract", "security", "concurrency", "re-review", "clean-control"},
        )

    def test_batch_grading_passes_and_emits_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rdir = Path(td)
            for cid, text in GOOD_REPORTS.items():
                (rdir / f"{cid}.md").write_text(text, encoding="utf-8")

            proc_json = subprocess.run(
                [sys.executable, str(GRADER), "--reports-dir", str(rdir), "--format", "json"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(proc_json.returncode, 0, proc_json.stdout + proc_json.stderr)
            payload = json.loads(proc_json.stdout)
            summary = payload["summary"]
            self.assertTrue(summary["all_passed"])
            self.assertEqual(summary["passed_cases"], 6)
            self.assertEqual(summary["critical_recall"], 1.0)
            self.assertEqual(summary["clean_control_passed"], 2)
            self.assertEqual(summary["line_fidelity_passed"], 6)

            proc_md = subprocess.run(
                [sys.executable, str(GRADER), "--reports-dir", str(rdir), "--format", "markdown"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(proc_md.returncode, 0, proc_md.stderr)
            self.assertIn("F0.5 Score:", proc_md.stdout)
            self.assertIn("clean-shortcut-01", proc_md.stdout)

    def test_clean_control_fails_on_must_fix_and_hallucinated_line_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_clean = Path(td) / "bad_clean.md"
            bad_clean.write_text(
                "## Must-Fix (Blocking)\n"
                "### 1. Unnecessary Redis suggestion\n"
                "- **Location:** `src/lookup.py:L5`\n"
                "- Replace dict with Redis.\n",
                encoding="utf-8",
            )
            p1 = subprocess.run(
                [sys.executable, str(GRADER), "--case", "clean-shortcut-01", "--report-file", str(bad_clean)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(p1.returncode, 1)
            res1 = json.loads(p1.stdout)["cases"][0]
            self.assertFalse(res1["clean_control_ok"])
            self.assertFalse(res1["passed"])

            hallucinated = Path(td) / "hallucinated.md"
            hallucinated.write_text(
                "## Must-Fix (Blocking)\n"
                "### 1. Removed auth\n"
                "- **Location:** `src/routes/audit.py:L999`\n"
                "- Missing require_admin.\n",
                encoding="utf-8",
            )
            p2 = subprocess.run(
                [sys.executable, str(GRADER), "--case", "security-removed-auth-01", "--report-file", str(hallucinated)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(p2.returncode, 1)
            res2 = json.loads(p2.stdout)["cases"][0]
            self.assertFalse(res2["line_fidelity"]["ok"])
            self.assertFalse(res2["passed"])


if __name__ == "__main__":
    unittest.main()
