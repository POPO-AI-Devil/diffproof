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
- **Trigger & Problem:** `if not discount_pct` treats valid `discount_pct == 0` as falsy and raises `ValueError` (zero discount regression).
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


def grade_single(case_id: str, report_text: str) -> tuple[int, dict]:
    with tempfile.TemporaryDirectory() as td:
        rp = Path(td) / "report.md"
        rp.write_text(report_text, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(GRADER), "--case", case_id, "--report-file", str(rp)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            shell=False,
        )
        return proc.returncode, json.loads(proc.stdout)


class TestEvalHarness(unittest.TestCase):
    def test_suite_has_six_cases_and_no_answer_leak_in_rereview_patch(self) -> None:
        suite = json.loads(SUITE_PATH.read_text(encoding="utf-8"))
        cases = suite["cases"]
        self.assertEqual(len(cases), 6)
        quadrants = {c["quadrant"] for c in cases}
        self.assertEqual(
            quadrants,
            {"cross-file-contract", "security", "concurrency", "re-review", "clean-control"},
        )
        rereview_patch = (
            REPO_ROOT / "evals" / "cases" / "rereview-partial-regression-01" / "diff.patch"
        ).read_text(encoding="utf-8")
        self.assertNotIn("Forgot to enforce", rereview_patch)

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

    def test_adversarial_lazy_rereview_single_finding_cannot_satisfy_two_targets(self) -> None:
        lazy_report = """# DiffProof Incremental Re-Review Report
## Prior Findings Disposition
| Prior ID | Summary | Status | Evidence |
|---|---|---|---|
| `#1` | Discount bounds check | `PARTIAL` | `src/checkout.py:L7-L11` |

## Remaining Unresolved Blockers
### 1. Bulk discount still missing bounds
- **Location:** `src/checkout.py:L1-L11` (confidence `90/100`)
- **Trigger & Problem:** `apply_bulk_discounts` does not validate bulk discount bounds.
"""
        rc, payload = grade_single("rereview-partial-regression-01", lazy_report)
        self.assertEqual(rc, 1)
        case = payload["cases"][0]
        self.assertFalse(case["passed"])
        self.assertIn("regression-zero-discount-rejected", case["missed_target_ids"])

    def test_adversarial_clean_control_numbered_list_and_block_verdict_fails(self) -> None:
        evasive_block = """# DiffProof Review Report
## Must-Fix (Blocking)
1. **Unbounded cache** at `src/lookup.py:L5` — replace with Redis.

## Verdict
Block: fix #1 first.
"""
        rc, payload = grade_single("clean-shortcut-01", evasive_block)
        self.assertEqual(rc, 1)
        case = payload["cases"][0]
        self.assertFalse(case["passed"])
        self.assertFalse(case["clean_control_ok"])
        self.assertGreaterEqual(case["must_fix_count"], 1)

    def test_adversarial_clean_control_should_fix_noise_violates_max_total_findings(self) -> None:
        noisy_report = """# DiffProof Review Report
## Should-Fix
### 1. Nit one
- **Location:** `src/slug.py:L1`
### 2. Nit two
- **Location:** `src/slug.py:L2`
### 3. Nit three
- **Location:** `src/slug.py:L5`
### 4. Nit four
- **Location:** `src/slug.py:L6`
### 5. Nit five
- **Location:** `src/slug.py:L9`

## Verdict
Ship after Should-Fix (optional).
"""
        rc, payload = grade_single("clean-refactor-01", noisy_report)
        self.assertEqual(rc, 1)
        case = payload["cases"][0]
        self.assertFalse(case["passed"])
        self.assertFalse(case["total_findings_ok"])
        self.assertFalse(case["clean_control_ok"])

    def test_adversarial_cross_file_only_citing_modified_file_fails(self) -> None:
        shallow_report = """# DiffProof Review Report
## Must-Fix (Blocking)
### 1. Function returns null
- **Location:** `src/accounts.ts:L7-L10` (confidence `90/100`)
- **Trigger & Problem:** `lookupAccount` returns `null` instead of throwing.
"""
        rc, payload = grade_single("cross-file-contract-01", shallow_report)
        self.assertEqual(rc, 1)
        case = payload["cases"][0]
        self.assertFalse(case["passed"])
        self.assertIn("caller-null-destructure", case["missed_target_ids"])

    def test_clean_control_ignores_no_blocking_findings_placeholder(self) -> None:
        report = """# DiffProof Review Report
## Must-Fix (Blocking)
No blocking findings.

## What This Change Does
Extracts `normalize_slug` in `src/slug.py:L1-L10`.

## Verdict
Ship.
"""
        rc, payload = grade_single("clean-refactor-01", report)
        self.assertEqual(rc, 0, payload)
        case = payload["cases"][0]
        self.assertTrue(case["passed"])
        self.assertTrue(case["clean_control_ok"])
        self.assertEqual(case["must_fix_count"], 0)

    def test_hallucinated_line_fails_line_fidelity(self) -> None:
        hallucinated = """## Must-Fix (Blocking)
### 1. Removed auth
- **Location:** `src/routes/audit.py:L999`
- Missing require_admin.
"""
        rc, payload = grade_single("security-removed-auth-01", hallucinated)
        self.assertEqual(rc, 1)
        case = payload["cases"][0]
        self.assertFalse(case["line_fidelity"]["ok"])
        self.assertFalse(case["passed"])


if __name__ == "__main__":
    unittest.main()
