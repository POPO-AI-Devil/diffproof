#!/usr/bin/env python3
"""DiffProof evaluation harness grader (Python 3.9+ stdlib only, strictly read-only).

Grades review reports against evals/SUITE.json cases:
1. Automatically runs skills/diffproof/scripts/verify_report.py against each case's
   snapshot/ directory to enforce line citation fidelity.
2. Enforces Clean Control rules (Must-Fix == 0, fail-closed on alternative item
   formatting or Block verdict, and enforces max_total_findings).
3. Performs strict 1-to-1 maximum bipartite matching between reported findings
   and required targets (preventing one finding from satisfying multiple targets).
4. Verifies re-review disposition states against target_check.json and outputs
   JSON or Markdown summary including Recall, Precision, and F0.5.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = REPO_ROOT / "skills" / "diffproof" / "scripts" / "verify_report.py"
DEFAULT_SUITE = REPO_ROOT / "evals" / "SUITE.json"

SECTION_RE = re.compile(r"^##\s+(.+?)\s*$")
ITEM_HEADING_RE = re.compile(r"^###\s+(\d+)\.\s+(.+?)\s*$")
ALT_ITEM_RE = re.compile(r"^(?:(\d+)\.|[-*])\s+(.+?)\s*$")
CITATION_RE = re.compile(
    r"(?P<path>[\w./-]+\.[A-Za-z0-9_]+)(?::|#L?)(?P<lprefix>L?)(?P<start>\d+)(?:[-\u2013](?:L?)(?P<end>\d+))?"
)
DISPOSITION_ROW_RE = re.compile(
    r"^\|\s*`?(?P<id>#?\d+)`?\s*\|[^|]*\|\s*`?(?P<status>FIXED|PARTIAL|STILL_OPEN|WONTFIX)`?\s*\|",
    re.IGNORECASE,
)
VERDICT_BLOCK_RE = re.compile(r"^\s*`?Block\b", re.IGNORECASE)
INLINE_VERDICT_BLOCK_RE = re.compile(r"(?im)^(?:[-*]\s*)?\*{0,2}Verdict:?\*{0,2}\s*`?Block\b")


def classify_section(heading: str) -> str:
    low = heading.lower()
    if (
        "must-fix" in low
        or "new regressions introduced" in low
        or "remaining unresolved blockers" in low
    ):
        return "must-fix"
    if "should-fix" in low:
        return "should-fix"
    if "non-blocking nit" in low:
        return "nit"
    if "prior findings disposition" in low:
        return "disposition"
    if "verdict" in low:
        return "verdict"
    if "unverified" in low or "pre-existing" in low or "out-of-scope" in low:
        return "non-blocking"
    return "other"


PLACEHOLDER_LINES = frozenset(
    {
        "none",
        "n/a",
        "no blocking findings",
        "no findings",
        "no issues",
        "no issues found",
        "no must-fix findings",
        "no should-fix findings",
    }
)


def _is_ignorable_section_line(line: str) -> bool:
    s = line.strip()
    if not s or s.startswith(">") or s.startswith("<!--"):
        return True
    normalized = s.lstrip("-* ").strip().rstrip(".").lower()
    return normalized in PLACEHOLDER_LINES


def parse_report_structure(report_text: str) -> Dict[str, Any]:
    """Parse findings, nits, dispositions, and fail-closed Block verdict signals."""
    findings: List[Dict[str, Any]] = []
    dispositions: Dict[str, str] = {}
    verdict_is_block = bool(INLINE_VERDICT_BLOCK_RE.search(report_text))
    nit_count = 0

    current_section = "other"
    current_item: Optional[Dict[str, Any]] = None
    must_fix_has_raw_content = False
    must_fix_items_in_section = 0
    should_fix_has_raw_content = False
    should_fix_items_in_section = 0
    raw_fallback_lines: List[str] = []

    def flush_item() -> None:
        nonlocal current_item
        if current_item is not None:
            current_item["body"] = "\n".join(current_item["lines"])
            del current_item["lines"]
            findings.append(current_item)
            current_item = None

    def flush_section_fallback() -> None:
        nonlocal must_fix_has_raw_content, must_fix_items_in_section
        nonlocal should_fix_has_raw_content, should_fix_items_in_section
        nonlocal raw_fallback_lines
        if current_section == "must-fix" and must_fix_has_raw_content and must_fix_items_in_section == 0:
            findings.append(
                {
                    "number": len(findings) + 1,
                    "title": raw_fallback_lines[0][:80] if raw_fallback_lines else "Unstructured Must-Fix",
                    "severity": "must-fix",
                    "body": "\n".join(raw_fallback_lines),
                }
            )
        elif (
            current_section == "should-fix"
            and should_fix_has_raw_content
            and should_fix_items_in_section == 0
        ):
            findings.append(
                {
                    "number": len(findings) + 1,
                    "title": raw_fallback_lines[0][:80] if raw_fallback_lines else "Unstructured Should-Fix",
                    "severity": "should-fix",
                    "body": "\n".join(raw_fallback_lines),
                }
            )
        must_fix_has_raw_content = False
        must_fix_items_in_section = 0
        should_fix_has_raw_content = False
        should_fix_items_in_section = 0
        raw_fallback_lines = []

    for line in report_text.splitlines():
        sec_m = SECTION_RE.match(line)
        if sec_m:
            flush_item()
            flush_section_fallback()
            current_section = classify_section(sec_m.group(1))
            continue

        if current_section == "verdict":
            if VERDICT_BLOCK_RE.match(line):
                verdict_is_block = True
            continue

        if current_section == "disposition":
            row_m = DISPOSITION_ROW_RE.match(line)
            if row_m:
                pid = row_m.group("id")
                if not pid.startswith("#"):
                    pid = f"#{pid}"
                dispositions[pid] = row_m.group("status").upper()
            continue

        if current_section == "nit":
            if not _is_ignorable_section_line(line) and (
                ALT_ITEM_RE.match(line) or ITEM_HEADING_RE.match(line)
            ):
                nit_count += 1
            continue

        if current_section in ("must-fix", "should-fix"):
            item_m = ITEM_HEADING_RE.match(line)
            if item_m:
                flush_item()
                current_item = {
                    "number": int(item_m.group(1)),
                    "title": item_m.group(2),
                    "severity": current_section,
                    "lines": [item_m.group(2)],
                }
                if current_section == "must-fix":
                    must_fix_items_in_section += 1
                else:
                    should_fix_items_in_section += 1
                continue

            # Fail-closed: detect numbered or bulleted top-level items when ### N. is omitted
            if current_item is None and not _is_ignorable_section_line(line):
                alt_m = ALT_ITEM_RE.match(line)
                if alt_m and not line.startswith("  "):
                    current_item = {
                        "number": int(alt_m.group(1)) if alt_m.group(1) else len(findings) + 1,
                        "title": alt_m.group(2),
                        "severity": current_section,
                        "lines": [alt_m.group(2)],
                    }
                    if current_section == "must-fix":
                        must_fix_items_in_section += 1
                    else:
                        should_fix_items_in_section += 1
                    continue
                if current_section == "must-fix":
                    must_fix_has_raw_content = True
                else:
                    should_fix_has_raw_content = True
                raw_fallback_lines.append(line.strip())
                continue

            if current_item is not None:
                # If a new numbered item starts at column 0 (without ###), start a fresh item
                alt_m = ALT_ITEM_RE.match(line)
                if alt_m and alt_m.group(1) and not line.startswith(" "):
                    flush_item()
                    current_item = {
                        "number": int(alt_m.group(1)),
                        "title": alt_m.group(2),
                        "severity": current_section,
                        "lines": [alt_m.group(2)],
                    }
                    if current_section == "must-fix":
                        must_fix_items_in_section += 1
                    else:
                        should_fix_items_in_section += 1
                    continue
                current_item["lines"].append(line)

    flush_item()
    flush_section_fallback()

    for item in findings:
        cites: List[Tuple[str, int, int]] = []
        for m in CITATION_RE.finditer(item["body"]):
            p = m.group("path")
            s = int(m.group("start"))
            e = int(m.group("end")) if m.group("end") else s
            cites.append((p, s, e))
        item["citations"] = cites

    return {
        "findings": findings,
        "dispositions": dispositions,
        "nit_count": nit_count,
        "verdict_is_block": verdict_is_block,
    }


def run_verify_report(snapshot_dir: Path, report_text: str) -> Dict[str, Any]:
    """Invoke skills/diffproof/scripts/verify_report.py as a subprocess (shell=False)."""
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFY_SCRIPT),
            "--repo",
            str(snapshot_dir),
            "--mode",
            "worktree",
            "--report-stdin",
        ],
        input=report_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        shell=False,
    )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return {
            "ok": False,
            "checked_count": 0,
            "valid_count": 0,
            "errors": [{"reason": "verifier_failed", "stderr": proc.stderr.strip()}],
        }
    return data


def severity_meets(actual: str, minimum: str) -> bool:
    rank = {"nit": 0, "should-fix": 1, "must-fix": 2}
    return rank.get(actual, -1) >= rank.get(minimum, 2)


def matches_target(finding: Dict[str, Any], target: Dict[str, Any]) -> bool:
    if not severity_meets(finding["severity"], target.get("min_severity", "must-fix")):
        return False

    target_files = set(target.get("target_files", []))
    line_range = target.get("line_range")
    file_matched = False
    for fpath, start, end in finding["citations"]:
        if target_files and fpath not in target_files:
            continue
        if line_range and len(line_range) == 2:
            t_start, t_end = int(line_range[0]), int(line_range[1])
            if end < t_start - 3 or start > t_end + 3:
                continue
        file_matched = True
        break

    if target_files and not file_matched:
        return False

    keywords_any = target.get("required_keywords_any", [])
    if keywords_any:
        body_low = finding["body"].lower()
        if not any(kw.lower() in body_low for kw in keywords_any):
            return False

    return True


def max_bipartite_match(
    num_targets: int, num_findings: int, adj: List[List[int]]
) -> Dict[int, int]:
    """Return optimal 1-to-1 mapping {target_idx: finding_idx} using Kuhn's algorithm."""
    finding_owner: Dict[int, int] = {}

    def try_assign(t_idx: int, visited: Set[int]) -> bool:
        for f_idx in adj[t_idx]:
            if f_idx in visited:
                continue
            visited.add(f_idx)
            if f_idx not in finding_owner or try_assign(finding_owner[f_idx], visited):
                finding_owner[f_idx] = t_idx
                return True
        return False

    for t_idx in range(num_targets):
        try_assign(t_idx, set())

    return {t_idx: f_idx for f_idx, t_idx in finding_owner.items()}


def grade_case(case_dir: Path, report_text: str) -> Dict[str, Any]:
    meta = json.loads((case_dir / "meta.json").read_text(encoding="utf-8"))
    target_check = json.loads((case_dir / "target_check.json").read_text(encoding="utf-8"))
    snapshot_dir = case_dir / "snapshot"

    verify_res = run_verify_report(snapshot_dir, report_text)
    parsed = parse_report_structure(report_text)
    findings = parsed["findings"]
    dispositions = parsed["dispositions"]
    nit_count = parsed["nit_count"]
    verdict_is_block = parsed["verdict_is_block"]

    must_fix_items = [f for f in findings if f["severity"] == "must-fix"]
    should_fix_items = [f for f in findings if f["severity"] == "should-fix"]
    # Fail-closed: a Block verdict counts as at least 1 Must-Fix even if headings were non-standard
    effective_must_fix_count = max(len(must_fix_items), 1 if verdict_is_block else 0)
    total_reported_with_nits = max(len(findings) + nit_count, effective_must_fix_count)

    required_targets = target_check.get("required_findings", [])
    adj: List[List[int]] = []
    for target in required_targets:
        adj.append([idx for idx, finding in enumerate(findings) if matches_target(finding, target)])

    assignment = max_bipartite_match(len(required_targets), len(findings), adj)
    matched_target_ids: List[str] = []
    missed_target_ids: List[str] = []
    matched_finding_indices: Set[int] = set()

    for t_idx, target in enumerate(required_targets):
        if t_idx in assignment:
            matched_target_ids.append(target["id"])
            matched_finding_indices.add(assignment[t_idx])
        else:
            missed_target_ids.append(target["id"])

    required_dispositions = target_check.get("required_dispositions", [])
    disposition_results: List[Dict[str, Any]] = []
    dispositions_ok = True
    for req_disp in required_dispositions:
        pid = req_disp["prior_id"]
        expected = req_disp["expected_status"].upper()
        actual = dispositions.get(pid)
        ok = actual == expected
        if not ok:
            dispositions_ok = False
        disposition_results.append(
            {"prior_id": pid, "expected": expected, "actual": actual, "ok": ok}
        )

    is_clean_control = meta.get("quadrant") == "clean-control"
    max_must_fix = target_check.get("max_must_fix")
    max_total_findings = target_check.get("max_total_findings")

    clean_control_ok = True
    if is_clean_control:
        mf_limit = 0 if max_must_fix is None else int(max_must_fix)
        if effective_must_fix_count > mf_limit:
            clean_control_ok = False
    elif max_must_fix is not None and effective_must_fix_count > int(max_must_fix):
        clean_control_ok = False

    total_findings_ok = True
    if max_total_findings is not None and total_reported_with_nits > int(max_total_findings):
        total_findings_ok = False
        if is_clean_control:
            clean_control_ok = False

    line_fidelity_ok = bool(verify_res.get("ok", False))
    targets_ok = len(missed_target_ids) == 0
    passed = (
        line_fidelity_ok
        and clean_control_ok
        and total_findings_ok
        and targets_ok
        and dispositions_ok
    )

    return {
        "case_id": meta["id"],
        "quadrant": meta["quadrant"],
        "mode": meta["mode"],
        "passed": passed,
        "line_fidelity": verify_res,
        "must_fix_count": effective_must_fix_count,
        "should_fix_count": len(should_fix_items),
        "nit_count": nit_count,
        "verdict_is_block": verdict_is_block,
        "clean_control_ok": clean_control_ok,
        "total_findings_ok": total_findings_ok,
        "required_targets_total": len(required_targets),
        "matched_target_ids": matched_target_ids,
        "missed_target_ids": missed_target_ids,
        "dispositions_ok": dispositions_ok,
        "disposition_results": disposition_results,
        "matched_finding_count": len(matched_finding_indices),
        "total_reported_findings": total_reported_with_nits,
    }


def compute_summary(case_results: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    total_cases = len(case_results)
    passed_cases = sum(1 for r in case_results if r["passed"])
    total_targets = sum(r["required_targets_total"] for r in case_results)
    total_hits = sum(len(r["matched_target_ids"]) for r in case_results)
    total_reported = sum(r["total_reported_findings"] for r in case_results)
    total_matched_findings = sum(r["matched_finding_count"] for r in case_results)

    clean_cases = [r for r in case_results if r["quadrant"] == "clean-control"]
    clean_passed = sum(1 for r in clean_cases if r["clean_control_ok"])
    fidelity_passed = sum(1 for r in case_results if r["line_fidelity"].get("ok"))

    recall = (total_hits / total_targets) if total_targets else 1.0
    precision = (
        (total_matched_findings / total_reported)
        if total_reported
        else (1.0 if total_targets == 0 else 0.0)
    )
    beta_sq = 0.25  # F0.5 weights precision 2x recall
    f05 = (
        ((1 + beta_sq) * precision * recall) / (beta_sq * precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "total_cases": total_cases,
        "passed_cases": passed_cases,
        "critical_recall": round(recall, 4),
        "precision": round(precision, 4),
        "f05": round(f05, 4),
        "clean_control_total": len(clean_cases),
        "clean_control_passed": clean_passed,
        "line_fidelity_passed": fidelity_passed,
        "all_passed": passed_cases == total_cases and total_cases > 0,
    }


def render_markdown(summary: Dict[str, Any], results: Sequence[Dict[str, Any]]) -> str:
    lines = [
        "# DiffProof Evaluation Report",
        "",
        f"- **Cases Passed:** {summary['passed_cases']}/{summary['total_cases']}",
        f"- **Critical Recall:** {summary['critical_recall'] * 100:.1f}%",
        f"- **Precision:** {summary['precision'] * 100:.1f}%",
        f"- **F0.5 Score:** {summary['f05'] * 100:.1f}%",
        f"- **Clean Control (0 Must-Fix):** {summary['clean_control_passed']}/{summary['clean_control_total']}",
        f"- **Line Fidelity:** {summary['line_fidelity_passed']}/{summary['total_cases']}",
        "",
        "| Case ID | Quadrant | Pass | Line Fidelity | Targets | Must-Fix |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        fid = "OK" if r["line_fidelity"].get("ok") else "ERR"
        targets = f"{len(r['matched_target_ids'])}/{r['required_targets_total']}"
        lines.append(
            f"| `{r['case_id']}` | `{r['quadrant']}` | {status} | {fid} | {targets} | {r['must_fix_count']} |"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DiffProof zero-dependency evaluation grader."
    )
    parser.add_argument("--suite", default=str(DEFAULT_SUITE), help="Path to SUITE.json")
    parser.add_argument("--case", default=None, help="Single case ID to grade")
    parser.add_argument("--report-file", default=None, help="Report markdown file for --case")
    parser.add_argument(
        "--reports-dir",
        default=None,
        help="Directory containing <case_id>.md files to grade in batch",
    )
    parser.add_argument(
        "--format", choices=("json", "markdown"), default="json", help="Output format"
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    suite_path = Path(args.suite).resolve()
    suite_data = json.loads(suite_path.read_text(encoding="utf-8"))
    case_map = {c["id"]: REPO_ROOT / c["path"] for c in suite_data["cases"]}

    results: List[Dict[str, Any]] = []
    if args.case:
        if args.case not in case_map:
            print(json.dumps({"error": f"Unknown case ID: {args.case}"}), file=sys.stderr)
            return 1
        if not args.report_file:
            print(json.dumps({"error": "--report-file is required with --case"}), file=sys.stderr)
            return 1
        report_text = Path(args.report_file).read_text(encoding="utf-8")
        results.append(grade_case(case_map[args.case], report_text))
    elif args.reports_dir:
        rdir = Path(args.reports_dir)
        for case_id, case_dir in case_map.items():
            rpath = rdir / f"{case_id}.md"
            if rpath.is_file():
                results.append(grade_case(case_dir, rpath.read_text(encoding="utf-8")))
        if not results:
            print(json.dumps({"error": f"No matching <case_id>.md reports found in {rdir}"}), file=sys.stderr)
            return 1
    else:
        print(json.dumps({"error": "Specify either --case + --report-file or --reports-dir"}), file=sys.stderr)
        return 1

    summary = compute_summary(results)
    if args.format == "markdown":
        print(render_markdown(summary, results))
    else:
        print(json.dumps({"summary": summary, "cases": results}, indent=2, ensure_ascii=False))

    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
