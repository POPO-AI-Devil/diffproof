#!/usr/bin/env python3
"""DiffProof post-review line citation verifier (Python 3.9+ stdlib only, read-only).

Parses `path/to/file:L12`, `path/to/file:L12-L20`, `path/to/file:12`, and
`path/to/file:12-20` citations from a review report, enforces strict repository
root containment (preventing path traversal and symlink escapes), and validates
that each file exists and every line number falls within [1, total_lines].
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# Strip fenced code blocks and URLs before parsing citations.
FENCED_BLOCK_RE = re.compile(r"(?m)^[ \t]*```[^\n]*\n[\s\S]*?^[ \t]*```[ \t]*$")
URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s)\]>\"'`]+")

# Matches paths with `/` or file extension or known extensionless filenames + :L?start(-L?end)?
EXTENSIONLESS_FILES = frozenset(
    {
        "Makefile",
        "Dockerfile",
        "LICENSE",
        "Rakefile",
        "Gemfile",
        "Procfile",
        "Justfile",
        "Vagrantfile",
        "Jenkinsfile",
        "Brewfile",
        "CMakeLists",
    }
)

# Avoid matching common host TLDs when no slash is present (e.g. example.com:8080)
NON_FILE_TLDS = frozenset({"com", "org", "net", "io", "dev", "gov", "edu", "local"})

CITATION_RE = re.compile(
    r"(?<![\w./\\-])"
    r"(?P<path>(?:[A-Za-z]:)?[\w.@/-]+)"
    r":(?P<lprefix>L?)(?P<start>\d+)"
    r"(?:-(?:L?)(?P<end>\d+))?"
    r"(?![\w/-])"
)


def validate_git_ref(ref: str, label: str) -> str:
    if not ref or ref.startswith("-"):
        raise ValueError(f"Invalid {label} ref: must not be empty or start with '-'")
    if any(ch in ref for ch in ("\x00", "\n", "\r", "\t", " ")) or ".." in ref:
        raise ValueError(f"Invalid {label} ref: forbidden characters or range syntax")
    return ref


def run_git(
    repo: str, args: Sequence[str], *, text: bool = False
) -> subprocess.CompletedProcess[Any]:
    cmd = ["git", "-c", "core.quotepath=false", *args]
    return subprocess.run(
        cmd,
        cwd=repo,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=False,
        shell=False,
    )


def looks_like_file_citation(path_token: str, has_l_prefix: bool) -> bool:
    """Filter out timestamps/ports while keeping real paths and traversal attempts."""
    if not path_token or path_token.isdigit():
        return False
    if "/" in path_token:
        # Real relative/absolute/traversal path like src/a.py, ../etc/passwd, /etc/passwd
        return True
    if path_token in EXTENSIONLESS_FILES:
        return True
    if "." in path_token and not path_token.endswith("."):
        ext = path_token.rsplit(".", 1)[1].lower()
        if not ext.isalnum():
            return False
        if not has_l_prefix and ext in NON_FILE_TLDS:
            return False
        return True
    return False


def parse_citations(report_text: str) -> List[Dict[str, Any]]:
    """Extract all file:line citations from markdown/plain text report."""
    cleaned = FENCED_BLOCK_RE.sub("\n", report_text)
    cleaned = URL_RE.sub(" ", cleaned)

    citations: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, int, int]] = set()
    for match in CITATION_RE.finditer(cleaned):
        raw_path = match.group("path")
        has_l = bool(match.group("lprefix"))
        if not looks_like_file_citation(raw_path, has_l):
            continue
        start = int(match.group("start"))
        end_s = match.group("end")
        end = int(end_s) if end_s is not None else start
        key = (raw_path, start, end)
        if key in seen:
            continue
        seen.add(key)
        citations.append(
            {
                "raw": match.group(0),
                "path": raw_path,
                "start": start,
                "end": end,
            }
        )
    return citations


def check_path_safety(raw_path: str) -> Optional[str]:
    """Return error reason if path attempts traversal, absolute escape, or option injection."""
    if "\x00" in raw_path or "\\" in raw_path:
        return "invalid_path_characters"
    if raw_path.startswith("-"):
        return "option_injection_path"
    if raw_path.startswith("/") or (len(raw_path) >= 2 and raw_path[1] == ":"):
        return "path_outside_repo"
    parts = raw_path.split("/")
    if any(part == ".." for part in parts):
        return "path_outside_repo"
    return None


def get_worktree_line_count(
    repo_root: str, raw_path: str, cache: Dict[str, Tuple[Optional[int], Optional[str]]]
) -> Tuple[Optional[int], Optional[str]]:
    if raw_path in cache:
        return cache[raw_path]

    safety_err = check_path_safety(raw_path)
    if safety_err:
        cache[raw_path] = (None, safety_err)
        return cache[raw_path]

    joined = os.path.join(repo_root, raw_path)
    resolved = os.path.realpath(joined)
    try:
        common = os.path.commonpath([repo_root, resolved])
    except ValueError:
        cache[raw_path] = (None, "path_outside_repo")
        return cache[raw_path]

    if common != repo_root or resolved == repo_root:
        cache[raw_path] = (None, "path_outside_repo")
        return cache[raw_path]

    if not os.path.isfile(resolved):
        cache[raw_path] = (None, "file_not_found")
        return cache[raw_path]

    try:
        data = Path(resolved).read_bytes()
    except OSError:
        cache[raw_path] = (None, "file_unreadable")
        return cache[raw_path]

    total_lines = len(data.splitlines())
    cache[raw_path] = (total_lines, None)
    return cache[raw_path]


def get_commit_line_count(
    repo_root: str,
    head_ref: str,
    raw_path: str,
    cache: Dict[str, Tuple[Optional[int], Optional[str]]],
) -> Tuple[Optional[int], Optional[str]]:
    if raw_path in cache:
        return cache[raw_path]

    safety_err = check_path_safety(raw_path)
    if safety_err:
        cache[raw_path] = (None, safety_err)
        return cache[raw_path]

    norm_path = "/".join(p for p in raw_path.split("/") if p and p != ".")
    obj_spec = f"{head_ref}:{norm_path}"
    kind = run_git(repo_root, ["cat-file", "-t", obj_spec], text=True)
    if kind.returncode != 0 or kind.stdout.strip() != "blob":
        cache[raw_path] = (None, "file_not_found")
        return cache[raw_path]

    show = run_git(repo_root, ["show", obj_spec], text=False)
    if show.returncode != 0:
        cache[raw_path] = (None, "file_unreadable")
        return cache[raw_path]

    total_lines = len(show.stdout.splitlines())
    cache[raw_path] = (total_lines, None)
    return cache[raw_path]


def verify_report(
    repo: str,
    report_text: str,
    *,
    mode: str = "worktree",
    head: str = "HEAD",
) -> Dict[str, Any]:
    """Verify every citation in report_text against repo worktree or git head."""
    repo_root = os.path.realpath(repo)
    if not os.path.isdir(repo_root):
        raise ValueError(f"Repository directory not found: {repo}")

    resolved_head: Optional[str] = None
    if mode == "commits":
        validate_git_ref(head, "head")
        rev = run_git(repo_root, ["rev-parse", "--verify", head], text=True)
        if rev.returncode != 0:
            raise ValueError(f"Git head ref not found: {head}")
        resolved_head = rev.stdout.strip()

    citations = parse_citations(report_text)
    cache: Dict[str, Tuple[Optional[int], Optional[str]]] = {}
    errors: List[Dict[str, Any]] = []
    valid_count = 0

    for cite in citations:
        raw_path = cite["path"]
        start = cite["start"]
        end = cite["end"]

        if mode == "worktree":
            total_lines, err = get_worktree_line_count(repo_root, raw_path, cache)
        else:
            assert resolved_head is not None
            total_lines, err = get_commit_line_count(repo_root, resolved_head, raw_path, cache)

        if err is not None:
            errors.append(
                {
                    "citation": cite["raw"],
                    "path": raw_path,
                    "start": start,
                    "end": end,
                    "reason": err,
                }
            )
            continue

        assert total_lines is not None
        if start < 1 or end < start or end > total_lines:
            errors.append(
                {
                    "citation": cite["raw"],
                    "path": raw_path,
                    "start": start,
                    "end": end,
                    "total_lines": total_lines,
                    "reason": "line_out_of_range",
                }
            )
            continue

        valid_count += 1

    return {
        "ok": len(errors) == 0,
        "mode": mode,
        "checked_count": len(citations),
        "valid_count": valid_count,
        "errors": errors,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DiffProof citation line verifier (read-only, stdlib only)."
    )
    parser.add_argument("--repo", default=".", help="Target repository directory (default: .)")
    parser.add_argument(
        "--mode",
        choices=("worktree", "commits"),
        default="worktree",
        help="Verification mode (default: worktree)",
    )
    parser.add_argument(
        "--head", default="HEAD", help="Git ref to verify against in commits mode (default: HEAD)"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--report-file", help="Path to markdown/text report file")
    group.add_argument("--report-stdin", action="store_true", help="Read report from stdin")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.report_stdin:
        report_text = sys.stdin.read()
    else:
        try:
            report_text = Path(args.report_file).read_text(encoding="utf-8")
        except OSError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
            return 1

    try:
        result = verify_report(
            args.repo,
            report_text,
            mode=args.mode,
            head=args.head,
        )
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
