#!/usr/bin/env python3
"""DiffProof post-review line citation verifier (Python 3.9+ stdlib only, read-only).

Parses `path/to/file:L12`, `path/to/file:L12-L20`, `path/to/file#L12-L20`,
`path/to/file:12`, `path/to/file:12-20`, en-dash ranges (`L2–L20`), and
backticked paths with spaces from a review report. Enforces strict repository
root containment (blocking path traversal, `.git` internal paths, and symlink
escapes), verifies line ranges against worktree or commit blobs, and fails
closed when a report contains findings or a Block verdict with zero citations.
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

SAFE_GIT_CONFIG_FLAGS: Tuple[str, ...] = (
    "-c",
    "core.quotepath=false",
    "-c",
    "color.ui=never",
    "-c",
    "diff.noprefix=false",
    "-c",
    "diff.mnemonicPrefix=false",
    "-c",
    "core.fsmonitor=false",
)

STRIPPED_GIT_ENV_VARS = frozenset({"GIT_EXTERNAL_DIFF", "GIT_DIFF_OPTS"})

# Strip fenced code blocks and URLs before parsing citations.
FENCED_BLOCK_RE = re.compile(r"(?m)^[ \t]*```[^\n]*\n[\s\S]*?^[ \t]*```[ \t]*$")
URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s)\]>\"'`]+")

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

NON_FILE_TLDS = frozenset({"com", "org", "net", "io", "dev", "gov", "edu", "local"})
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# 1) Backticked citations (supports spaces in filenames, : or #, - or en-dash)
BACKTICK_CITATION_RE = re.compile(
    r"`(?P<path>[^`\n\r]+?)(?:(?P<sep>:|#L?))(?P<lprefix>L?)(?P<start>\d+)(?:[-\u2013](?:L?)(?P<end>\d+))?`"
)

# 2) Unbackticked citations (supports :L12, #L12, :12, L12-L20, L12–L20)
PLAIN_CITATION_RE = re.compile(
    r"(?<![\w./\\-])"
    r"(?P<path>(?:[A-Za-z]:)?[\w.@/-]+)"
    r"(?P<sep>:|#L)"
    r"(?P<lprefix>L?)(?P<start>\d+)"
    r"(?:[-\u2013](?:L?)(?P<end>\d+))?"
    r"(?![\w/-])"
)

FINDING_SECTION_RE = re.compile(
    r"(?im)^##\s+(?:Must-Fix|Should-Fix|New Regressions|Remaining Unresolved).*$"
)
VERDICT_BLOCK_RE = re.compile(
    r"(?im)^(?:##\s+Verdict\s*\n+\s*`?Block\b|Verdict\s*:\s*`?Block\b)"
)


def sanitized_env() -> Dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in STRIPPED_GIT_ENV_VARS}


def validate_git_ref(ref: str, label: str) -> str:
    if not ref or ref.startswith("-"):
        raise ValueError(f"Invalid {label} ref: must not be empty or start with '-'")
    if any(ch in ref for ch in ("\x00", "\n", "\r", "\t", " ")) or ".." in ref:
        raise ValueError(f"Invalid {label} ref: forbidden characters or range syntax")
    return ref


def run_git(
    repo: str, args: Sequence[str], *, text: bool = False
) -> subprocess.CompletedProcess[Any]:
    cmd = ["git", *SAFE_GIT_CONFIG_FLAGS, *args]
    return subprocess.run(
        cmd,
        cwd=repo,
        env=sanitized_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=False,
        shell=False,
    )


def looks_like_file_citation(path_token: str, has_l_prefix: bool) -> bool:
    """Filter out timestamps/ports/IPv4 while keeping real paths and traversal attempts."""
    if not path_token or path_token.isdigit() or IPV4_RE.match(path_token):
        return False
    if "/" in path_token:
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


def has_unreferenced_findings(report_text: str) -> bool:
    """Return True if the report declares findings or a Block verdict."""
    if VERDICT_BLOCK_RE.search(report_text):
        return True

    lines = report_text.splitlines()
    in_finding_section = False
    for line in lines:
        if line.startswith("## "):
            in_finding_section = bool(FINDING_SECTION_RE.match(line))
            continue
        if in_finding_section:
            stripped = line.strip()
            if not stripped or stripped.startswith(">") or stripped.startswith("<!--"):
                continue
            return True
    return False


def check_path_safety(raw_path: str) -> Optional[str]:
    """Return error reason if path attempts traversal, .git access, absolute escape, or option injection."""
    if "\x00" in raw_path or "\\" in raw_path:
        return "invalid_path_characters"
    if raw_path.startswith("-"):
        return "option_injection_path"
    if raw_path.startswith("/") or (len(raw_path) >= 2 and raw_path[1] == ":"):
        return "path_outside_repo"
    parts = [p for p in raw_path.split("/") if p]
    if any(part == ".." for part in parts):
        return "path_outside_repo"
    if any(part.lower() == ".git" for part in parts):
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
    ls = run_git(repo_root, ["ls-tree", "-z", head_ref, "--", norm_path], text=False)
    if ls.returncode != 0 or not ls.stdout:
        cache[raw_path] = (None, "file_not_found")
        return cache[raw_path]

    first_entry = ls.stdout.split(b"\x00", 1)[0]
    meta_part = first_entry.split(b"\t", 1)[0].decode("utf-8", errors="replace").split()
    if len(meta_part) < 2:
        cache[raw_path] = (None, "file_not_found")
        return cache[raw_path]
    file_mode, obj_type = meta_part[0], meta_part[1]
    if file_mode == "120000":
        cache[raw_path] = (None, "symlink_not_allowed")
        return cache[raw_path]
    if obj_type != "blob":
        cache[raw_path] = (None, "file_not_found")
        return cache[raw_path]

    obj_spec = f"{head_ref}:{norm_path}"
    show = run_git(repo_root, ["show", obj_spec], text=False)
    if show.returncode != 0:
        cache[raw_path] = (None, "file_unreadable")
        return cache[raw_path]

    total_lines = len(show.stdout.splitlines())
    cache[raw_path] = (total_lines, None)
    return cache[raw_path]


def parse_citations(report_text: str) -> List[Dict[str, Any]]:
    """Extract all file:line and file#Lline citations (including backticked paths with spaces)."""
    cleaned = FENCED_BLOCK_RE.sub("\n", report_text)
    cleaned = URL_RE.sub(" ", cleaned)

    citations: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, int, int]] = set()
    masked_chars = list(cleaned)

    # Pass 1: backticked citations (handles spaces in filenames cleanly)
    for match in BACKTICK_CITATION_RE.finditer(cleaned):
        raw_path = match.group("path").strip()
        sep = match.group("sep")
        has_l = bool(match.group("lprefix")) or sep.endswith("L")
        if sep == "#" and not has_l:
            continue
        if not looks_like_file_citation(raw_path, has_l):
            continue
        start = int(match.group("start"))
        end_s = match.group("end")
        end = int(end_s) if end_s is not None else start
        key = (raw_path, start, end)
        if key not in seen:
            seen.add(key)
            citations.append(
                {
                    "raw": match.group(0).strip("`"),
                    "path": raw_path,
                    "start": start,
                    "end": end,
                    "line_prefix": "",
                }
            )
        for idx in range(match.start(), match.end()):
            masked_chars[idx] = " "

    remainder = "".join(masked_chars)

    # Pass 2: unbackticked citations
    for match in PLAIN_CITATION_RE.finditer(remainder):
        raw_path = match.group("path")
        sep = match.group("sep")
        has_l = bool(match.group("lprefix")) or sep == "#L"
        if not looks_like_file_citation(raw_path, has_l):
            continue
        start = int(match.group("start"))
        end_s = match.group("end")
        end = int(end_s) if end_s is not None else start
        line_start = remainder.rfind("\n", 0, match.start()) + 1
        prefix_text = remainder[line_start : match.start()]
        key = (raw_path, start, end)
        if key not in seen:
            seen.add(key)
            citations.append(
                {
                    "raw": match.group(0),
                    "path": raw_path,
                    "start": start,
                    "end": end,
                    "line_prefix": prefix_text,
                }
            )

    return citations


def resolve_spaced_plain_path(
    raw_path: str,
    line_prefix: str,
    lookup_fn: Any,
) -> Tuple[str, Optional[int], Optional[str]]:
    """If an unbackticked path wasn't found, check if preceding words form a space-containing repo path."""
    total_lines, err = lookup_fn(raw_path)
    if err != "file_not_found" or not line_prefix.endswith(" "):
        return raw_path, total_lines, err

    tokens = re.findall(r"[\w.@/-]+", line_prefix)
    # Try prepending up to 3 preceding tokens (e.g., "my file.py" or "src/my dir/a b.py")
    for k in range(1, min(3, len(tokens)) + 1):
        candidate = " ".join(tokens[-k:]) + " " + raw_path
        c_lines, c_err = lookup_fn(candidate)
        if c_err is None:
            return candidate, c_lines, None

    return raw_path, total_lines, err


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
        rev = run_git(repo_root, ["rev-parse", "--verify", f"{head}^{{commit}}"], text=True)
        if rev.returncode != 0:
            raise ValueError(f"Git head commit ref not found: {head}")
        resolved_head = rev.stdout.strip()

    citations = parse_citations(report_text)
    cache: Dict[str, Tuple[Optional[int], Optional[str]]] = {}
    errors: List[Dict[str, Any]] = []
    valid_count = 0

    def lookup(p: str) -> Tuple[Optional[int], Optional[str]]:
        if mode == "worktree":
            return get_worktree_line_count(repo_root, p, cache)
        assert resolved_head is not None
        return get_commit_line_count(repo_root, resolved_head, p, cache)

    for cite in citations:
        raw_path = cite["path"]
        start = cite["start"]
        end = cite["end"]

        resolved_path, total_lines, err = resolve_spaced_plain_path(
            raw_path, cite.get("line_prefix", ""), lookup
        )

        if err is not None:
            errors.append(
                {
                    "citation": cite["raw"],
                    "path": resolved_path,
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
                    "path": resolved_path,
                    "start": start,
                    "end": end,
                    "total_lines": total_lines,
                    "reason": "line_out_of_range",
                }
            )
            continue

        valid_count += 1

    if len(citations) == 0 and has_unreferenced_findings(report_text):
        errors.append(
            {
                "citation": "",
                "path": "",
                "start": 0,
                "end": 0,
                "reason": "no_citations_in_findings_report",
            }
        )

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
