#!/usr/bin/env python3
"""DiffProof deterministic sink & removed-guard pre-scanner (Python 3.9+ stdlib only).

Scans ONLY added/modified lines and deleted auth/validation guard lines in the
target diff, enforcing a per-line character limit and linear-safe regexes to
prevent ReDoS. Strictly read-only; filters candidates and never decides alone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
DISCLAIMER = "pre-scan only: filters, never decides; zero hits does NOT mean bug-free"
DOC_EXTENSIONS = frozenset({".md", ".mdx", ".txt", ".rst", ".adoc"})

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# All patterns below avoid nested quantifiers / catastrophic backtracking.
ADDED_RULES: List[Tuple[str, str, re.Pattern[str]]] = [
    (
        "shell_exec",
        "HIGH",
        re.compile(
            r"(?:shell\s*=\s*True|\bos\.system\s*\(|\bos\.popen\s*\(|\bchild_process\.(?:exec|execSync)\s*\(|\b(?:execSync|spawnSync)\s*\([^)]{0,120}shell\s*:\s*true|\beval\s*\(|\bnew\s+Function\s*\()"
        ),
    ),
    (
        "sql_concat",
        "HIGH",
        re.compile(
            r"(?:f[\"'][^\"']{0,80}\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']{0,120}\{|\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,120}(?:\+\s*[A-Za-z_]|%\s*(?:\(|[A-Za-z_])|\.format\s*\(|\$\{))",
            re.IGNORECASE,
        ),
    ),
    (
        "xss_html",
        "HIGH",
        re.compile(
            r"(?:\bdangerouslySetInnerHTML\b|\b(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bv-html\s*=|\{@html\b|\bmark_safe\s*\()"
        ),
    ),
    (
        "secret_literal",
        "CRITICAL",
        re.compile(
            r"(?:-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{20,64}\b|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{20,64}\b|\b(?:api_key|secret_key|private_key|access_token|auth_token|db_password|password)\s*[:=]\s*[\"'][A-Za-z0-9+/=._!@#$%^&*-]{12,128}[\"'])"
        ),
    ),
    (
        "silent_catch",
        "MEDIUM",
        re.compile(
            r"(?:^\s*except\s*:\s*(?:pass\b|\.\.\.)?|^\s*except\s+[A-Za-z_][A-Za-z0-9_.,\s]{0,60}:\s*pass\b|\bcatch\s*(?:\([^)]{0,40}\))?\s*\{\s*\}|\.catch\s*\(\s*\([^)]{0,30}\)\s*=>\s*\{\s*\}\s*\))"
        ),
    ),
    (
        "path_traversal",
        "HIGH",
        re.compile(
            r"(?:\b(?:os\.path\.join|path\.join|path\.resolve|send_file|sendFile|readFile|readFileSync|open)\s*\([^)\n]{0,120}(?:req\.|request\.|params\.|query\.|user_|\.\./|\.\.\\))"
        ),
    ),
    (
        "unsafe_deserialize",
        "HIGH",
        re.compile(
            r"(?:\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\bshelve\.open\s*\(|\bunserialize\s*\(|\bObjectInputStream\b|\byaml\.load\s*\()"
        ),
    ),
]

SAFE_YAML_RE = re.compile(r"\b(?:SafeLoader|CSafeLoader)\b")
SECRET_PLACEHOLDER_RE = re.compile(
    r"(?:example|placeholder|changeme|your[_-]|dummy|fake|test[_-]?key|redacted|xxxx|\*{4,})",
    re.IGNORECASE,
)

# Guard patterns checked specifically on DELETED lines.
REMOVED_GUARD_RE = re.compile(
    r"(?:\b(?:require_auth|require_login|require_admin|require_role|check_auth|check_permission|verify_token|verify_signature|verify_csrf|authorize|ensure_auth|ensure_authenticated|is_authenticated|is_admin|has_permission|has_role|validate_token|validate_session|validate_input|rate_limit|csrf_protect)\b|\b(?:PermissionError|Unauthorized|Forbidden|HTTPException)\b|\babort\s*\(\s*40[13]\b|\bstatus\s*(?:==|=|:)\s*40[13]\b)",
    re.IGNORECASE,
)

COMMENT_ONLY_RE = re.compile(r"^\s*(?:#|//|/\*|\*|--)")
PY_EXCEPT_HEADER_RE = re.compile(r"^\s*except(?:\s+[A-Za-z_][A-Za-z0-9_.,\s]{0,60})?:\s*$")
PY_PASS_ONLY_RE = re.compile(r"^\s*(?:pass|\.\.\.)\s*(?:#.*)?$")


def validate_git_ref(ref: str, label: str) -> str:
    if not ref or ref.startswith("-"):
        raise ValueError(f"Invalid {label} ref: must not be empty or start with '-'")
    if any(ch in ref for ch in ("\x00", "\n", "\r", "\t", " ")) or ".." in ref:
        raise ValueError(f"Invalid {label} ref: forbidden characters or range syntax")
    return ref


def run_git(
    repo: str, args: Sequence[str], *, check: bool = True, text: bool = False
) -> subprocess.CompletedProcess[Any]:
    cmd = ["git", "-c", "core.quotepath=false", *args]
    return subprocess.run(
        cmd,
        cwd=repo,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=check,
        shell=False,
    )


def has_head_commit(repo: str) -> bool:
    return run_git(repo, ["rev-parse", "--verify", "HEAD"], check=False).returncode == 0


def resolve_ref(repo: str, ref: str) -> str:
    validate_git_ref(ref, "git")
    proc = run_git(repo, ["rev-parse", "--verify", ref], check=False, text=True)
    if proc.returncode != 0:
        raise ValueError(f"Git ref not found: {ref}")
    return proc.stdout.strip()


def list_untracked_files(repo: str) -> List[str]:
    proc = run_git(
        repo, ["ls-files", "--others", "--exclude-standard", "-z"], check=False, text=False
    )
    if proc.returncode != 0 or not proc.stdout:
        return []
    return [
        p.decode("utf-8", errors="surrogateescape")
        for p in proc.stdout.split(b"\x00")
        if p
    ]


def collect_zero_context_diff(
    repo: str, mode: str, base: Optional[str], head: Optional[str]
) -> Tuple[str, str, str]:
    """Return (resolved_base, resolved_head, unified_u0_diff)."""
    if mode == "worktree":
        if has_head_commit(repo):
            base_ref = "HEAD"
            resolved_base = resolve_ref(repo, "HEAD")
        else:
            base_ref = EMPTY_TREE_SHA
            resolved_base = EMPTY_TREE_SHA
        resolved_head = "WORKTREE"
        diff_proc = run_git(repo, ["diff", "--unified=0", base_ref, "--"], text=False)
        diff_text = diff_proc.stdout.decode("utf-8", errors="replace")

        repo_root = Path(repo)
        extra: List[str] = []
        for rel in sorted(list_untracked_files(repo)):
            full = repo_root / rel
            if not full.is_file():
                continue
            try:
                raw = full.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                continue
            lines = raw.decode("utf-8", errors="replace").splitlines()
            if not lines:
                continue
            body = "\n".join(f"+{ln}" for ln in lines)
            extra.append(f"diff --git a/{rel} b/{rel}\n+++ b/{rel}\n@@ -0,0 +1,{len(lines)} @@\n{body}\n")
        if extra:
            diff_text = diff_text + "\n" + "\n".join(extra)
        return resolved_base, resolved_head, diff_text

    head_ref = validate_git_ref(head or "HEAD", "head")
    resolved_head = resolve_ref(repo, head_ref)
    if base:
        base_ref = validate_git_ref(base, "base")
        resolved_base = resolve_ref(repo, base_ref)
    else:
        parent = run_git(repo, ["rev-parse", "--verify", f"{resolved_head}^"], check=False, text=True)
        resolved_base = parent.stdout.strip() if parent.returncode == 0 else EMPTY_TREE_SHA

    diff_proc = run_git(
        repo, ["diff", "--unified=0", resolved_base, resolved_head, "--"], text=False
    )
    return resolved_base, resolved_head, diff_proc.stdout.decode("utf-8", errors="replace")


def scan_diff(
    diff_text: str, *, max_line_len: int = 500, max_hits: int = 100
) -> Tuple[int, List[Dict[str, Any]]]:
    """Scan added lines and deleted guard lines; return (scanned_file_count, hits)."""
    hits: List[Dict[str, Any]] = []
    scanned_files: Set[str] = set()
    current_file: Optional[str] = None
    old_line = 0
    new_line = 0

    # Buffer hunk deleted/added lines to avoid false removed_guard when guard moved/edited in same hunk
    hunk_deleted: List[Tuple[int, str]] = []
    hunk_added_texts: Set[str] = set()
    prev_added_except: Optional[Tuple[int, str]] = None

    def flush_hunk() -> None:
        nonlocal hunk_deleted, hunk_added_texts, prev_added_except
        if current_file and hunk_deleted:
            for d_lineno, d_text in hunk_deleted:
                if len(hits) >= max_hits:
                    break
                if d_text.strip() in hunk_added_texts:
                    continue
                if COMMENT_ONLY_RE.match(d_text):
                    continue
                if REMOVED_GUARD_RE.search(d_text):
                    hits.append(
                        {
                            "file": current_file,
                            "line": d_lineno,
                            "category": "removed_guard",
                            "severity_hint": "HIGH",
                            "snippet": f"-{d_text.strip()[:160]}",
                        }
                    )
        hunk_deleted = []
        hunk_added_texts = set()
        prev_added_except = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            flush_hunk()
            current_file = None
            continue
        if raw_line.startswith("+++ b/"):
            candidate_file = raw_line[6:].strip()
            if Path(candidate_file).suffix.lower() in DOC_EXTENSIONS:
                current_file = None
            else:
                current_file = candidate_file
                scanned_files.add(current_file)
            continue
        if raw_line.startswith("+++ /dev/null"):
            current_file = None
            continue
        if raw_line.startswith("@@ "):
            flush_hunk()
            m = HUNK_RE.match(raw_line)
            if m:
                old_line = int(m.group(1))
                new_line = int(m.group(3))
            continue

        if not current_file:
            continue

        if raw_line.startswith("-") and not raw_line.startswith("---"):
            code = raw_line[1 : 1 + max_line_len]
            hunk_deleted.append((old_line, code))
            old_line += 1
            prev_added_except = None
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            code = raw_line[1 : 1 + max_line_len]
            hunk_added_texts.add(code.strip())
            if len(hits) < max_hits and not COMMENT_ONLY_RE.match(code):
                # Multi-line Python `except ...:\n    pass` check
                if prev_added_except is not None and PY_PASS_ONLY_RE.match(code):
                    ex_line, ex_code = prev_added_except
                    hits.append(
                        {
                            "file": current_file,
                            "line": ex_line,
                            "category": "silent_catch",
                            "severity_hint": "MEDIUM",
                            "snippet": f"{ex_code.strip()} {code.strip()}"[:160],
                        }
                    )
                    prev_added_except = None
                elif PY_EXCEPT_HEADER_RE.match(code):
                    prev_added_except = (new_line, code)
                else:
                    prev_added_except = None

                for category, severity, pat in ADDED_RULES:
                    if len(hits) >= max_hits:
                        break
                    if not pat.search(code):
                        continue
                    if category == "unsafe_deserialize" and "yaml.load" in code and SAFE_YAML_RE.search(code):
                        continue
                    if category == "secret_literal" and SECRET_PLACEHOLDER_RE.search(code):
                        continue
                    hits.append(
                        {
                            "file": current_file,
                            "line": new_line,
                            "category": category,
                            "severity_hint": severity,
                            "snippet": code.strip()[:160],
                        }
                    )
            new_line += 1
            continue

        if raw_line.startswith(" "):
            old_line += 1
            new_line += 1
            prev_added_except = None

    flush_hunk()
    return len(scanned_files), hits


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DiffProof deterministic sink pre-scanner (read-only, stdlib only)."
    )
    parser.add_argument("--repo", default=".", help="Target git repository (default: .)")
    parser.add_argument(
        "--mode",
        choices=("worktree", "commits"),
        default="worktree",
        help="Scan mode (default: worktree)",
    )
    parser.add_argument("--base", default=None, help="Base ref (commits mode)")
    parser.add_argument("--head", default=None, help="Head ref (commits mode, default: HEAD)")
    parser.add_argument(
        "--max-line-len",
        type=int,
        default=500,
        help="Per-line character truncation cap to prevent ReDoS (default: 500)",
    )
    parser.add_argument(
        "--max-hits", type=int, default=100, help="Maximum hits to emit (default: 100)"
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    repo = os.path.realpath(args.repo)
    if not os.path.isdir(repo):
        print(json.dumps({"error": f"Repository directory not found: {args.repo}"}), file=sys.stderr)
        return 1

    git_check = run_git(repo, ["rev-parse", "--is-inside-work-tree"], check=False, text=True)
    if git_check.returncode != 0:
        print(json.dumps({"error": f"Not a git repository: {args.repo}"}), file=sys.stderr)
        return 1

    try:
        resolved_base, resolved_head, diff_text = collect_zero_context_diff(
            repo, args.mode, args.base, args.head
        )
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    snapshot_sha = hashlib.sha256(
        f"mode={args.mode}\nbase={resolved_base}\nhead={resolved_head}\n{diff_text}".encode(
            "utf-8", errors="replace"
        )
    ).hexdigest()

    scanned_files, hits = scan_diff(
        diff_text,
        max_line_len=max(1, args.max_line_len),
        max_hits=max(1, args.max_hits),
    )

    output = {
        "mode": args.mode,
        "base": resolved_base,
        "head": resolved_head,
        "snapshot_sha": snapshot_sha,
        "disclaimer": DISCLAIMER,
        "scanned_files": scanned_files,
        "hit_count": len(hits),
        "hits": hits,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
