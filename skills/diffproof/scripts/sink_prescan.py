#!/usr/bin/env python3
"""DiffProof deterministic sink & removed-guard pre-scanner (Python 3.9+ stdlib only).

Scans ONLY added/modified lines and deleted auth/validation guard lines in the
target diff, enforcing a per-line character limit, total scan cap, secret redaction,
and linear-safe regexes to prevent ReDoS. Strictly read-only; filters candidates
and never decides alone.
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
MAX_UNTRACKED_BYTES = 1024 * 1024  # 1 MiB cap per untracked file
MAX_SCAN_LINES = 50000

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

SAFE_DIFF_FLAGS: Tuple[str, ...] = (
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
    "--src-prefix=a/",
    "--dst-prefix=b/",
)

STRIPPED_GIT_ENV_VARS = frozenset({"GIT_EXTERNAL_DIFF", "GIT_DIFF_OPTS"})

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

SECRET_TOKEN_REDACT_RE = re.compile(
    r"(?:-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{20,64}\b|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{20,64}\b)"
)
SECRET_ASSIGN_REDACT_RE = re.compile(
    r"(\b(?:api_key|secret_key|private_key|access_token|auth_token|db_password|password)\s*[:=]\s*[\"'])([A-Za-z0-9+/=._!@#$%^&*-]{12,128})([\"'])"
)

# Guard patterns checked specifically on DELETED lines.
REMOVED_GUARD_RE = re.compile(
    r"(?:\b(?:require_auth|require_login|require_admin|require_role|check_auth|check_permission|verify_token|verify_signature|verify_csrf|authorize|ensure_auth|ensure_authenticated|is_authenticated|is_admin|has_permission|has_role|validate_token|validate_session|validate_input|rate_limit|csrf_protect)\b|\b(?:PermissionError|Unauthorized|Forbidden|HTTPException)\b|\babort\s*\(\s*40[13]\b|\bstatus\s*(?:==|=|:)\s*40[13]\b)",
    re.IGNORECASE,
)

COMMENT_ONLY_RE = re.compile(r"^\s*(?:#|//|/\*|\*|--)")
PY_EXCEPT_HEADER_RE = re.compile(r"^\s*except(?:\s+[A-Za-z_][A-Za-z0-9_.,\s]{0,60})?:\s*$")
PY_PASS_ONLY_RE = re.compile(r"^\s*(?:pass|\.\.\.)\s*(?:#.*)?$")


def sanitized_env() -> Dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in STRIPPED_GIT_ENV_VARS}


def redact_secret_snippet(snippet: str) -> str:
    """Keep at most the first 4 chars of secret values followed by ****."""
    redacted = SECRET_ASSIGN_REDACT_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)[:4]}****{m.group(3)}", snippet
    )
    redacted = SECRET_TOKEN_REDACT_RE.sub(
        lambda m: f"{m.group(0)[:4]}****", redacted
    )
    return redacted[:160]


def validate_git_ref(ref: str, label: str) -> str:
    if not ref or ref.startswith("-"):
        raise ValueError(f"Invalid {label} ref: must not be empty or start with '-'")
    if any(ch in ref for ch in ("\x00", "\n", "\r", "\t", " ")) or ".." in ref:
        raise ValueError(f"Invalid {label} ref: forbidden characters or range syntax")
    return ref


def run_git(
    repo: str, args: Sequence[str], *, check: bool = True, text: bool = False
) -> subprocess.CompletedProcess[Any]:
    cmd = ["git", *SAFE_GIT_CONFIG_FLAGS, *args]
    return subprocess.run(
        cmd,
        cwd=repo,
        env=sanitized_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        check=check,
        shell=False,
    )


def has_head_commit(repo: str) -> bool:
    return run_git(repo, ["rev-parse", "--verify", "HEAD^{commit}"], check=False).returncode == 0


def resolve_commit_ref(repo: str, ref: str, label: str = "git") -> str:
    validate_git_ref(ref, label)
    proc = run_git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"], check=False, text=True)
    if proc.returncode != 0:
        raise ValueError(f"Git commit ref not found: {ref}")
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


def parse_z_numstat(raw: bytes) -> Dict[str, Tuple[int, int]]:
    result: Dict[str, Tuple[int, int]] = {}
    tokens = raw.split(b"\x00")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        parts = tok.split(b"\t")
        if len(parts) < 3:
            i += 1
            continue
        add_s = parts[0].decode("utf-8", errors="replace")
        del_s = parts[1].decode("utf-8", errors="replace")
        added = int(add_s) if add_s.isdigit() else 0
        deleted = int(del_s) if del_s.isdigit() else 0
        path_bytes = parts[2]
        if path_bytes == b"":
            if i + 2 < len(tokens):
                new_path = tokens[i + 2].decode("utf-8", errors="surrogateescape")
                result[new_path] = (added, deleted)
                i += 3
                continue
        path = path_bytes.decode("utf-8", errors="surrogateescape")
        result[path] = (added, deleted)
        i += 1
    return result


def parse_z_name_status(raw: bytes) -> Dict[str, str]:
    statuses: Dict[str, str] = {}
    tokens = raw.split(b"\x00")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        status_str = tok.decode("utf-8", errors="replace")
        code = status_str[0]
        if code in ("R", "C"):
            if i + 2 < len(tokens):
                new_path = tokens[i + 2].decode("utf-8", errors="surrogateescape")
                statuses[new_path] = code
                i += 3
                continue
        else:
            if i + 1 < len(tokens):
                path = tokens[i + 1].decode("utf-8", errors="surrogateescape")
                statuses[path] = code
                i += 2
                continue
        i += 1
    return statuses


def safe_read_untracked(repo_root: str, rel: str) -> Tuple[Optional[bytes], bool, bool]:
    """Read untracked file strictly within repo_root, skipping symlinks and capping at 1 MiB."""
    joined = os.path.join(repo_root, rel)
    if os.path.islink(joined):
        return None, False, True
    resolved = os.path.realpath(joined)
    try:
        in_repo = os.path.commonpath([repo_root, resolved]) == repo_root and resolved != repo_root
    except ValueError:
        in_repo = False
    if not in_repo or not os.path.isfile(resolved):
        return None, False, True
    try:
        with open(resolved, "rb") as fh:
            data = fh.read(MAX_UNTRACKED_BYTES + 1)
    except OSError:
        return None, False, False
    truncated = len(data) > MAX_UNTRACKED_BYTES
    if truncated:
        data = data[:MAX_UNTRACKED_BYTES]
    return data, truncated, False


def compute_snapshot_sha(
    repo: str,
    mode: str,
    resolved_base: str,
    resolved_head: str,
    changed_files: Sequence[Dict[str, Any]],
) -> str:
    """Deterministic SHA-256 aligned identically with diff_triage.py."""
    h = hashlib.sha256()
    h.update(f"v1\nmode={mode}\nbase={resolved_base}\nhead={resolved_head}\n".encode("utf-8"))
    repo_root = os.path.realpath(repo)
    for item in sorted(changed_files, key=lambda x: x["path"]):
        rel = item["path"]
        h.update(f"\nFILE:{rel}:{item['status']}\n".encode("utf-8", errors="surrogateescape"))
        if item["status"] == "D":
            h.update(b"<DELETED>")
            continue
        if mode == "worktree":
            joined = os.path.join(repo_root, rel)
            if os.path.islink(joined):
                h.update(b"<SYMLINK>")
                continue
            candidate = os.path.realpath(joined)
            try:
                in_repo = os.path.commonpath([repo_root, candidate]) == repo_root and candidate != repo_root
            except ValueError:
                in_repo = False
            if in_repo and os.path.isfile(candidate):
                try:
                    with open(candidate, "rb") as fh:
                        while True:
                            chunk = fh.read(65536)
                            if not chunk:
                                break
                            h.update(chunk)
                except OSError:
                    h.update(b"<UNREADABLE>")
        else:
            blob = run_git(
                repo,
                ["rev-parse", "--verify", f"{resolved_head}:{rel}"],
                check=False,
                text=False,
            )
            h.update(blob.stdout.strip() if blob.returncode == 0 else b"<MISSING>")
    return h.hexdigest()


def collect_zero_context_diff(
    repo: str,
    mode: str,
    base: Optional[str],
    head: Optional[str],
    *,
    merge_base: bool = False,
) -> Tuple[str, str, List[Dict[str, Any]], str, bool]:
    """Return (resolved_base, resolved_head, changed_files, unified_u0_diff, truncated)."""
    truncated = False
    if mode == "worktree":
        if has_head_commit(repo):
            base_ref = "HEAD"
            resolved_base = resolve_commit_ref(repo, "HEAD", "base")
        else:
            base_ref = EMPTY_TREE_SHA
            resolved_base = EMPTY_TREE_SHA
        resolved_head = "WORKTREE"
        num_proc = run_git(
            repo, ["diff", *SAFE_DIFF_FLAGS, "--numstat", "-z", base_ref, "--"], text=False
        )
        stat_proc = run_git(
            repo, ["diff", *SAFE_DIFF_FLAGS, "--name-status", "-z", base_ref, "--"], text=False
        )
        diff_proc = run_git(
            repo, ["diff", *SAFE_DIFF_FLAGS, "--unified=0", base_ref, "--"], text=False
        )

        numstat = parse_z_numstat(num_proc.stdout)
        statuses = parse_z_name_status(stat_proc.stdout)
        diff_text = diff_proc.stdout.decode("utf-8", errors="replace")

        changed_files: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for path in sorted(set(numstat.keys()) | set(statuses.keys())):
            added, deleted = numstat.get(path, (0, 0))
            changed_files.append(
                {
                    "path": path,
                    "status": statuses.get(path, "M"),
                    "added": added,
                    "deleted": deleted,
                }
            )
            seen.add(path)

        repo_root = os.path.realpath(repo)
        extra: List[str] = []
        for rel in sorted(list_untracked_files(repo)):
            if rel in seen:
                continue
            raw, file_trunc, skipped = safe_read_untracked(repo_root, rel)
            if skipped or raw is None:
                continue
            if file_trunc:
                truncated = True
            is_binary = b"\x00" in raw[:4096]
            lines = [] if is_binary else raw.decode("utf-8", errors="replace").splitlines()
            changed_files.append(
                {
                    "path": rel,
                    "status": "U",
                    "added": len(lines),
                    "deleted": 0,
                }
            )
            if not is_binary and lines:
                body = "\n".join(f"+{ln}" for ln in lines)
                extra.append(
                    f"diff --git a/{rel} b/{rel}\n+++ b/{rel}\n@@ -0,0 +1,{len(lines)} @@\n{body}\n"
                )
        if extra:
            diff_text = diff_text + "\n" + "\n".join(extra)
        return resolved_base, resolved_head, changed_files, diff_text, truncated

    head_ref = validate_git_ref(head or "HEAD", "head")
    resolved_head = resolve_commit_ref(repo, head_ref, "head")
    if base:
        base_ref = validate_git_ref(base, "base")
        resolved_base = resolve_commit_ref(repo, base_ref, "base")
        if merge_base:
            mb = run_git(repo, ["merge-base", resolved_base, resolved_head], check=False, text=True)
            if mb.returncode != 0 or not mb.stdout.strip():
                raise ValueError(f"Failed to compute merge-base for {base} and {head or 'HEAD'}")
            resolved_base = mb.stdout.strip()
    else:
        parent = run_git(
            repo, ["rev-parse", "--verify", f"{resolved_head}^^{{commit}}"], check=False, text=True
        )
        resolved_base = parent.stdout.strip() if parent.returncode == 0 else EMPTY_TREE_SHA

    num_proc = run_git(
        repo,
        ["diff", *SAFE_DIFF_FLAGS, "--numstat", "-z", resolved_base, resolved_head, "--"],
        text=False,
    )
    stat_proc = run_git(
        repo,
        ["diff", *SAFE_DIFF_FLAGS, "--name-status", "-z", resolved_base, resolved_head, "--"],
        text=False,
    )
    diff_proc = run_git(
        repo,
        ["diff", *SAFE_DIFF_FLAGS, "--unified=0", resolved_base, resolved_head, "--"],
        text=False,
    )
    numstat = parse_z_numstat(num_proc.stdout)
    statuses = parse_z_name_status(stat_proc.stdout)
    changed_files = [
        {
            "path": path,
            "status": statuses.get(path, "M"),
            "added": numstat.get(path, (0, 0))[0],
            "deleted": numstat.get(path, (0, 0))[1],
        }
        for path in sorted(set(numstat.keys()) | set(statuses.keys()))
    ]
    return (
        resolved_base,
        resolved_head,
        changed_files,
        diff_proc.stdout.decode("utf-8", errors="replace"),
        truncated,
    )


def scan_diff(
    diff_text: str,
    *,
    max_line_len: int = 500,
    max_hits: int = 100,
    max_scan_lines: int = MAX_SCAN_LINES,
) -> Tuple[int, List[Dict[str, Any]], bool]:
    """Scan added lines and deleted guard lines; return (scanned_file_count, hits, truncated)."""
    hits: List[Dict[str, Any]] = []
    scanned_files: Set[str] = set()
    current_file: Optional[str] = None
    deleted_candidate: Optional[str] = None
    old_line = 0
    new_line = 0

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
                            "snippet": f"-{redact_secret_snippet(d_text.strip())}"[:160],
                        }
                    )
        hunk_deleted = []
        hunk_added_texts = set()
        prev_added_except = None

    all_lines = diff_text.splitlines()
    truncated = len(all_lines) > max_scan_lines
    for raw_line in all_lines[:max_scan_lines]:
        if raw_line.startswith("diff --git "):
            flush_hunk()
            current_file = None
            deleted_candidate = None
            continue
        if raw_line.startswith("--- a/"):
            deleted_candidate = raw_line[6:].strip()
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
            if deleted_candidate and Path(deleted_candidate).suffix.lower() not in DOC_EXTENSIONS:
                current_file = deleted_candidate
                scanned_files.add(current_file)
            else:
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
                if prev_added_except is not None and PY_PASS_ONLY_RE.match(code):
                    ex_line, ex_code = prev_added_except
                    hits.append(
                        {
                            "file": current_file,
                            "line": ex_line,
                            "category": "silent_catch",
                            "severity_hint": "MEDIUM",
                            "snippet": redact_secret_snippet(f"{ex_code.strip()} {code.strip()}"),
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
                    snippet = redact_secret_snippet(code.strip())
                    hits.append(
                        {
                            "file": current_file,
                            "line": new_line,
                            "category": category,
                            "severity_hint": severity,
                            "snippet": snippet,
                        }
                    )
            new_line += 1
            continue

        if raw_line.startswith(" "):
            old_line += 1
            new_line += 1
            prev_added_except = None

    flush_hunk()
    return len(scanned_files), hits, truncated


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
        "--merge-base",
        action="store_true",
        help="Use git merge-base(base, head) for PR three-dot semantics in commits mode",
    )
    parser.add_argument(
        "--max-line-len",
        type=int,
        default=500,
        help="Per-line character truncation cap to prevent ReDoS (default: 500)",
    )
    parser.add_argument(
        "--max-hits", type=int, default=100, help="Maximum hits to emit (default: 100)"
    )
    parser.add_argument(
        "--max-scan-lines",
        type=int,
        default=MAX_SCAN_LINES,
        help=f"Maximum total diff lines scanned (default: {MAX_SCAN_LINES})",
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
        resolved_base, resolved_head, changed_files, diff_text, collect_truncated = (
            collect_zero_context_diff(
                repo, args.mode, args.base, args.head, merge_base=bool(args.merge_base)
            )
        )
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    snapshot_sha = compute_snapshot_sha(
        repo, args.mode, resolved_base, resolved_head, changed_files
    )

    scanned_files, hits, scan_truncated = scan_diff(
        diff_text,
        max_line_len=max(1, args.max_line_len),
        max_hits=max(1, args.max_hits),
        max_scan_lines=max(1, args.max_scan_lines),
    )

    non_doc_text_changes = [
        f
        for f in changed_files
        if Path(f["path"]).suffix.lower() not in DOC_EXTENSIONS and (f["added"] + f["deleted"]) > 0
    ]
    degraded = bool(non_doc_text_changes) and scanned_files == 0

    output = {
        "mode": args.mode,
        "merge_base": bool(args.merge_base and args.mode == "commits"),
        "base": resolved_base,
        "head": resolved_head,
        "snapshot_sha": snapshot_sha,
        "disclaimer": DISCLAIMER,
        "truncated": bool(collect_truncated or scan_truncated),
        "degraded": degraded,
        "scanned_files": scanned_files,
        "hit_count": len(hits),
        "hits": hits,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 1 if degraded else 0


if __name__ == "__main__":
    raise SystemExit(main())
