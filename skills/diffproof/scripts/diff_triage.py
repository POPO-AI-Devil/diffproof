#!/usr/bin/env python3
"""DiffProof deterministic pre-triage script (Python 3.9+ stdlib only, read-only).

Collects changed files, computes a deterministic snapshot SHA-256, scores risk,
extracts changed symbols, locates bounded 1-hop callers and related tests,
detects repository linters, and recommends up to 4 on-demand reference files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

# Common keywords / short identifiers to exclude from symbol caller lookup.
SYMBOL_STOPWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "new",
        "get",
        "set",
        "run",
        "main",
        "init",
        "test",
        "setup",
        "teardown",
        "default",
        "export",
        "import",
        "from",
        "type",
        "class",
        "func",
        "function",
        "async",
        "await",
        "const",
        "let",
        "var",
        "def",
        "self",
        "this",
        "super",
        "true",
        "false",
        "none",
        "null",
        "__init__",
        "__str__",
        "__repr__",
        "render",
        "close",
        "open",
        "read",
        "write",
        "start",
        "stop",
        "error",
        "value",
        "index",
        "length",
    }
)

# Language detection by extension.
EXT_TO_LANG: Dict[str, str] = {
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".py": "python",
    ".go": "go",
    ".rs": "rust",
    ".sql": "sql",
    ".vue": "frontend",
    ".svelte": "frontend",
    ".css": "frontend",
    ".scss": "frontend",
    ".html": "frontend",
}

DOC_EXTENSIONS = frozenset({".md", ".mdx", ".txt", ".rst", ".adoc"})

# Linear regexes for symbol extraction from changed lines.
SYMBOL_PATTERNS: Dict[str, List[re.Pattern[str]]] = {
    "typescript": [
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"
        ),
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"
        ),
        re.compile(
            r"^\s*(?:export\s+)?(?:interface|type|enum)\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"
        ),
        re.compile(
            r"^\s*export\s+(?:const|let)\s+([A-Za-z_][A-Za-z0-9_]{2,63})\s*="
        ),
    ],
    "javascript": [
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"
        ),
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"
        ),
        re.compile(
            r"^\s*export\s+(?:const|let)\s+([A-Za-z_][A-Za-z0-9_]{2,63})\s*="
        ),
    ],
    "python": [
        re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]{2,63})\s*\("),
        re.compile(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"),
    ],
    "go": [
        re.compile(
            r"^\s*func\s+(?:\([^)]{1,80}\)\s*)?([A-Za-z_][A-Za-z0-9_]{2,63})\s*\("
        ),
        re.compile(
            r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]{2,63})\s+(?:struct|interface)\b"
        ),
    ],
    "rust": [
        re.compile(
            r"^\s*(?:pub(?:\([^)]{1,32}\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"
        ),
        re.compile(
            r"^\s*(?:pub(?:\([^)]{1,32}\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]{2,63})\b"
        ),
    ],
}

# Linter/formatter/typechecker config indicators.
LINTER_CONFIGS: List[Tuple[str, Tuple[str, ...]]] = [
    ("eslint", (".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", "eslint.config.js", "eslint.config.mjs", "eslint.config.ts")),
    ("prettier", (".prettierrc", ".prettierrc.json", ".prettierrc.js", ".prettierrc.yml", "prettier.config.js", "prettier.config.mjs")),
    ("typescript", ("tsconfig.json",)),
    ("biome", ("biome.json", "biome.jsonc")),
    ("ruff", ("ruff.toml", ".ruff.toml")),
    ("mypy", ("mypy.ini", ".mypy.ini")),
    ("flake8", (".flake8",)),
    ("golangci-lint", (".golangci.yml", ".golangci.yaml", ".golangci.toml")),
    ("clippy", ("clippy.toml", ".clippy.toml")),
    ("rustfmt", ("rustfmt.toml", ".rustfmt.toml")),
    ("rubocop", (".rubocop.yml",)),
    ("shellcheck", (".shellcheckrc",)),
]

SECURITY_PATH_RE = re.compile(
    r"(?:^|/)(?:auth|oauth|jwt|session|token|crypto|cipher|secret|perm|rbac|acl|policy|middleware|guard|security|login|signup|webhook|\.github/workflows)(?:/|\.|_|-|$)",
    re.IGNORECASE,
)
SQL_PATH_RE = re.compile(
    r"(?:^|/)(?:migrations?|schema|prisma|alembic|sql|queries|repository|dao)(?:/|\.|_|-|$)|\.sql$",
    re.IGNORECASE,
)
FRONTEND_EXTS = frozenset({".tsx", ".jsx", ".vue", ".svelte", ".css", ".scss", ".html"})
DEPENDENCY_FILES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "pyproject.toml",
        "requirements.txt",
        "poetry.lock",
        "go.mod",
        "go.sum",
        "cargo.toml",
        "cargo.lock",
    }
)

CONCURRENCY_KW_RE = re.compile(
    r"\b(?:async|await|Promise\.|Mutex|RWMutex|Lock|RLock|Semaphore|goroutine|go\s+\w+\(|atomic\.|channel|tokio|select!|Thread|ThreadPool|asyncio|transaction|BEGIN|COMMIT|FOR\s+UPDATE|timezone|datetime\.now|setTimeout|setInterval|AbortController|retry|backoff)\b"
)
SILENT_FAIL_KW_RE = re.compile(
    r"\b(?:except\b|catch\s*\(|recover\s*\(|unwrap_or|fallback|ignore_errors)\b"
)
SECURITY_DIFF_KW_RE = re.compile(
    r"\b(?:subprocess|os\.system|child_process|eval\(|dangerouslySetInnerHTML|innerHTML|pickle\.|yaml\.load|jwt|hmac|bcrypt|argon2|authorize|require_auth|verify_token|csrf|cors|sanitize|escape|password|secret)\b",
    re.IGNORECASE,
)
SQL_DIFF_KW_RE = re.compile(
    r"\b(?:SELECT\s+|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|ALTER\s+TABLE|DROP\s+TABLE|CREATE\s+INDEX|TRANSACTION|BEGIN\s+TRANSACTION)\b",
    re.IGNORECASE,
)
REMOVED_GUARD_RE = re.compile(
    r"^\-(?!\-\-).*?\b(?:require_auth|check_auth|verify_token|authorize|is_admin|has_permission|validate_|verify_signature|csrf|rate_limit|abort\(40[13]|PermissionError|Unauthorized|Forbidden)\b",
    re.IGNORECASE,
)


def validate_git_ref(ref: str, label: str) -> str:
    """Reject empty refs, option injection (-prefix), control chars, and range syntax."""
    if not ref or ref.startswith("-"):
        raise ValueError(f"Invalid {label} ref: must not be empty or start with '-'")
    if any(ch in ref for ch in ("\x00", "\n", "\r", "\t", " ")) or ".." in ref:
        raise ValueError(f"Invalid {label} ref: forbidden characters or range syntax")
    return ref


def run_git(
    repo: str,
    args: Sequence[str],
    *,
    check: bool = True,
    text: bool = True,
) -> subprocess.CompletedProcess[Any]:
    """Run git strictly read-only with shell=False and core.quotepath=false."""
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
    proc = run_git(repo, ["rev-parse", "--verify", "HEAD"], check=False)
    return proc.returncode == 0


def resolve_ref(repo: str, ref: str) -> str:
    validate_git_ref(ref, "git")
    proc = run_git(repo, ["rev-parse", "--verify", ref], check=False)
    if proc.returncode != 0:
        raise ValueError(f"Git ref not found: {ref}")
    return proc.stdout.strip()


def parse_z_numstat(raw: bytes) -> Dict[str, Tuple[int, int]]:
    """Parse `git diff --numstat -z` including renames and unicode/space filenames."""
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
            # Rename/copy format under -z: added\tdeleted\t\0old_path\0new_path\0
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
    """Parse `git diff --name-status -z` into {path: status_letter}."""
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


def count_file_lines(path: Path) -> int:
    try:
        data = path.read_bytes()
    except OSError:
        return 0
    if b"\x00" in data[:4096]:
        return 0
    return len(data.splitlines())


def list_untracked_files(repo: str) -> List[str]:
    proc = run_git(
        repo,
        ["ls-files", "--others", "--exclude-standard", "-z"],
        check=False,
        text=False,
    )
    if proc.returncode != 0 or not proc.stdout:
        return []
    return [
        p.decode("utf-8", errors="surrogateescape")
        for p in proc.stdout.split(b"\x00")
        if p
    ]


def collect_changes(
    repo: str, mode: str, base: Optional[str], head: Optional[str]
) -> Tuple[str, str, List[Dict[str, Any]], str]:
    """Return (resolved_base, resolved_head, changed_files, unified_diff_text)."""
    if mode == "worktree":
        if has_head_commit(repo):
            base_ref = "HEAD"
            resolved_base = resolve_ref(repo, "HEAD")
        else:
            base_ref = EMPTY_TREE_SHA
            resolved_base = EMPTY_TREE_SHA
        resolved_head = "WORKTREE"

        num_proc = run_git(repo, ["diff", "--numstat", "-z", base_ref, "--"], text=False)
        stat_proc = run_git(repo, ["diff", "--name-status", "-z", base_ref, "--"], text=False)
        diff_proc = run_git(repo, ["diff", "--unified=3", base_ref, "--"], text=False)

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

        repo_root = Path(repo)
        untracked_diff_chunks: List[str] = []
        for rel in sorted(list_untracked_files(repo)):
            if rel in seen:
                continue
            full_path = repo_root / rel
            if not full_path.is_file():
                continue
            line_count = count_file_lines(full_path)
            changed_files.append(
                {
                    "path": rel,
                    "status": "U",
                    "added": line_count,
                    "deleted": 0,
                }
            )
            try:
                raw = full_path.read_bytes()
                if b"\x00" not in raw[:4096]:
                    text_lines = raw.decode("utf-8", errors="replace").splitlines()
                    body = "\n".join(f"+{ln}" for ln in text_lines[:2000])
                    untracked_diff_chunks.append(
                        f"diff --git a/{rel} b/{rel}\n+++ b/{rel}\n@@ -0,0 +1,{len(text_lines)} @@\n{body}\n"
                    )
            except OSError:
                pass

        if untracked_diff_chunks:
            diff_text = diff_text + "\n" + "\n".join(untracked_diff_chunks)

        return resolved_base, resolved_head, changed_files, diff_text

    # commits mode
    head_ref = validate_git_ref(head or "HEAD", "head")
    resolved_head = resolve_ref(repo, head_ref)
    if base:
        base_ref = validate_git_ref(base, "base")
        resolved_base = resolve_ref(repo, base_ref)
    else:
        parent = run_git(repo, ["rev-parse", "--verify", f"{resolved_head}^"], check=False)
        if parent.returncode == 0:
            base_ref = parent.stdout.strip()
            resolved_base = base_ref
        else:
            base_ref = EMPTY_TREE_SHA
            resolved_base = EMPTY_TREE_SHA

    num_proc = run_git(
        repo, ["diff", "--numstat", "-z", resolved_base, resolved_head, "--"], text=False
    )
    stat_proc = run_git(
        repo, ["diff", "--name-status", "-z", resolved_base, resolved_head, "--"], text=False
    )
    diff_proc = run_git(
        repo, ["diff", "--unified=3", resolved_base, resolved_head, "--"], text=False
    )

    numstat = parse_z_numstat(num_proc.stdout)
    statuses = parse_z_name_status(stat_proc.stdout)
    diff_text = diff_proc.stdout.decode("utf-8", errors="replace")

    changed_files = []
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
    return resolved_base, resolved_head, changed_files, diff_text


def compute_snapshot_sha(
    repo: str,
    mode: str,
    resolved_base: str,
    resolved_head: str,
    changed_files: Sequence[Dict[str, Any]],
    diff_text: str,
) -> str:
    """Deterministic SHA-256 over mode, refs, diff, and changed file contents."""
    h = hashlib.sha256()
    h.update(f"mode={mode}\nbase={resolved_base}\nhead={resolved_head}\n".encode("utf-8"))
    h.update(diff_text.encode("utf-8", errors="replace"))
    repo_root = os.path.realpath(repo)
    for item in sorted(changed_files, key=lambda x: x["path"]):
        rel = item["path"]
        h.update(f"\nFILE:{rel}:{item['status']}\n".encode("utf-8", errors="surrogateescape"))
        if mode == "worktree":
            if item["status"] == "D":
                h.update(b"<DELETED>")
            else:
                candidate = os.path.realpath(os.path.join(repo_root, rel))
                try:
                    in_repo = os.path.commonpath([repo_root, candidate]) == repo_root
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
            if item["status"] == "D":
                h.update(b"<DELETED>")
            else:
                blob = run_git(
                    repo,
                    ["rev-parse", "--verify", f"{resolved_head}:{rel}"],
                    check=False,
                    text=False,
                )
                h.update(blob.stdout.strip() if blob.returncode == 0 else b"<MISSING>")
    return h.hexdigest()


def extract_changed_symbols(
    diff_text: str, max_symbols: int = 25
) -> List[Dict[str, str]]:
    """Extract function/class/type symbols touched by the diff."""
    symbols: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()
    current_file: Optional[str] = None
    current_lang: Optional[str] = None

    for raw_line in diff_text.splitlines():
        line = raw_line[:500]
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            ext = Path(current_file).suffix.lower()
            current_lang = EXT_TO_LANG.get(ext)
            continue
        if not current_file or not current_lang:
            continue
        patterns = SYMBOL_PATTERNS.get(current_lang)
        if not patterns:
            continue

        # Also inspect hunk context headers like `@@ -10,5 +10,6 @@ def foo(...):`
        candidate_code: Optional[str] = None
        if line.startswith("@@ "):
            parts = line.split("@@", 2)
            if len(parts) == 3 and parts[2].strip():
                candidate_code = parts[2].strip()
        elif (line.startswith("+") and not line.startswith("+++")) or (
            line.startswith("-") and not line.startswith("---")
        ):
            candidate_code = line[1:]

        if not candidate_code:
            continue

        for pat in patterns:
            m = pat.match(candidate_code)
            if m:
                sym = m.group(1)
                if sym.lower() in SYMBOL_STOPWORDS or len(sym) < 3:
                    continue
                key = (sym, current_file)
                if key not in seen:
                    seen.add(key)
                    symbols.append(
                        {"symbol": sym, "file": current_file, "language": current_lang}
                    )
                    if len(symbols) >= max_symbols:
                        return symbols
                break

    return symbols


def find_callers_1hop(
    repo: str,
    symbols: Sequence[Dict[str, str]],
    max_total: int = 40,
    max_per_symbol: int = 6,
) -> List[Dict[str, Any]]:
    """Find bounded 1-hop references to changed symbols outside their defining file."""
    if not symbols:
        return []

    rg_bin = shutil.which("rg")
    callers: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, int]] = set()

    for entry in symbols:
        if len(callers) >= max_total:
            break
        sym = entry["symbol"]
        def_file = entry["file"]
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{2,63}$", sym):
            continue

        per_sym_count = 0
        lines: List[str] = []
        if rg_bin:
            proc = subprocess.run(
                [
                    rg_bin,
                    "--no-heading",
                    "--line-number",
                    "--color",
                    "never",
                    "--fixed-strings",
                    "--word-regexp",
                    "--max-count",
                    str(max_per_symbol + 2),
                    "--max-filesize",
                    "512K",
                    "--",
                    sym,
                    ".",
                ],
                cwd=repo,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                shell=False,
            )
            if proc.returncode == 0:
                lines = proc.stdout.splitlines()
        else:
            proc = run_git(
                repo,
                ["grep", "-n", "-I", "-F", "-w", "--untracked", "--", sym],
                check=False,
                text=True,
            )
            if proc.returncode == 0:
                lines = proc.stdout.splitlines()

        for row in lines:
            if len(callers) >= max_total or per_sym_count >= max_per_symbol:
                break
            # Format: path:line:snippet
            parts = row.split(":", 2)
            if len(parts) < 3:
                continue
            fpath, lineno_s, snippet = parts[0], parts[1], parts[2]
            if fpath.startswith("./"):
                fpath = fpath[2:]
            if fpath == def_file:
                continue
            if not lineno_s.isdigit():
                continue
            lineno = int(lineno_s)
            key = (sym, fpath, lineno)
            if key in seen:
                continue
            seen.add(key)
            callers.append(
                {
                    "symbol": sym,
                    "file": fpath,
                    "line": lineno,
                    "snippet": snippet.strip()[:160],
                }
            )
            per_sym_count += 1

    return callers


def is_test_path(path: str) -> bool:
    low = path.lower()
    name = Path(low).name
    if any(seg in low.split("/") for seg in ("test", "tests", "__tests__", "spec", "specs")):
        return True
    return (
        name.startswith("test_")
        or name.endswith("_test.go")
        or name.endswith("_test.py")
        or ".test." in name
        or ".spec." in name
    )


def find_related_tests(
    repo: str,
    changed_files: Sequence[Dict[str, Any]],
    callers: Sequence[Dict[str, Any]],
    max_tests: int = 20,
) -> List[str]:
    """Locate test files matching changed file stems or referencing changed symbols."""
    related: List[str] = []
    seen: Set[str] = set()

    def add_test(p: str) -> None:
        if p not in seen and len(related) < max_tests:
            seen.add(p)
            related.append(p)

    # 1. Changed test files and caller test files
    for cf in changed_files:
        if is_test_path(cf["path"]):
            add_test(cf["path"])
    for c in callers:
        if is_test_path(c["file"]):
            add_test(c["file"])

    # 2. Match stems against tracked + untracked repo files
    stems: Set[str] = set()
    for cf in changed_files:
        if is_test_path(cf["path"]):
            continue
        stem = Path(cf["path"]).stem.lower()
        if len(stem) >= 3 and stem not in {"index", "main", "init", "__init__", "mod", "lib"}:
            stems.add(stem)

    if stems and len(related) < max_tests:
        tracked_proc = run_git(repo, ["ls-files", "-z"], check=False, text=False)
        all_files: List[str] = []
        if tracked_proc.returncode == 0 and tracked_proc.stdout:
            all_files.extend(
                p.decode("utf-8", errors="surrogateescape")
                for p in tracked_proc.stdout.split(b"\x00")
                if p
            )
        all_files.extend(list_untracked_files(repo))
        for fpath in sorted(set(all_files)):
            if not is_test_path(fpath):
                continue
            fname = Path(fpath).name.lower()
            if any(stem in fname for stem in stems):
                add_test(fpath)
                if len(related) >= max_tests:
                    break

    return related


def detect_linters(repo: str) -> List[str]:
    """Detect configured linters/formatters/typecheckers in repo root."""
    root = Path(repo)
    found: Set[str] = set()
    for tool_name, candidates in LINTER_CONFIGS:
        for rel in candidates:
            if (root / rel).exists():
                found.add(tool_name)
                break

    # Inspect pyproject.toml / package.json text lightly (stdlib only)
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            content = pyproject.read_text(encoding="utf-8", errors="ignore")[:65536]
            for tool in ("ruff", "mypy", "black", "isort", "pylint", "flake8"):
                if f"[tool.{tool}" in content:
                    found.add(tool)
        except OSError:
            pass

    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            deps: Set[str] = set()
            for key in ("dependencies", "devDependencies"):
                if isinstance(pkg.get(key), dict):
                    deps.update(pkg[key].keys())
            for pkg_name, tool_name in (
                ("eslint", "eslint"),
                ("prettier", "prettier"),
                ("typescript", "typescript"),
                ("@biomejs/biome", "biome"),
            ):
                if pkg_name in deps:
                    found.add(tool_name)
        except (OSError, ValueError):
            pass

    return sorted(found)


def assess_risk_and_references(
    changed_files: Sequence[Dict[str, Any]],
    diff_text: str,
    callers: Sequence[Dict[str, Any]],
) -> Tuple[str, List[str], List[str]]:
    """Compute (risk_tier, risk_reasons, recommended_references[<=4])."""
    if not changed_files:
        return "LOW", ["empty diff"], []

    reasons: List[str] = []
    tier_score = 0  # 0=LOW, 1=MEDIUM, 2=HIGH, 3=CRITICAL

    def bump(level: int, reason: str) -> None:
        nonlocal tier_score
        if level > tier_score:
            tier_score = level
        if reason not in reasons:
            reasons.append(reason)

    total_lines = sum(f["added"] + f["deleted"] for f in changed_files)
    non_doc_files = [
        f for f in changed_files if Path(f["path"]).suffix.lower() not in DOC_EXTENSIONS
    ]
    non_test_code_files = [f for f in non_doc_files if not is_test_path(f["path"])]

    has_security = False
    has_sql = False
    has_concurrency = False
    has_silent_fail = False
    has_frontend = False
    lang_counts: Dict[str, int] = {}

    for f in changed_files:
        p = f["path"]
        ext = Path(p).suffix.lower()
        name_low = Path(p).name.lower()
        if SECURITY_PATH_RE.search(p):
            has_security = True
            bump(3, f"security/CI boundary path changed: {p}")
        if SQL_PATH_RE.search(p):
            has_sql = True
            bump(2, f"data/migration path changed: {p}")
        if name_low in DEPENDENCY_FILES:
            bump(2, f"dependency manifest/lockfile changed: {p}")
        if ext in FRONTEND_EXTS:
            has_frontend = True
        lang = EXT_TO_LANG.get(ext)
        if lang in ("typescript", "python", "go", "rust"):
            lang_counts[lang] = lang_counts.get(lang, 0) + f["added"] + f["deleted"] + 1

    # Inspect diff lines (capped to prevent huge diff slowdown)
    for raw_line in diff_text.splitlines()[:5000]:
        line = raw_line[:500]
        if REMOVED_GUARD_RE.search(line):
            has_security = True
            bump(3, "removed auth/validation guard detected in diff")
        if line.startswith("+") and not line.startswith("+++"):
            if SECURITY_DIFF_KW_RE.search(line):
                has_security = True
                bump(2, "security-sensitive API/keyword in added lines")
            if SQL_DIFF_KW_RE.search(line):
                has_sql = True
                if re.search(r"\b(?:DROP\s+TABLE|ALTER\s+TABLE)\b", line, re.IGNORECASE):
                    bump(3, "destructive/locking SQL DDL in diff")
                else:
                    bump(2, "SQL query/transaction statement in diff")
            if CONCURRENCY_KW_RE.search(line):
                has_concurrency = True
                bump(2, "concurrency/async/state/timing keyword in diff")
            if SILENT_FAIL_KW_RE.search(line):
                has_silent_fail = True

    if callers:
        bump(2, f"changed symbols referenced by {len(callers)} external 1-hop caller(s)")
    if len(changed_files) >= 15 or total_lines >= 600:
        bump(2, f"large blast radius ({len(changed_files)} files, {total_lines} lines)")
    elif non_test_code_files and tier_score == 0:
        bump(1, "source code behavior changed")
    elif not non_doc_files:
        reasons.append("documentation-only change")
    elif not non_test_code_files:
        reasons.append("tests-only change")

    tier_map = {0: "LOW", 1: "MEDIUM", 2: "HIGH", 3: "CRITICAL"}
    risk_tier = tier_map[tier_score]

    # Route up to 4 most relevant references (priority ordered)
    refs: List[str] = []

    def add_ref(ref_path: str) -> None:
        if ref_path not in refs and len(refs) < 4:
            refs.append(ref_path)

    if has_security:
        add_ref("references/security-boundaries.md")
    if has_sql:
        add_ref("references/data-sql-migrations.md")
    if has_concurrency:
        add_ref("references/concurrency-state.md")
    if has_silent_fail:
        add_ref("references/silent-failures.md")
    if has_frontend:
        add_ref("references/frontend-ui-a11y.md")

    # Fill remaining slots with top changed language trap guides
    for lang, _weight in sorted(lang_counts.items(), key=lambda kv: kv[1], reverse=True):
        add_ref(f"references/lang/{lang}.md")

    return risk_tier, reasons[:8], refs[:4]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DiffProof deterministic pre-triage (read-only, stdlib only)."
    )
    parser.add_argument("--repo", default=".", help="Path to target git repository (default: .)")
    parser.add_argument(
        "--mode",
        choices=("worktree", "commits"),
        default="worktree",
        help="Review target mode (default: worktree)",
    )
    parser.add_argument("--base", default=None, help="Base git ref (commits mode)")
    parser.add_argument("--head", default=None, help="Head git ref (commits mode, default: HEAD)")
    parser.add_argument(
        "--max-callers", type=int, default=40, help="Max total 1-hop callers (default: 40)"
    )
    parser.add_argument(
        "--max-symbols", type=int, default=25, help="Max extracted symbols (default: 25)"
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    repo = os.path.realpath(args.repo)
    if not os.path.isdir(repo):
        print(json.dumps({"error": f"Repository directory not found: {args.repo}"}), file=sys.stderr)
        return 1

    git_check = run_git(repo, ["rev-parse", "--is-inside-work-tree"], check=False)
    if git_check.returncode != 0:
        print(json.dumps({"error": f"Not a git repository: {args.repo}"}), file=sys.stderr)
        return 1

    try:
        resolved_base, resolved_head, changed_files, diff_text = collect_changes(
            repo, args.mode, args.base, args.head
        )
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    snapshot_sha = compute_snapshot_sha(
        repo, args.mode, resolved_base, resolved_head, changed_files, diff_text
    )
    changed_symbols = extract_changed_symbols(diff_text, max_symbols=max(1, args.max_symbols))
    callers_1hop = find_callers_1hop(repo, changed_symbols, max_total=max(0, args.max_callers))
    related_tests = find_related_tests(repo, changed_files, callers_1hop)
    detected_linters = detect_linters(repo)
    risk_tier, risk_reasons, recommended_references = assess_risk_and_references(
        changed_files, diff_text, callers_1hop
    )

    output = {
        "mode": args.mode,
        "base": resolved_base,
        "head": resolved_head,
        "snapshot_sha": snapshot_sha,
        "empty": len(changed_files) == 0,
        "risk_tier": risk_tier,
        "risk_reasons": risk_reasons,
        "changed_files": changed_files,
        "changed_symbols": changed_symbols,
        "callers_1hop": callers_1hop,
        "related_tests": related_tests,
        "detected_linters": detected_linters,
        "recommended_references": recommended_references,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
