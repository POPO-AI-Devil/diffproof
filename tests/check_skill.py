#!/usr/bin/env python3
"""DiffProof CI skill integrity & security gate (Python 3.9+ stdlib only).

Checks:
1. SKILL.md size (< 15,000 bytes CI hard limit; < 12,000 bytes target)
2. agentskills.io YAML frontmatter compliance & name == parent directory name
3. Zero broken links to references/, scripts/, assets/
4. Reference length limits (domain <= 120 lines, lang <= 80 lines)
5. Stdlib-only imports & zero shell=True in scripts/ and evals/
6. Valid JSON for plugin manifests and eval suite/cases
7. Privacy hygiene (no local /Users/ paths or personal emails)
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import sys
import sysconfig
from pathlib import Path
from typing import Dict, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "diffproof"
SKILL_MD = SKILL_DIR / "SKILL.md"

MAX_SKILL_BYTES_CI = 15_000
MAX_SKILL_BYTES_TARGET = 12_000
MAX_DOMAIN_REF_LINES = 120
MAX_LANG_REF_LINES = 80

NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
INTERNAL_LINK_RE = re.compile(
    r"(?:references/[A-Za-z0-9_./-]+\.md|scripts/[A-Za-z0-9_./-]+\.py|assets/[A-Za-z0-9_./-]+\.md)"
)
LOCAL_PATH_RE = re.compile(r"/Users/[A-Za-z0-9._-]+/")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ALLOWED_EMAIL_DOMAINS = frozenset({"users.noreply.github.com", "example.com"})


def is_stdlib_module(mod_name: str) -> bool:
    """Check whether top-level module name belongs to Python stdlib (3.9+ compatible)."""
    top = mod_name.split(".")[0]
    if top in sys.builtin_module_names or top == "__future__":
        return True
    if hasattr(sys, "stdlib_module_names"):
        return top in sys.stdlib_module_names  # type: ignore[attr-defined]

    # Python 3.9 fallback: verify spec origin lies under stdlib paths (not site-packages)
    spec = importlib.util.find_spec(top)
    if spec is None:
        return False
    origin = spec.origin
    if origin in (None, "built-in", "frozen"):
        return True
    origin_real = os.path.realpath(origin)
    if "site-packages" in origin_real or "dist-packages" in origin_real:
        return False
    paths = sysconfig.get_paths()
    stdlib_roots = [
        os.path.realpath(p)
        for p in (paths.get("stdlib"), paths.get("platstdlib"))
        if p
    ]
    for root in stdlib_roots:
        try:
            if os.path.commonpath([root, origin_real]) == root:
                return True
        except ValueError:
            continue
    return False


def parse_simple_frontmatter(text: str) -> Tuple[Dict[str, object], str]:
    """Parse minimal agentskills.io YAML frontmatter using stdlib only."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("SKILL.md must begin with '---' YAML frontmatter")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("SKILL.md frontmatter is missing closing '---'")

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :])

    data: Dict[str, object] = {}
    i = 0
    while i < len(fm_lines):
        line = fm_lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if ":" not in line:
            raise ValueError(f"Malformed frontmatter line: {line}")
        key, raw_val = line.split(":", 1)
        key = key.strip()
        val = raw_val.strip()

        if val in (">-", ">", "|", "|-"):
            folded: List[str] = []
            i += 1
            while i < len(fm_lines) and (fm_lines[i].startswith("  ") or not fm_lines[i].strip()):
                folded.append(fm_lines[i].strip())
                i += 1
            data[key] = " ".join(part for part in folded if part)
            continue

        if val == "":
            nested: Dict[str, str] = {}
            i += 1
            while i < len(fm_lines) and fm_lines[i].startswith("  "):
                sub = fm_lines[i].strip()
                if ":" in sub:
                    sk, sv = sub.split(":", 1)
                    nested[sk.strip()] = sv.strip().strip('"').strip("'")
                i += 1
            data[key] = nested
            continue

        data[key] = val.strip('"').strip("'")
        i += 1

    return data, body


def check_python_file_security(py_file: Path, errors: List[str]) -> None:
    src = py_file.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(py_file))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if not is_stdlib_module(alias.name):
                    errors.append(
                        f"Non-stdlib import '{alias.name}' in {py_file.relative_to(REPO_ROOT)}"
                    )
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0 or not node.module:
                errors.append(
                    f"Relative import not allowed in {py_file.relative_to(REPO_ROOT)}"
                )
            elif not is_stdlib_module(node.module):
                errors.append(
                    f"Non-stdlib import '{node.module}' in {py_file.relative_to(REPO_ROOT)}"
                )
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    errors.append(
                        f"Forbidden shell=True in {py_file.relative_to(REPO_ROOT)}:{node.lineno}"
                    )


def main() -> int:
    errors: List[str] = []

    # 1. SKILL.md size & frontmatter
    if not SKILL_MD.is_file():
        print("FAIL: skills/diffproof/SKILL.md not found", file=sys.stderr)
        return 1

    skill_bytes = SKILL_MD.read_bytes()
    skill_text = skill_bytes.decode("utf-8")
    if len(skill_bytes) >= MAX_SKILL_BYTES_CI:
        errors.append(
            f"SKILL.md is {len(skill_bytes)} bytes (>= {MAX_SKILL_BYTES_CI} CI limit)"
        )
    if len(skill_bytes) >= MAX_SKILL_BYTES_TARGET:
        errors.append(
            f"SKILL.md is {len(skill_bytes)} bytes (>= {MAX_SKILL_BYTES_TARGET} target limit)"
        )

    try:
        fm, body = parse_simple_frontmatter(skill_text)
    except ValueError as exc:
        errors.append(str(exc))
        fm, body = {}, ""

    name = fm.get("name")
    if not isinstance(name, str) or not (1 <= len(name) <= 64) or not NAME_RE.match(name):
        errors.append(f"Invalid frontmatter 'name': {name!r}")
    elif name != SKILL_DIR.name:
        errors.append(f"Frontmatter name {name!r} != directory name {SKILL_DIR.name!r}")

    desc = fm.get("description")
    if not isinstance(desc, str) or not (1 <= len(desc) <= 1024):
        errors.append("Frontmatter 'description' must be 1-1024 chars")

    compat = fm.get("compatibility")
    if compat is not None and (not isinstance(compat, str) or len(compat) > 500):
        errors.append("Frontmatter 'compatibility' must be <= 500 chars")

    if not fm.get("license"):
        errors.append("Frontmatter 'license' is required")

    metadata = fm.get("metadata")
    if not isinstance(metadata, dict) or not metadata.get("version"):
        errors.append("Frontmatter 'metadata.version' is required")

    # 2. Zero broken links in SKILL.md & diff_triage.py
    link_sources = [SKILL_MD, SKILL_DIR / "scripts" / "diff_triage.py"]
    checked_links: Set[str] = set()
    for src_path in link_sources:
        content = src_path.read_text(encoding="utf-8")
        for rel_link in INTERNAL_LINK_RE.findall(content):
            if "<" in rel_link or "{" in rel_link:
                continue
            checked_links.add(rel_link)
            target = SKILL_DIR / rel_link
            if not target.is_file():
                errors.append(
                    f"Broken link '{rel_link}' referenced in {src_path.relative_to(REPO_ROOT)}"
                )

    # 3. Reference length limits
    ref_dir = SKILL_DIR / "references"
    for md in sorted(ref_dir.glob("*.md")):
        line_count = len(md.read_text(encoding="utf-8").splitlines())
        if line_count > MAX_DOMAIN_REF_LINES:
            errors.append(
                f"{md.relative_to(REPO_ROOT)} has {line_count} lines (limit <= {MAX_DOMAIN_REF_LINES})"
            )

    lang_dir = ref_dir / "lang"
    for md in sorted(lang_dir.glob("*.md")):
        line_count = len(md.read_text(encoding="utf-8").splitlines())
        if line_count > MAX_LANG_REF_LINES:
            errors.append(
                f"{md.relative_to(REPO_ROOT)} has {line_count} lines (limit <= {MAX_LANG_REF_LINES})"
            )

    # 4. Scripts & evals stdlib-only + no shell=True
    for py_dir in (SKILL_DIR / "scripts", REPO_ROOT / "evals"):
        for py_file in sorted(py_dir.glob("*.py")):
            check_python_file_security(py_file, errors)

    # 5. JSON manifests & eval suite integrity
    json_files = [
        REPO_ROOT / ".claude-plugin" / "marketplace.json",
        REPO_ROOT / ".claude-plugin" / "plugin.json",
        REPO_ROOT / ".agents" / "plugins" / "marketplace.json",
        REPO_ROOT / "evals" / "SUITE.json",
    ]
    parsed_suite = None
    for jf in json_files:
        if not jf.is_file():
            errors.append(f"Missing required JSON manifest: {jf.relative_to(REPO_ROOT)}")
            continue
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
            if jf.name == "SUITE.json":
                parsed_suite = data
        except ValueError as exc:
            errors.append(f"Invalid JSON in {jf.relative_to(REPO_ROOT)}: {exc}")

    if isinstance(parsed_suite, dict):
        cases = parsed_suite.get("cases", [])
        if not cases:
            errors.append("evals/SUITE.json has no cases")
        for case in cases:
            cdir = REPO_ROOT / case["path"]
            for req in ("meta.json", "diff.patch", "target_check.json"):
                if not (cdir / req).is_file():
                    errors.append(f"Missing {req} in {case['path']}")
            if not (cdir / "snapshot").is_dir():
                errors.append(f"Missing snapshot/ dir in {case['path']}")
            for jname in ("meta.json", "target_check.json"):
                jpath = cdir / jname
                if jpath.is_file():
                    try:
                        json.loads(jpath.read_text(encoding="utf-8"))
                    except ValueError as exc:
                        errors.append(f"Invalid JSON in {jpath.relative_to(REPO_ROOT)}: {exc}")

    # 6. Privacy hygiene across repo text files
    text_exts = {".md", ".py", ".json", ".yml", ".yaml", ".ts", ".js", ".patch", ".txt"}
    for path in sorted(REPO_ROOT.rglob("*")):
        if ".git" in path.parts or not path.is_file():
            continue
        if path.suffix.lower() not in text_exts:
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        if LOCAL_PATH_RE.search(content):
            errors.append(f"Local machine path detected in {path.relative_to(REPO_ROOT)}")
        for email in EMAIL_RE.findall(content):
            domain = email.rsplit("@", 1)[1].lower()
            if domain not in ALLOWED_EMAIL_DOMAINS:
                errors.append(
                    f"Personal/non-allowed email '{email}' in {path.relative_to(REPO_ROOT)}"
                )

    if errors:
        print("DiffProof skill check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "skill_bytes": len(skill_bytes),
                "skill_lines": len(skill_text.splitlines()),
                "checked_links": len(checked_links),
                "domain_refs": len(list(ref_dir.glob("*.md"))),
                "lang_refs": len(list(lang_dir.glob("*.md"))),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
