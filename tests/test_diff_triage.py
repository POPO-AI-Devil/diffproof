#!/usr/bin/env python3
"""Unit tests for skills/diffproof/scripts/diff_triage.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "skills" / "diffproof" / "scripts" / "diff_triage.py"


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
        shell=False,
    )
    return proc.stdout.strip()


def init_temp_repo(tmp: Path) -> Path:
    git(tmp, "init")
    git(tmp, "config", "user.name", "Test Bot")
    git(tmp, "config", "user.email", "test@example.com")
    return tmp


def run_triage(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        shell=False,
    )


class TestDiffTriage(unittest.TestCase):
    def test_empty_diff_clean_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            proc = run_triage(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["empty"])
            self.assertEqual(data["risk_tier"], "LOW")
            self.assertEqual(data["changed_files"], [])
            self.assertEqual(len(data["snapshot_sha"]), 64)

    def test_unborn_head_initial_untracked_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "app.py").write_text("def compute_tax(x):\n    return x * 0.1\n", encoding="utf-8")

            proc = run_triage(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["empty"])
            self.assertEqual(len(data["changed_files"]), 1)
            self.assertEqual(data["changed_files"][0]["status"], "U")
            self.assertEqual(data["changed_files"][0]["added"], 2)

    def test_callers_related_tests_linters_and_routing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "ruff.toml").write_text("line-length = 100\n", encoding="utf-8")
            (repo / "tsconfig.json").write_text("{}\n", encoding="utf-8")
            (repo / "src" / "auth_service.py").write_text(
                "def verify_session(tok):\n    return tok == 'ok'\n",
                encoding="utf-8",
            )
            (repo / "src" / "handler.py").write_text(
                "from src.auth_service import verify_session\n\n"
                "def handle_req(tok):\n    return verify_session(tok)\n",
                encoding="utf-8",
            )
            (repo / "tests" / "test_auth_service.py").write_text(
                "from src.auth_service import verify_session\n\n"
                "def test_ok():\n    assert verify_session('ok')\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            # Modify auth_service.py in worktree
            (repo / "src" / "auth_service.py").write_text(
                "def verify_session(tok, strict=False):\n    return bool(tok)\n",
                encoding="utf-8",
            )
            before_status = git(repo, "status", "--porcelain")

            proc = run_triage(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)

            # Strictly read-only
            self.assertEqual(git(repo, "status", "--porcelain"), before_status)

            self.assertEqual(data["risk_tier"], "CRITICAL")
            self.assertIn("ruff", data["detected_linters"])
            self.assertIn("typescript", data["detected_linters"])
            self.assertIn("references/security-boundaries.md", data["recommended_references"])
            self.assertLessEqual(len(data["recommended_references"]), 4)

            syms = {s["symbol"] for s in data["changed_symbols"]}
            self.assertIn("verify_session", syms)
            caller_files = {c["file"] for c in data["callers_1hop"]}
            self.assertIn("src/handler.py", caller_files)
            self.assertIn("tests/test_auth_service.py", data["related_tests"])

    def test_spaces_and_unicode_filenames_and_commits_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            sub = repo / "src" / "中文 模块"
            sub.mkdir(parents=True)
            f = sub / "order service.py"
            f.write_text("def calc_price(n):\n    return n\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c1")
            c1 = git(repo, "rev-parse", "HEAD")

            f.write_text("def calc_price(n):\n    return n * 2\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c2")
            c2 = git(repo, "rev-parse", "HEAD")

            proc = run_triage(repo, "--mode", "commits", "--base", c1, "--head", c2)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(len(data["changed_files"]), 1)
            self.assertEqual(data["changed_files"][0]["path"], "src/中文 模块/order service.py")
            self.assertEqual(data["changed_files"][0]["added"], 1)
            self.assertEqual(data["changed_files"][0]["deleted"], 1)

            # Deterministic snapshot_sha
            proc2 = run_triage(repo, "--mode", "commits", "--base", c1, "--head", c2)
            self.assertEqual(data["snapshot_sha"], json.loads(proc2.stdout)["snapshot_sha"])

    def test_rejects_git_option_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c1")

            for bad_ref in ("-evil", "--output=/tmp/pwn", "HEAD..HEAD", "HEAD\n--stat"):
                proc = run_triage(repo, "--mode", "commits", f"--base={bad_ref}", "--head=HEAD")
                self.assertEqual(proc.returncode, 1)
                self.assertIn("Invalid base ref", proc.stderr)
                proc_h = run_triage(repo, "--mode", "commits", "--base=HEAD", f"--head={bad_ref}")
                self.assertEqual(proc_h.returncode, 1)
                self.assertIn("Invalid head ref", proc_h.stderr)


if __name__ == "__main__":
    unittest.main()
