#!/usr/bin/env python3
"""Unit tests for skills/diffproof/scripts/verify_report.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "skills" / "diffproof" / "scripts" / "verify_report.py"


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


def run_verify(
    repo: Path, report_text: str, *args: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), *args, "--report-stdin"],
        input=report_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        shell=False,
    )


class TestVerifyReport(unittest.TestCase):
    def test_valid_citations_and_ignores_urls_and_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text(
                "\n".join(f"line_{i} = {i}" for i in range(1, 26)) + "\n",
                encoding="utf-8",
            )
            (repo / "README.md").write_text("# Title\n\nBody\n", encoding="utf-8")

            report = (
                "Reviewed at 10:45 UTC against https://example.com:8080/src/fake.py:999\n"
                "Also ignore http://localhost:3000 and file:///etc/passwd:1\n"
                "- **Location:** `src/app.py:L1-L10`\n"
                "- Secondary: src/app.py:12-25 and `README.md:L1` and `README.md:3`\n"
                "```python\n"
                "# code block example ignored: ghost/missing.py:999\n"
                "```\n"
            )
            proc = run_verify(repo, report, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["checked_count"], 4)
            self.assertEqual(data["valid_count"], 4)
            self.assertEqual(data["errors"], [])

    def test_hallucinated_file_and_out_of_range_lines_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "a.py").write_text("x = 1\ny = 2\n", encoding="utf-8")

            report = (
                "- Valid: `a.py:L1-L2`\n"
                "- Out of range: `a.py:L1-L99`\n"
                "- Inverted: `a.py:L2-L1`\n"
                "- Missing: `src/ghost.py:L5`\n"
            )
            proc = run_verify(repo, report, "--mode", "worktree")
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertFalse(data["ok"])
            self.assertEqual(data["valid_count"], 1)
            reasons = {e["reason"] for e in data["errors"]}
            self.assertIn("line_out_of_range", reasons)
            self.assertIn("file_not_found", reasons)

    def test_path_traversal_and_symlink_escape_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_path = Path(outer)
            secret = outer_path / "outside_secret.txt"
            secret.write_text("top secret\nline 2\n", encoding="utf-8")

            repo = outer_path / "repo"
            repo.mkdir()
            init_temp_repo(repo)
            (repo / "ok.py").write_text("a = 1\n", encoding="utf-8")
            os.symlink(str(secret), str(repo / "escape_link.txt"))

            report = (
                "- Traversal: `../outside_secret.txt:L1`\n"
                "- Deep traversal: `../../etc/passwd:L1`\n"
                "- Absolute: `/etc/passwd:L1`\n"
                "- Symlink escape: `escape_link.txt:L1`\n"
                "- Option injection: `-evil/file.py:L1`\n"
            )
            proc = run_verify(repo, report, "--mode", "worktree")
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertFalse(data["ok"])
            self.assertEqual(data["valid_count"], 0)
            self.assertEqual(len(data["errors"]), 5)
            for err in data["errors"]:
                self.assertIn(err["reason"], ("path_outside_repo", "option_injection_path"))

    def test_commits_mode_checks_historical_snapshot_and_rejects_bad_head(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            f = repo / "mod.py"
            f.write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c1")
            c1 = git(repo, "rev-parse", "HEAD")

            # Shrink file in working tree & second commit
            f.write_text("a = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c2")
            c2 = git(repo, "rev-parse", "HEAD")

            report = "- Citation: `mod.py:L1-L3`\n"
            # Valid at c1
            p1 = run_verify(repo, report, "--mode", "commits", "--head", c1)
            self.assertEqual(p1.returncode, 0, p1.stdout)
            # Out of range at c2
            p2 = run_verify(repo, report, "--mode", "commits", "--head", c2)
            self.assertEqual(p2.returncode, 1)

            # Option injection on --head rejected (both = syntax reaching validate_git_ref and space syntax)
            p_bad_eq = run_verify(repo, report, "--mode", "commits", "--head=--evil")
            self.assertEqual(p_bad_eq.returncode, 1)
            self.assertIn("Invalid head ref", p_bad_eq.stderr)
            p_bad_sp = run_verify(repo, report, "--mode", "commits", "--head", "--evil")
            self.assertNotEqual(p_bad_sp.returncode, 0)


if __name__ == "__main__":
    unittest.main()
