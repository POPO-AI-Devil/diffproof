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
    def test_valid_citations_hash_en_dash_and_spaced_filenames(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text(
                "\n".join(f"line_{i} = {i}" for i in range(1, 26)) + "\n",
                encoding="utf-8",
            )
            (repo / "my file.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
            (repo / "README.md").write_text("# Title\n\nBody\n", encoding="utf-8")

            report = (
                "Reviewed at 10:45 UTC against https://example.com:8080/src/fake.py:999\n"
                "Also ignore http://localhost:3000, 127.0.0.1:8080, 169.254.169.254:80, and file:///etc/passwd:1\n"
                "- **Location:** `src/app.py:L1-L10`\n"
                "- En-dash & hash: `src/app.py#L2\u2013L20` and src/app.py#L12-L25\n"
                "- Spaced backticked: `my file.py:3`\n"
                "- Spaced plain: see my file.py:2\n"
                "- Root: `README.md:L1` and `README.md:3`\n"
                "```python\n"
                "# code block example ignored: ghost/missing.py:999\n"
                "```\n"
            )
            proc = run_verify(repo, report, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["ok"])
            self.assertEqual(data["checked_count"], 7)
            self.assertEqual(data["valid_count"], 7)
            self.assertEqual(data["errors"], [])

    def test_hallucinated_file_out_of_range_hash_and_en_dash_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "a.py").write_text("x = 1\ny = 2\n", encoding="utf-8")

            report = (
                "- Valid: `a.py:L1-L2`\n"
                "- Out of range hash: `a.py#L999`\n"
                "- Out of range en-dash: a.py:L1\u2013L99\n"
                "- Inverted: `a.py:L2-L1`\n"
                "- Missing: `src/ghost.py:L5`\n"
            )
            proc = run_verify(repo, report, "--mode", "worktree")
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertFalse(data["ok"])
            self.assertEqual(data["valid_count"], 1)
            self.assertEqual(len(data["errors"]), 4)
            reasons = {e["reason"] for e in data["errors"]}
            self.assertIn("line_out_of_range", reasons)
            self.assertIn("file_not_found", reasons)

    def test_findings_or_block_with_zero_citations_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")

            report = (
                "## Must-Fix (Blocking)\n"
                "### 1. Vague claim without location\n"
                "- Something looks broken.\n\n"
                "## Verdict\n"
                "Block: fix #1 first.\n"
            )
            proc = run_verify(repo, report, "--mode", "worktree")
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertFalse(data["ok"])
            self.assertEqual(data["checked_count"], 0)
            self.assertEqual(data["errors"][0]["reason"], "no_citations_in_findings_report")

    def test_path_traversal_dotgit_and_symlink_escape_blocked(self) -> None:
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
                "- Dotgit internal: `.git/HEAD:L1`\n"
                "- Option injection: `-evil/file.py:L1`\n"
            )
            proc = run_verify(repo, report, "--mode", "worktree")
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertFalse(data["ok"])
            self.assertEqual(data["valid_count"], 0)
            self.assertEqual(len(data["errors"]), 6)
            for err in data["errors"]:
                self.assertIn(err["reason"], ("path_outside_repo", "option_injection_path"))

    def test_commits_mode_checks_snapshot_blocks_symlinks_and_bad_head(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            f = repo / "mod.py"
            f.write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
            os.symlink("/etc/hosts", str(repo / "hostlink.py"))
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c1")
            c1 = git(repo, "rev-parse", "HEAD")

            f.write_text("a = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c2")
            c2 = git(repo, "rev-parse", "HEAD")

            report = "- Citation: `mod.py:L1-L3`\n"
            p1 = run_verify(repo, report, "--mode", "commits", "--head", c1)
            self.assertEqual(p1.returncode, 0, p1.stdout)
            p2 = run_verify(repo, report, "--mode", "commits", "--head", c2)
            self.assertEqual(p2.returncode, 1)

            # Tracked symlink (mode 120000) in commits mode must be rejected
            p_sym = run_verify(repo, "- Link: `hostlink.py:L1`\n", "--mode", "commits", "--head", c1)
            self.assertEqual(p_sym.returncode, 1)
            self.assertEqual(json.loads(p_sym.stdout)["errors"][0]["reason"], "symlink_not_allowed")

            # Option injection & non-commit ref on --head rejected
            p_bad_eq = run_verify(repo, report, "--mode", "commits", "--head=--evil")
            self.assertEqual(p_bad_eq.returncode, 1)
            self.assertIn("Invalid head ref", p_bad_eq.stderr)
            p_blob = run_verify(repo, report, "--mode", "commits", "--head=HEAD:mod.py")
            self.assertEqual(p_blob.returncode, 1)


if __name__ == "__main__":
    unittest.main()
