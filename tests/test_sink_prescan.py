#!/usr/bin/env python3
"""Unit tests for skills/diffproof/scripts/sink_prescan.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "skills" / "diffproof" / "scripts" / "sink_prescan.py"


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


def run_prescan(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        shell=False,
    )


class TestSinkPrescan(unittest.TestCase):
    def test_detects_all_sink_categories_and_removed_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            app = repo / "app.py"
            app.write_text(
                "def endpoint(req):\n"
                "    require_auth(req)\n"
                "    return 'ok'\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            # Introduce risky sinks and remove require_auth
            app.write_text(
                "import os, pickle, subprocess, yaml\n"
                "def endpoint(req, uid, payload):\n"
                "    subprocess.run('ls ' + uid, shell=True)\n"
                "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
                "    html = mark_safe(uid)\n"
                "    api_key = 'sk-AbCdEfGhIjKlMnOpQrStUvWxYz1234'\n"
                "    p = os.path.join('/data', req.path)\n"
                "    obj = pickle.loads(payload)\n"
                "    safe = yaml.load(payload, Loader=yaml.SafeLoader)\n"
                "    try:\n"
                "        return q, html, api_key, p, obj, safe\n"
                "    except Exception:\n"
                "        pass\n",
                encoding="utf-8",
            )

            proc = run_prescan(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(
                data["disclaimer"],
                "pre-scan only: filters, never decides; zero hits does NOT mean bug-free",
            )
            cats = {h["category"] for h in data["hits"]}
            for expected in (
                "shell_exec",
                "sql_concat",
                "xss_html",
                "secret_literal",
                "silent_catch",
                "removed_guard",
                "path_traversal",
                "unsafe_deserialize",
            ):
                self.assertIn(expected, cats, f"Missing category {expected} in {data['hits']}")

            # SafeLoader yaml.load must not produce an extra unsafe_deserialize hit
            deser_hits = [h for h in data["hits"] if h["category"] == "unsafe_deserialize"]
            self.assertEqual(len(deser_hits), 1)
            self.assertIn("pickle.loads", deser_hits[0]["snippet"])

    def test_commits_mode_and_placeholder_secret_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            cfg = repo / "cfg.py"
            cfg.write_text("x = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c1")
            c1 = git(repo, "rev-parse", "HEAD")

            cfg.write_text(
                "api_key = 'example_placeholder_value_123456'\n"
                "x = 2\n",
                encoding="utf-8",
            )
            (repo / "README.md").write_text(
                "Avoid `subprocess.run(cmd, shell=True)` and `eval(x)`.\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c2")
            c2 = git(repo, "rev-parse", "HEAD")

            proc = run_prescan(repo, "--mode", "commits", "--base", c1, "--head", c2)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["hit_count"], 0)

    def test_long_line_redos_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "init.txt").write_text("ok\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            # Huge 60,000 char line with sink hidden past 500 chars
            long_line = "SELECT " + ("a" * 60000) + " + user_id\n"
            (repo / "huge.py").write_text(long_line, encoding="utf-8")

            t0 = time.monotonic()
            proc = run_prescan(repo, "--mode", "worktree", "--max-line-len", "500")
            elapsed = time.monotonic() - t0
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertLess(elapsed, 2.0)
            data = json.loads(proc.stdout)
            # Truncation cap prevents scanning past 500 chars
            self.assertEqual(data["hit_count"], 0)

    def test_rejects_option_injection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "c1")

            proc = run_prescan(repo, "--mode", "commits", "--base=--evil", "--head=HEAD")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Invalid base ref", proc.stderr)


if __name__ == "__main__":
    unittest.main()
