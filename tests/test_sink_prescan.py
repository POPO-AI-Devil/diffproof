#!/usr/bin/env python3
"""Unit tests for skills/diffproof/scripts/sink_prescan.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Dict, Optional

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


def run_prescan(
    repo: Path, *args: str, env: Optional[Dict[str, str]] = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--repo", str(repo), *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        shell=False,
    )


class TestSinkPrescan(unittest.TestCase):
    def test_detects_all_sink_categories_removed_guard_and_redacts_secrets(self) -> None:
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

            secret_val = "sk-AbCdEfGhIjKlMnOpQrStUvWxYz1234"
            app.write_text(
                "import os, pickle, subprocess, yaml\n"
                "def endpoint(req, uid, payload):\n"
                "    subprocess.run('ls ' + uid, shell=True)\n"
                "    q = f'SELECT * FROM users WHERE id = {uid}'\n"
                "    html = mark_safe(uid)\n"
                f"    api_key = '{secret_val}'\n"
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
            self.assertFalse(data["degraded"])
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

            # Secret literal MUST be redacted in output snippet (never echo full secret)
            secret_hits = [h for h in data["hits"] if h["category"] == "secret_literal"]
            self.assertEqual(len(secret_hits), 1)
            self.assertIn("****", secret_hits[0]["snippet"])
            self.assertNotIn(secret_val, proc.stdout)

            # Inline secret inside a non-secret_literal sink (e.g. shell_exec) is ALSO redacted
            inline_tok = "ghp_ZzYyXxWwVvUuTtSsRrQqPpOoNnMm1234"
            (repo / "cmd.py").write_text(
                f"import os\nos.system('curl -H {inline_tok} ' + req.url)\n",
                encoding="utf-8",
            )
            proc_inline = run_prescan(repo, "--mode", "worktree")
            self.assertEqual(proc_inline.returncode, 0, proc_inline.stderr)
            self.assertNotIn(inline_tok, proc_inline.stdout)

            # SafeLoader yaml.load must not produce an extra unsafe_deserialize hit
            deser_hits = [h for h in data["hits"] if h["category"] == "unsafe_deserialize"]
            self.assertEqual(len(deser_hits), 1)
            self.assertIn("pickle.loads", deser_hits[0]["snippet"])

    def test_immune_to_external_git_diff_and_color_configs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            app = repo / "app.py"
            app.write_text("def handle(req):\n    require_auth(req)\n    return 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            git(repo, "config", "diff.noprefix", "true")
            git(repo, "config", "diff.mnemonicPrefix", "true")
            git(repo, "config", "color.diff", "always")
            git(repo, "config", "color.ui", "always")
            git(repo, "config", "diff.external", "/usr/bin/false")

            app.write_text("import os\ndef handle(req):\n    os.system(req.cmd)\n    return 1\n", encoding="utf-8")
            env = dict(os.environ)
            env["GIT_EXTERNAL_DIFF"] = "/usr/bin/false"

            proc = run_prescan(repo, "--mode", "worktree", env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["degraded"])
            self.assertEqual(data["scanned_files"], 1)
            cats = {h["category"] for h in data["hits"]}
            self.assertIn("shell_exec", cats)
            self.assertIn("removed_guard", cats)

    def test_whole_file_deletion_catches_removed_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "mw").mkdir()
            (repo / "mw" / "guard.py").write_text(
                "def require_auth(req):\n    if not req.user:\n        raise PermissionError('no')\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            git(repo, "rm", "mw/guard.py")
            proc = run_prescan(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["degraded"])
            self.assertEqual(data["scanned_files"], 1)
            cats = {h["category"] for h in data["hits"]}
            self.assertIn("removed_guard", cats)
            self.assertEqual(data["hits"][0]["file"], "mw/guard.py")

    def test_untracked_symlink_outside_repo_not_read_or_leaked(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_p = Path(outer)
            outside = outer_p / "creds.py"
            outside.write_text("api_key = 'Zq9Lm2Pv8Rt4Wx7Yk3Nb'\n", encoding="utf-8")

            repo = outer_p / "repo"
            repo.mkdir()
            init_temp_repo(repo)
            (repo / "base.py").write_text("x = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            os.symlink(str(outside), str(repo / "leaked.py"))
            proc = run_prescan(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["hit_count"], 0)
            self.assertNotIn("Zq9Lm2Pv8Rt4Wx7Yk3Nb", proc.stdout)

    def test_merge_base_in_commits_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "base.py").write_text("x = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")
            main_branch = git(repo, "branch", "--show-current")

            git(repo, "checkout", "-b", "feat")
            (repo / "feat.py").write_text("y = 2\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "feat")

            # Main adds an auth file after feat branched off
            git(repo, "checkout", main_branch)
            (repo / "main_auth.py").write_text("def require_auth(r):\n    pass\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "main auth")

            proc = run_prescan(
                repo, "--mode", "commits", "--base", main_branch, "--head", "feat", "--merge-base"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            # Without --merge-base, main_auth.py would look deleted and falsely trigger removed_guard
            self.assertEqual(data["hit_count"], 0)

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

    def test_long_line_redos_protection_and_scan_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "init.txt").write_text("ok\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            long_line = "SELECT " + ("a" * 60000) + " + user_id\n"
            (repo / "huge.py").write_text(long_line, encoding="utf-8")

            t0 = time.monotonic()
            proc = run_prescan(repo, "--mode", "worktree", "--max-line-len", "500")
            elapsed = time.monotonic() - t0
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertLess(elapsed, 2.0)
            data = json.loads(proc.stdout)
            self.assertEqual(data["hit_count"], 0)

            (repo / "many.py").write_text("\n".join(f"v{i} = {i}" for i in range(30)) + "\n", encoding="utf-8")
            proc_t = run_prescan(repo, "--mode", "worktree", "--max-scan-lines", "5")
            self.assertEqual(proc_t.returncode, 0, proc_t.stderr)
            self.assertTrue(json.loads(proc_t.stdout)["truncated"])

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
