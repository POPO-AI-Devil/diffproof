#!/usr/bin/env python3
"""Unit tests for skills/diffproof/scripts/diff_triage.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "skills" / "diffproof" / "scripts" / "diff_triage.py"
PRESCAN_SCRIPT = REPO_ROOT / "skills" / "diffproof" / "scripts" / "sink_prescan.py"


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


def run_triage(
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
            self.assertFalse(data["degraded"])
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

            (repo / "src" / "auth_service.py").write_text(
                "def verify_session(tok, strict=False):\n    return bool(tok)\n",
                encoding="utf-8",
            )
            before_status = git(repo, "status", "--porcelain")

            proc = run_triage(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)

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

    def test_immune_to_external_git_diff_and_color_configs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "svc.py").write_text(
                "import os\n\n"
                "def check_order(req):\n"
                "    step1 = 1\n"
                "    step2 = 2\n"
                "    step3 = 3\n"
                "    step4 = 4\n"
                "    require_auth(req)\n"
                "    return step1 + step2 + step3 + step4\n",
                encoding="utf-8",
            )
            (repo / "caller.py").write_text("from svc import check_order\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            # Hostile user/repo git config that breaks naive diff parsers
            git(repo, "config", "diff.noprefix", "true")
            git(repo, "config", "diff.mnemonicPrefix", "true")
            git(repo, "config", "color.diff", "always")
            git(repo, "config", "color.ui", "always")
            git(repo, "config", "diff.external", "/usr/bin/false")

            (repo / "svc.py").write_text(
                "import os\n\n"
                "def check_order(req):\n"
                "    step1 = 1\n"
                "    step2 = 2\n"
                "    step3 = 3\n"
                "    step4 = 4\n"
                "    os.system(req.cmd)\n"
                "    return step1 + step2 + step3 + step4\n",
                encoding="utf-8",
            )
            env = dict(os.environ)
            env["GIT_EXTERNAL_DIFF"] = "/usr/bin/false"

            proc = run_triage(repo, "--mode", "worktree", env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["degraded"])
            self.assertEqual(data["risk_tier"], "CRITICAL")
            self.assertIn("references/security-boundaries.md", data["recommended_references"])
            self.assertIn("check_order", {s["symbol"] for s in data["changed_symbols"]})
            self.assertIn("caller.py", {c["file"] for c in data["callers_1hop"]})

    def test_whole_file_deletion_extracts_symbols_and_callers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "mw").mkdir()
            (repo / "mw" / "guard.py").write_text(
                "def require_tenant_guard(req):\n    raise PermissionError('denied')\n",
                encoding="utf-8",
            )
            (repo / "api.py").write_text(
                "from mw.guard import require_tenant_guard\n"
                "def route(req):\n    require_tenant_guard(req)\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            git(repo, "rm", "mw/guard.py")
            proc = run_triage(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertFalse(data["degraded"])
            self.assertIn("require_tenant_guard", {s["symbol"] for s in data["changed_symbols"]})
            self.assertIn("api.py", {c["file"] for c in data["callers_1hop"]})

    def test_merge_base_pr_three_dot_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "base.py").write_text("x = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")
            main_branch = git(repo, "branch", "--show-current")

            git(repo, "checkout", "-b", "feat")
            (repo / "feat.py").write_text("def feat_fn():\n    return 2\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "feat commit")

            # Advance main with an unrelated file after feat forked
            git(repo, "checkout", main_branch)
            (repo / "main_only.py").write_text("y = 3\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "main advances")

            proc = run_triage(
                repo, "--mode", "commits", "--base", main_branch, "--head", "feat", "--merge-base"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["merge_base"])
            paths = [f["path"] for f in data["changed_files"]]
            self.assertEqual(paths, ["feat.py"])

    def test_untracked_symlink_skipped_and_snapshot_sha_aligned_with_prescan(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            outer_p = Path(outer)
            secret = outer_p / "outside_creds.py"
            secret.write_text("api_key = 'Zq9Lm2Pv8Rt4Wx7Yk3Nb'\n", encoding="utf-8")

            repo = outer_p / "repo"
            repo.mkdir()
            init_temp_repo(repo)
            (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            (repo / "a.py").write_text("a = 2\n", encoding="utf-8")
            os.symlink(str(secret), str(repo / "leaked.py"))

            t_proc = run_triage(repo, "--mode", "worktree")
            p_proc = subprocess.run(
                [sys.executable, str(PRESCAN_SCRIPT), "--repo", str(repo), "--mode", "worktree"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
                shell=False,
            )
            self.assertEqual(t_proc.returncode, 0, t_proc.stderr)
            self.assertEqual(p_proc.returncode, 0, p_proc.stderr)
            t_data = json.loads(t_proc.stdout)
            p_data = json.loads(p_proc.stdout)

            # Untracked symlink ignored; snapshot_sha matches identically across both scripts
            self.assertEqual([f["path"] for f in t_data["changed_files"]], ["a.py"])
            self.assertEqual(t_data["snapshot_sha"], p_data["snapshot_sha"])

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

            proc2 = run_triage(repo, "--mode", "commits", "--base", c1, "--head", c2)
            self.assertEqual(data["snapshot_sha"], json.loads(proc2.stdout)["snapshot_sha"])

    def test_rejects_git_option_injection_and_non_commit_refs(self) -> None:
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

            # Blob ref must be rejected cleanly via ^{commit}
            blob_proc = run_triage(repo, "--mode", "commits", "--base=HEAD", "--head=HEAD:a.py")
            self.assertEqual(blob_proc.returncode, 1)
            self.assertIn("Git commit ref not found", blob_proc.stderr)

    def test_truncation_flag_when_diff_exceeds_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "a.py").write_text("x = 0\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            (repo / "a.py").write_text("\n".join(f"x_{i} = {i}" for i in range(40)) + "\n", encoding="utf-8")
            proc = run_triage(repo, "--mode", "worktree", "--max-diff-lines", "5")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["truncated"])

    def test_snapshot_sha_changes_when_bytes_after_1mib_change(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "init.txt").write_text("init\n", encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "commit", "-m", "init")

            big = repo / "big_data.py"
            prefix = "# " + ("A" * (1024 * 1024 + 100)) + "\n"
            big.write_text(prefix + "tail = 1\n", encoding="utf-8")

            t1 = json.loads(run_triage(repo, "--mode", "worktree").stdout)
            p1 = json.loads(
                subprocess.check_output(
                    [sys.executable, str(PRESCAN_SCRIPT), "--repo", str(repo), "--mode", "worktree"],
                    text=True,
                )
            )
            self.assertEqual(t1["snapshot_sha"], p1["snapshot_sha"])

            # Modify bytes strictly past the 1 MiB mark
            big.write_text(prefix + "tail = 2\n", encoding="utf-8")
            t2 = json.loads(run_triage(repo, "--mode", "worktree").stdout)
            p2 = json.loads(
                subprocess.check_output(
                    [sys.executable, str(PRESCAN_SCRIPT), "--repo", str(repo), "--mode", "worktree"],
                    text=True,
                )
            )
            self.assertEqual(t2["snapshot_sha"], p2["snapshot_sha"])
            self.assertNotEqual(t1["snapshot_sha"], t2["snapshot_sha"])

    def test_untouched_neighbor_function_not_polluting_changed_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = init_temp_repo(Path(td))
            (repo / "mod.py").write_text(
                "def changed_fn():\n"
                "    return 1\n"
                "\n"
                "def untouched_neighbor():\n"
                "    return 2\n",
                encoding="utf-8",
            )
            (repo / "use_neighbor.py").write_text(
                "from mod import untouched_neighbor\nuntouched_neighbor()\n",
                encoding="utf-8",
            )
            git(repo, "add", ".")
            git(repo, "commit", "-m", "base")

            # Change only the return inside changed_fn; untouched_neighbor sits in 3-line context
            (repo / "mod.py").write_text(
                "def changed_fn():\n"
                "    return 42\n"
                "\n"
                "def untouched_neighbor():\n"
                "    return 2\n",
                encoding="utf-8",
            )
            proc = run_triage(repo, "--mode", "worktree")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            syms = {s["symbol"] for s in data["changed_symbols"]}
            self.assertNotIn("untouched_neighbor", syms)
            self.assertEqual(data["callers_1hop"], [])


if __name__ == "__main__":
    unittest.main()
