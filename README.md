# DiffProof

**Evidence-backed, low-noise, cross-agent Code Review Skill.**  
[中文文档 (README.zh-CN.md)](./README.zh-CN.md)

DiffProof separates deterministic grunt work (diff scoping, snapshot hashing, 1-hop caller tracing, risky sink pre-scanning, and post-review line verification) from LLM reasoning so your coding agent blocks only **proven bugs, security holes, data loss, broken caller contracts, or fix-introduced regressions**—without linter echo or hallucinated line numbers.

---

## Why DiffProof? (3 Core Differentiators)

1. **Zero-Dependency Pre-Triage + Post-Review Line Verification**  
   No MCP server, no Tree-sitter build, no third-party Python packages. Pure Python 3.9+ stdlib scripts compute a unified `snapshot_sha`, risk tier, 1-hop callers outside the diff, related tests, detected linters, and risky sink hits (with secret redaction and symlink/size guards) in `<1s`, then verify via `verify_report.py` that every cited `file:line` / `file#Lline` path exists inside the repository root, line numbers are within bounds, and finding reports cannot pass with zero citations.
2. **First-Class Post-Fix Incremental Re-Review (`Re-Review Mode`)**  
   Most review skills only handle Round 1. DiffProof ships a dedicated incremental re-review protocol (`references/re-review-protocol.md`) that tracks prior findings across 4 states (`FIXED`, `PARTIAL`, `STILL_OPEN`, `WONTFIX`), specifically hunts **regressions introduced by the fix patch** (e.g., broken boundaries, unpatched sibling callers, weakened tests), and isolates untouched legacy code to stop infinite review loops.
3. **Reproducible Four-Quadrant Eval Harness + Four-Zero Security Contract**  
   Includes a self-contained benchmark suite (`evals/`) covering cross-file contracts, removed auth guards, TOCTOU concurrency races, Round-2 partial fixes/regressions, and Clean Controls (`0 Must-Fix` gate), paired with strict read-only, zero-hook, zero-telemetry guarantees.

---

## What It Runs, Sends, and Fetches

DiffProof adheres to a strict **Four-Zero Security Contract**: **Zero external dependencies · Zero network access · Zero telemetry · Zero global hooks**.

| Component | Reads | Writes / Modifies | Network / Telemetry | External Deps |
|---|---|---|---|---|
| `skills/diffproof/SKILL.md` & `references/` | Prompt instructions & on-demand checklists (loaded 1–4 files at a time; `SKILL.md` `< 12 KB`) | None | None | None |
| `scripts/diff_triage.py` | Target git repo (`git diff`, `git ls-files`, `rg --no-config` or `git grep`, root linter configs; skips untracked symlinks, 1 MiB file cap) | None (**strictly read-only**) | None | Python 3.9+ stdlib + `git` |
| `scripts/sink_prescan.py` | Unified diff added lines & deleted guard lines (500 chars/line cap, skips untracked symlinks, redacts `secret_literal` snippets) | None (**strictly read-only**) | None | Python 3.9+ stdlib + `git` |
| `scripts/verify_report.py` | Report text + target repo files (`realpath` confined to repo root, blocks `.git` and symlinks) or `git ls-tree` / `git show <head>:<path>` | None (**strictly read-only**) | None | Python 3.9+ stdlib + `git` |
| `evals/grade_eval.py` | `evals/SUITE.json`, fixture `snapshot/` dirs, and supplied report files | None | None | Python 3.9+ stdlib |

All subprocess calls use explicit argument arrays (`shell=False`), validate refs against leading `-` option injection, and enforce repository-root path containment.

---

## Installation (40+ Coding Agents)

### 1. Universal CLI (`npx skills` — Recommended)

Works with Antigravity, Claude Code, Codex, Cursor, OpenCode, Windsurf, GitHub Copilot, and 40+ agents supporting the [agentskills.io](https://agentskills.io) standard:

```bash
# Auto-detect installed agents
npx skills add POPO-AI-Devil/diffproof

# Target specific agents or install globally (-g)
npx skills add POPO-AI-Devil/diffproof -a antigravity -g
npx skills add POPO-AI-Devil/diffproof -a claude-code
npx skills add POPO-AI-Devil/diffproof -a codex
npx skills add POPO-AI-Devil/diffproof -a cursor
```

### 2. Native Plugin Marketplaces

**Claude Code** (`.claude-plugin/marketplace.json`):

```bash
claude plugin marketplace add POPO-AI-Devil/diffproof
claude plugin install diffproof@diffproof
```

**Codex / Antigravity Plugin Marketplace** (`.agents/plugins/marketplace.json`):

```bash
codex plugin marketplace add POPO-AI-Devil/diffproof
codex plugin add diffproof@diffproof
```

### 3. Pure Git Manual Copy (No Node.js Required)

| Agent | Project-level path | Global path |
|---|---|---|
| **Antigravity** | `.agents/skills/diffproof` | `~/.gemini/config/skills/diffproof` |
| **Claude Code** | `.claude/skills/diffproof` | `~/.claude/skills/diffproof` |
| **Codex / Cursor / OpenCode** | `.agents/skills/diffproof` | `~/.agents/skills/diffproof` |

```bash
git clone --depth 1 https://github.com/POPO-AI-Devil/diffproof.git /tmp/diffproof
cp -R /tmp/diffproof/skills/diffproof .agents/skills/diffproof
```

---

## Usage Examples

### Prompting Your Agent

- **First-pass uncommitted review:**  
  `Run /diffproof on my uncommitted changes.`
- **Commit range / branch review:**  
  `Use diffproof to review main..HEAD before I open a PR.`
- **Post-fix incremental re-review:**  
  `Re-review the fix commits against prior findings #1 and #2 using diffproof.`
- **Cross-model blind second opinion:**  
  `Use diffproof cross-model mode to get an independent blind review on snapshot HEAD.`

### Running Deterministic Scripts Standalone

```bash
# 1. Pre-triage uncommitted worktree (or PR branch via --mode commits --base main --head HEAD --merge-base)
python3 skills/diffproof/scripts/diff_triage.py --repo . --mode worktree

# 2. Pre-scan added sinks & removed auth/validation guards (filters, never decides)
python3 skills/diffproof/scripts/sink_prescan.py --repo . --mode worktree

# 3. Verify every cited file:line / file#Lline path and line range in a draft review report
python3 skills/diffproof/scripts/verify_report.py --repo . --mode worktree --report-file draft.md
```

---

## Repository Layout

```text
diffproof/
├── .agents/plugins/marketplace.json
├── .claude-plugin/{marketplace.json,plugin.json}
├── .codex-plugin/plugin.json
├── skills/diffproof/
│   ├── SKILL.md                          # Lean core workflow (< 12 KB)
│   ├── scripts/                          # Zero-dep Python 3.9+ stdlib scripts
│   │   ├── diff_triage.py
│   │   ├── sink_prescan.py
│   │   └── verify_report.py
│   ├── references/                       # Progressive-disclosure domain guides (<= 120 lines each)
│   │   ├── re-review-protocol.md
│   │   ├── cross-model-protocol.md
│   │   ├── security-boundaries.md
│   │   ├── data-sql-migrations.md
│   │   ├── concurrency-state.md
│   │   ├── silent-failures.md
│   │   ├── frontend-ui-a11y.md
│   │   └── lang/{typescript,python,go,rust}.md   # <= 80 lines each
│   └── assets/{report-first-pass.md,report-re-review.md}
├── evals/                                # Reproducible four-quadrant eval harness & 6 starter cases
├── tests/                                # Skill integrity gate + script & harness unit tests
└── .github/workflows/ci.yml              # Python 3.9 & 3.12 CI matrix
```

---

## Verification & Contributing `evals/` Cases

Run the full local gate and test suite (zero dependencies):

```bash
python3 tests/check_skill.py
python3 -m unittest discover -s tests -v
```

### Contributing a New Benchmark Case

Have a real production bug that slipped past review—or a tricky clean change that triggers false positives? Contribute a sanitized fixture under `evals/cases/<case-id>/`:

1. Create `meta.json`, `diff.patch`, `snapshot/` (minimal reproducible files), `target_check.json` (and `prev_findings.json` for `re-review` cases).
2. Ensure all code and data are 100% fictional or sanitized (no secrets, personal emails, or private paths).
3. Register the case in `evals/SUITE.json` and verify with:
   ```bash
   python3 tests/check_skill.py
   python3 evals/grade_eval.py --case <case-id> --report-file <sample-report.md>
   ```

## License

[MIT](./LICENSE) © 2026 POPO-AI-Devil
