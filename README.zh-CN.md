# DiffProof

**有实证、低噪音、跨平台开源 Code Review Skill。**  
[English Documentation (README.md)](./README.md)

DiffProof 将确定性的脏活（范围采集、快照哈希、跨文件 1-hop 调用方追踪、高危 Sink 预扫描、后置行号核验）交给**零外部依赖的只读 Python 脚本**，把有限的 LLM 注意力留给基于完整上下游的因果推理与反证核验——只阻断**有实证的真实 Bug、安全漏洞、数据损坏、破坏调用方契约或修复引入的新回归**，杜绝 Linter 复读与幻觉行号。

---

## 核心差异化（3 大卖点）

1. **零依赖确定性预筛 + 后置行号核验**  
   无需 MCP 服务器、无需编译 Tree-sitter、无需安装任何第三方 Python 包。纯 Python 3.9+ 标准库脚本在 `<1 秒` 内输出统一 `snapshot_sha`、风险分级、diff 外的 1-hop 调用方、关联测试、已配置 Linter 与高危 Sink 热点（含未跟踪符号链接拦截、1 MiB 单文件上限与密钥脱敏）；出稿前由 `verify_report.py` 校验每处 `file:line` / `file#Lline` 引用路径存在、位于仓库根内且行号不越界，并拦截无引用的发现报告。
2. **一等公民：修复后增量防回归复审（`Re-Review Mode`）**  
   绝大多数开源 Review Skill 只管第一轮审查。DiffProof 原生内置增量复审协议（`references/re-review-protocol.md`），用 4 态核销旧问题（`FIXED` / `PARTIAL` / `STILL_OPEN` / `WONTFIX`，改了一半依旧阻断），**专猎修复补丁引入的新回归**（边界条件破坏、漏改同类调用方、改弱测试凑绿），并严格隔离 Out-of-Scope 存量代码防止评审死循环。
3. **可复现四象限评测基准（`evals/`）+ 四零安全契约**  
   内置覆盖跨文件契约、误删鉴权、并发 TOCTOU、二轮半修复新回归以及 Clean Control（硬要求 `0 Must-Fix`）的自包含评测框架与零依赖评分器，并严格遵守透明、只读的四零安全承诺。

---

## 安全透明表：它运行、发送和拉取什么（What It Runs, Sends, and Fetches）

DiffProof 严格遵守 **四零安全契约**：**零外部依赖 · 零网络请求 · 零遥测埋点 · 零全局 Hook**。

| 组件 | 读取内容 | 写入 / 修改 | 网络 / 遥测 | 外部依赖 |
|---|---|---|---|---|
| `skills/diffproof/SKILL.md` 与 `references/` | 审校流程与按需加载的参考文档（每次仅读 1–4 份；`SKILL.md < 12 KB`） | 无 | 无 | 无 |
| `scripts/diff_triage.py` | 目标仓库 `git diff`、`git ls-files`、`rg --no-config` 或 `git grep`、根目录 Linter 配置（跳过未跟踪 symlink，单文件上限 1 MiB） | 无（**严格只读**） | 无 | Python 3.9+ 标准库 + `git` |
| `scripts/sink_prescan.py` | Diff 新增/修改行及被删鉴权守卫行（单行截断 500 字符防 ReDoS，跳过未跟踪 symlink，`secret_literal` 脱敏输出） | 无（**严格只读**） | 无 | Python 3.9+ 标准库 + `git` |
| `scripts/verify_report.py` | 草稿报告 + 目标仓库文件（`realpath` 严格限定在仓库根内，拦截 `.git` 与 symlink）或 `git ls-tree` / `git show <head>:<path>` | 无（**严格只读**） | 无 | Python 3.9+ 标准库 + `git` |
| `evals/grade_eval.py` | `evals/SUITE.json`、夹具 `snapshot/` 目录及待评分报告文件 | 无 | 无 | Python 3.9+ 标准库 |

所有子进程均使用参数列表调用（严禁 `shell=True`），严格拒绝 `-` 开头的 Git 选项注入，并阻止 `../../` 路径穿越与符号链接越狱。

---

## 安装方式（支持 40+ 编程 Agent）

### 1. 通用一键安装（`npx skills` — 推荐）

自动兼容 Antigravity、Claude Code、Codex、Cursor、OpenCode、Windsurf、GitHub Copilot 等 40+ 遵循 [agentskills.io](https://agentskills.io) 标准的 Agent：

```bash
# 自动探测已安装的 Agent
npx skills add POPO-AI-Devil/diffproof

# 定向安装或全局安装 (-g)
npx skills add POPO-AI-Devil/diffproof -a antigravity -g
npx skills add POPO-AI-Devil/diffproof -a claude-code
npx skills add POPO-AI-Devil/diffproof -a codex
npx skills add POPO-AI-Devil/diffproof -a cursor
```

### 2. 原生插件市场安装

**Claude Code**（`.claude-plugin/marketplace.json`）：

```bash
claude plugin marketplace add POPO-AI-Devil/diffproof
claude plugin install diffproof@diffproof
```

**Codex / Antigravity 插件市场**（`.agents/plugins/marketplace.json`）：

```bash
codex plugin marketplace add POPO-AI-Devil/diffproof
codex plugin add diffproof@diffproof
```

### 3. 纯 Git 手动拷贝（无需 Node.js）

| Agent | 项目级目录 | 全局目录 |
|---|---|---|
| **Antigravity** | `.agents/skills/diffproof` | `~/.gemini/config/skills/diffproof` |
| **Claude Code** | `.claude/skills/diffproof` | `~/.claude/skills/diffproof` |
| **Codex / Cursor / OpenCode** | `.agents/skills/diffproof` | `~/.agents/skills/diffproof` |

```bash
git clone --depth 1 https://github.com/POPO-AI-Devil/diffproof.git /tmp/diffproof
cp -R /tmp/diffproof/skills/diffproof .agents/skills/diffproof
```

---

## 使用示例

### 在 Agent 中触发

- **首轮审校未提交改动**：  
  `用 /diffproof 审校当前未提交的改动。`
- **审校分支或提交区间**：  
  `使用 diffproof 审校 main..HEAD，提 PR 前先自查一遍。`
- **修复后增量复审**：  
  `使用 diffproof 增量复审模式，对照上一轮 #1 和 #2 核验这次修复提交并检查是否引入新回归。`
- **跨模型盲审复核**：  
  `按 diffproof 跨模型协议对当前 HEAD 快照做双盲复核。`

### 独立运行确定性脚本

```bash
# 1. 对工作区做前置分诊（PR 三点语义使用 --mode commits --base main --head HEAD --merge-base）
python3 skills/diffproof/scripts/diff_triage.py --repo . --mode worktree

# 2. 对 diff 新增危险 Sink 与被删鉴权守卫做预扫描（只筛不判）
python3 skills/diffproof/scripts/sink_prescan.py --repo . --mode worktree

# 3. 核验报告中每处 file:line / file#Lline 引用的路径与行号范围
python3 skills/diffproof/scripts/verify_report.py --repo . --mode worktree --report-file draft.md
```

---

## 仓库目录结构

```text
diffproof/
├── .agents/plugins/marketplace.json
├── .claude-plugin/{marketplace.json,plugin.json}
├── .codex-plugin/plugin.json
├── skills/diffproof/
│   ├── SKILL.md                          # 精悍主入口（严格 < 12 KB）
│   ├── scripts/                          # 零依赖 Python 3.9+ 标准库脚本
│   │   ├── diff_triage.py
│   │   ├── sink_prescan.py
│   │   └── verify_report.py
│   ├── references/                       # 按需加载领域深水区参考（每份 <= 120 行）
│   │   ├── re-review-protocol.md
│   │   ├── cross-model-protocol.md
│   │   ├── security-boundaries.md
│   │   ├── data-sql-migrations.md
│   │   ├── concurrency-state.md
│   │   ├── silent-failures.md
│   │   ├── frontend-ui-a11y.md
│   │   └── lang/{typescript,python,go,rust}.md   # 每份 <= 80 行
│   └── assets/{report-first-pass.md,report-re-review.md}
├── evals/                                # 四象限可复现评测框架 + 6 个脱敏基准夹具
├── tests/                                # Skill 守门检查 + 完整自动化单测
└── .github/workflows/ci.yml              # Python 3.9 & 3.12 矩阵 CI
```

---

## 本地验证与贡献 `evals/` 案例

运行本地守门脚本与完整单元测试（零外部依赖）：

```bash
python3 tests/check_skill.py
python3 -m unittest discover -s tests -v
```

### 贡献新的评测案例

欢迎将真实线上踩坑（脱敏后）或易引发误报的干净改动贡献到 `evals/cases/<case-id>/`：

1. 创建 `meta.json`、`diff.patch`、`snapshot/`（最小可复现源码快照）和 `target_check.json`（复审类案例附加 `prev_findings.json`）；
2. 确保所有代码与数据完全脱敏，不含任何真实密钥、个人邮箱或私有路径；
3. 在 `evals/SUITE.json` 中登记并运行校验：
   ```bash
   python3 tests/check_skill.py
   python3 evals/grade_eval.py --case <case-id> --report-file <sample-report.md>
   ```

## 开源协议

[MIT](./LICENSE) © 2026 POPO-AI-Devil
